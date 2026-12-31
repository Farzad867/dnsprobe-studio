#!/usr/bin/env python3
"""
server.py - Zero-dependency asyncio HTTP + SSE web panel server for dnsprobe.

Binds strictly to 127.0.0.1 by default and serves an entirely offline web UI
for testing DNS / DoT / DoH / dnstt / Slipstream / iodine protocol compatibility.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import io
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from engine import ScanConfig, ScanJob, count_targets, parse_domains_text
from proxy_engine import (
    ProxyScanConfig,
    ProxyScanJob,
    detect_capabilities,
    maybe_decode_subscription,
    summarize_proxy_list,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
RUNS_DIR = BASE_DIR / "runs"
MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB


class AppState:
    def __init__(self) -> None:
        self.job: Optional[ScanJob] = None
        self.proxy_job: Optional[ProxyScanJob] = None
        self.lock = asyncio.Lock()
        self.proxy_lock = asyncio.Lock()

    async def start_job(self, payload: dict[str, Any]) -> dict[str, Any]:
        async with self.lock:
            if self.job and self.job.state in ("running", "paused"):
                self.job.stop()
                if self.job._task:
                    try:
                        await asyncio.wait_for(self.job._task, timeout=3.0)
                    except Exception:
                        pass

            resolvers_text = str(payload.get("resolvers_text", "")).strip()
            if not resolvers_text:
                p = BASE_DIR / "public_resolvers.txt"
                if p.is_file():
                    resolvers_text = p.read_text(encoding="utf-8")

            mode = str(payload.get("mode", "all"))
            if mode not in ("all", "udp", "tcp", "dot", "doh"):
                mode = "all"

            cfg = ScanConfig(
                resolvers_text=resolvers_text,
                domains_text=str(payload.get("domains_text", "")),
                mode=mode,
                control_domain=str(payload.get("control_domain", "cloudflare.com")).strip() or "cloudflare.com",
                workers=max(1, min(int(payload.get("workers", 96)), 512)),
                rate_qps=max(1.0, min(float(payload.get("rate_qps", 150.0)), 2000.0)),
                timeout_sec=max(0.3, min(float(payload.get("timeout_sec", 2.0)), 15.0)),
                retries=max(0, min(int(payload.get("retries", 1)), 5)),
                edns_size=max(0, min(int(payload.get("edns_size", 1232)), 4096)),
                udp_pool_size=max(1, min(int(payload.get("udp_pool_size", 8)), 32)),
                check_hijack=bool(payload.get("check_hijack", True)),
                check_dnstt=bool(payload.get("check_dnstt", True)),
                check_slipstream=bool(payload.get("check_slipstream", True)),
                check_iodine=bool(payload.get("check_iodine", True)),
                check_tcp_fallback=bool(payload.get("check_tcp_fallback", False)),
                strict_labels=bool(payload.get("strict_labels", True)),
                require_edns=bool(payload.get("require_edns", False)),
                insecure_tls=bool(payload.get("insecure_tls", False)),
            )

            total = count_targets(cfg.resolvers_text, cfg.mode)
            if total == 0:
                raise ValueError("No valid targets found for selected transport mode.")

            RUNS_DIR.mkdir(parents=True, exist_ok=True)
            self.job = ScanJob(cfg, RUNS_DIR)
            self.job.start()
            return self.job.snapshot()

    async def start_proxy_job(self, payload: dict[str, Any]) -> dict[str, Any]:
        async with self.proxy_lock:
            if self.proxy_job and self.proxy_job.state in ("running", "paused"):
                self.proxy_job.stop()
                if self.proxy_job._task:
                    try:
                        await asyncio.wait_for(self.proxy_job._task, timeout=3.0)
                    except Exception:
                        pass

            proxies_text = str(payload.get("proxies_text", "")).strip()
            if not proxies_text:
                raise ValueError("لیست پروکسی خالی است.")

            default_scheme = str(payload.get("default_scheme", "auto")).lower()
            if default_scheme not in ("auto", "socks5", "socks4", "http", "https"):
                default_scheme = "auto"

            test_url = str(payload.get("test_url", "http://cp.cloudflare.com/generate_204")).strip()
            if not test_url.startswith(("http://", "https://")):
                test_url = "http://cp.cloudflare.com/generate_204"

            cfg = ProxyScanConfig(
                proxies_text=proxies_text,
                default_scheme=default_scheme,
                range_ports=str(payload.get("range_ports", "1080,8080")).strip() or "1080,8080",
                test_url=test_url,
                workers=max(1, min(int(payload.get("workers", 64)), 256)),
                rate_qps=max(1.0, min(float(payload.get("rate_qps", 120.0)), 1000.0)),
                timeout_sec=max(0.5, min(float(payload.get("timeout_sec", 5.0)), 30.0)),
                retries=max(0, min(int(payload.get("retries", 0)), 3)),
                check_e2e=bool(payload.get("check_e2e", True)),
                check_tls=bool(payload.get("check_tls", True)),
                check_trace=bool(payload.get("check_trace", True)),
                check_udp=bool(payload.get("check_udp", False)),
                check_speed=bool(payload.get("check_speed", False)),
                check_jitter=bool(payload.get("check_jitter", False)),
                insecure_tls=bool(payload.get("insecure_tls", True)),
                external_core=str(payload.get("external_core", "auto")).strip() or "auto",
            )

            summary = summarize_proxy_list(cfg.proxies_text, cfg.default_scheme, cfg.range_ports)
            if summary["total"] == 0:
                raise ValueError("هیچ پروکسی معتبری در ورودی پیدا نشد.")

            RUNS_DIR.mkdir(parents=True, exist_ok=True)
            self.proxy_job = ProxyScanJob(cfg, RUNS_DIR)
            self.proxy_job.start()
            return self.proxy_job.snapshot()


STATE = AppState()


# ---------------------------------------------------------------------------
# Minimal HTTP/1.1 Helpers
# ---------------------------------------------------------------------------

STATUS_TEXT = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    500: "Internal Server Error",
}


async def send_response(
    writer: asyncio.StreamWriter,
    status: int,
    body: bytes,
    content_type: str = "application/json; charset=utf-8",
    extra_headers: Optional[dict[str, str]] = None,
) -> None:
    reason = STATUS_TEXT.get(status, "OK")
    headers = {
        "Content-Type": content_type,
        "Content-Length": str(len(body)),
        "Cache-Control": "no-store",
        "Connection": "close",
    }
    if extra_headers:
        headers.update(extra_headers)
    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    writer.write(head.encode("latin1") + body)
    await writer.drain()


def json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


async def read_http_request(
    reader: asyncio.StreamReader,
) -> Optional[tuple[str, str, dict[str, str], bytes]]:
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
    except Exception:
        return None
    lines = raw_head.decode("latin1", errors="replace").split("\r\n")
    if not lines:
        return None
    parts = lines[0].split()
    if len(parts) < 2:
        return None
    method, target = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    clen = int(headers.get("content-length", "0") or "0")
    if clen > MAX_BODY_BYTES:
        raise OverflowError("Request body too large")
    body = b""
    if clen > 0:
        body = await asyncio.wait_for(reader.readexactly(clen), timeout=30.0)
    return method, target, headers, body


def build_export(kind: str) -> tuple[bytes, str, str]:
    job = STATE.job
    working = sorted(job.working, key=lambda r: (-r.score, r.rtt_ms)) if job else []
    run_id = job.id if job else "empty"

    if kind == "dnstt":
        lines = [r.target for r in working if r.dnstt_ok]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_dnstt_{run_id}.txt"
    if kind == "slipstream":
        lines = [r.target for r in working if r.slipstream_ok]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_slipstream_{run_id}.txt"
    if kind == "iodine":
        lines = [r.target for r in working if r.iodine_ok]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_iodine_{run_id}.txt"
    if kind == "json":
        data = {
            "summary": job.snapshot() if job else {},
            "working": [asdict(r) for r in working],
        }
        return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", f"dnsprobe_{run_id}.json"
    if kind == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([
            "target", "transport", "score", "rtt_ms", "edns_size",
            "dnstt_ok", "dnstt_live", "slipstream_ok", "burst_pass",
            "jitter_ms", "iodine_ok", "null_ok", "cname_ok", "mx_ok",
            "case_preserved", "tcp_ok", "working_domains",
        ])
        for r in working:
            w.writerow([
                r.target, r.transport, r.score, r.rtt_ms, r.edns_size,
                r.dnstt_ok, r.dnstt_live, r.slipstream_ok, r.burst_pass,
                r.jitter_ms, r.iodine_ok, r.null_ok, r.cname_ok, r.mx_ok,
                r.case_preserved, r.tcp_ok, ";".join(r.working_domains),
            ])
        return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", f"dnsprobe_{run_id}.csv"

    # default: all working
    lines = [r.target for r in working]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_all_{run_id}.txt"


def build_proxy_export(kind: str) -> tuple[bytes, str, str]:
    job = STATE.proxy_job
    working = sorted(job.working, key=lambda r: (-r.score, r.ttfb_ms)) if job else []
    run_id = job.id if job else "empty"

    if kind == "base64":
        raw_txt = "\n".join(r.raw for r in working) + ("\n" if working else "")
        b64 = base64.b64encode(raw_txt.encode("utf-8"))
        return b64, "text/plain; charset=utf-8", f"proxies_sub_base64_{run_id}.txt"
    if kind == "ss":
        lines = [r.raw for r in working if r.detected_protocol == "ss"]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_ss_{run_id}.txt"
    if kind == "socks":
        lines = [r.raw for r in working if r.detected_protocol in ("socks5", "socks4")]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_socks_{run_id}.txt"
    if kind == "http":
        lines = [r.raw for r in working if r.detected_protocol in ("http", "https")]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_http_{run_id}.txt"
    if kind == "v2ray":
        lines = [r.raw for r in working if r.detected_protocol in ("vless", "vmess", "trojan")]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_v2ray_{run_id}.txt"
    if kind == "mtproto":
        lines = [r.raw for r in working if r.detected_protocol == "mtproto"]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_mtproto_{run_id}.txt"
    if kind == "json":
        data = {
            "summary": job.snapshot() if job else {},
            "working": [asdict(r) for r in working],
        }
        return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", f"proxies_{run_id}.json"
    if kind == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([
            "protocol", "host", "port", "remark", "detail", "score", "verify_level",
            "tcp_ms", "ttfb_ms", "jitter_ms", "http_status", "tls_ok", "udp_ok",
            "exit_ip", "exit_country", "exit_colo", "speed_kbps", "raw",
        ])
        for r in working:
            w.writerow([
                r.detected_protocol, r.host, r.port, r.remark, r.detail, r.score, r.verify_level,
                r.tcp_ms, r.ttfb_ms, r.jitter_ms, r.http_status, r.tls_ok, r.udp_ok,
                r.exit_ip, r.exit_country, r.exit_colo, r.speed_kbps, r.raw,
            ])
        return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", f"proxies_{run_id}.csv"

    lines = [r.raw for r in working]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "text/plain; charset=utf-8", f"working_proxies_{run_id}.txt"


async def handle_sse(writer: asyncio.StreamWriter, job: Any = None) -> None:
    head = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream; charset=utf-8\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: keep-alive\r\n"
        "X-Accel-Buffering: no\r\n\r\n"
    ).encode("latin1")
    writer.write(head)
    await writer.drain()

    if job is None:
        msg = f"event: status\ndata: {json.dumps({'state': 'idle'})}\n\n".encode("utf-8")
        writer.write(msg)
        await writer.drain()
        return

    q = job.subscribe()
    try:
        # Push current snapshot immediately
        init = f"event: status\ndata: {json.dumps(job.snapshot(), ensure_ascii=False)}\n\n".encode("utf-8")
        writer.write(init)
        await writer.drain()

        while True:
            try:
                ev = await asyncio.wait_for(q.get(), timeout=15.0)
                chunk = f"event: {ev['event']}\ndata: {json.dumps(ev['data'], ensure_ascii=False)}\n\n".encode("utf-8")
                writer.write(chunk)
                await writer.drain()
                if ev["event"] == "done":
                    break
            except asyncio.TimeoutError:
                writer.write(b": keepalive\n\n")
                await writer.drain()
    except (ConnectionError, BrokenPipeError, asyncio.CancelledError):
        pass
    finally:
        job.unsubscribe(q)


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        try:
            req = await read_http_request(reader)
        except OverflowError:
            await send_response(writer, 413, json_bytes({"error": "Payload too large (max 16MB)"}))
            return
        if req is None:
            return

        method, raw_target, _headers, body = req
        parsed = urlparse(raw_target)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Static UI
        if method == "GET" and path in ("/", "/index.html"):
            index_file = STATIC_DIR / "index.html"
            if not index_file.is_file():
                await send_response(writer, 404, b"index.html not found", "text/plain")
                return
            await send_response(writer, 200, index_file.read_bytes(), "text/html; charset=utf-8")
            return

        # Presets (bundled public DNS list + sample domains)
        if method == "GET" and path == "/api/presets":
            pub_file = BASE_DIR / "public_resolvers.txt"
            dom_file = BASE_DIR / "sample_domains.txt"
            await send_response(
                writer,
                200,
                json_bytes({
                    "public_resolvers": pub_file.read_text(encoding="utf-8") if pub_file.is_file() else "",
                    "sample_domains": dom_file.read_text(encoding="utf-8") if dom_file.is_file() else "",
                }),
            )
            return

        # Preview count of targets & domains before running
        if method == "POST" and path == "/api/preview":
            payload = json.loads(body.decode("utf-8") or "{}")
            mode = str(payload.get("mode", "all"))
            total = count_targets(str(payload.get("resolvers_text", "")), mode)
            doms = parse_domains_text(str(payload.get("domains_text", "")))
            await send_response(writer, 200, json_bytes({"target_count": total, "domain_count": len(doms)}))
            return

        # Current status + working results
        if method == "GET" and path == "/api/status":
            job = STATE.job
            if job is None:
                await send_response(writer, 200, json_bytes({"status": {"state": "idle"}, "results": []}))
                return
            sorted_w = sorted(job.working, key=lambda r: (-r.score, r.rtt_ms))
            await send_response(
                writer,
                200,
                json_bytes({"status": job.snapshot(), "results": [asdict(r) for r in sorted_w]}),
            )
            return

        # SSE live event stream
        if method == "GET" and path == "/api/events":
            await handle_sse(writer, STATE.job)
            return

        # Start new scan
        if method == "POST" and path == "/api/start":
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
                snap = await STATE.start_job(payload)
                await send_response(writer, 200, json_bytes(snap))
            except Exception as exc:
                await send_response(writer, 400, json_bytes({"error": str(exc)}))
            return

        # Pause / Resume / Stop
        if method == "POST" and path == "/api/pause":
            if STATE.job:
                STATE.job.pause()
            await send_response(writer, 200, json_bytes(STATE.job.snapshot() if STATE.job else {"state": "idle"}))
            return

        if method == "POST" and path == "/api/resume":
            if STATE.job:
                STATE.job.resume()
            await send_response(writer, 200, json_bytes(STATE.job.snapshot() if STATE.job else {"state": "idle"}))
            return

        if method == "POST" and path == "/api/stop":
            if STATE.job:
                STATE.job.stop()
            await send_response(writer, 200, json_bytes(STATE.job.snapshot() if STATE.job else {"state": "idle"}))
            return

        # Export working lists / CSV / JSON
        if method == "GET" and path == "/api/export":
            kind = (qs.get("kind") or ["all"])[0]
            data, ctype, filename = build_export(kind)
            await send_response(
                writer,
                200,
                data,
                content_type=ctype,
                extra_headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
            return

        # List saved runs on disk
        if method == "GET" and path == "/api/runs":
            runs = []
            if RUNS_DIR.is_dir():
                for d in sorted(RUNS_DIR.iterdir(), reverse=True)[:20]:
                    if d.is_dir():
                        rjson = d / "results.json"
                        summary = {}
                        if rjson.is_file():
                            try:
                                summary = json.loads(rjson.read_text(encoding="utf-8")).get("summary", {})
                            except Exception:
                                pass
                        runs.append({"id": d.name, "path": str(d), "summary": summary})
            await send_response(writer, 200, json_bytes({"runs": runs}))
            return

        # ------------------------------------------------------------------
        # Proxy / Shadowsocks Tester Endpoints
        # ------------------------------------------------------------------
        if method == "GET" and path == "/api/proxy/capabilities":
            await send_response(writer, 200, json_bytes(detect_capabilities()))
            return

        if method == "POST" and path == "/api/proxy/decode":
            payload = json.loads(body.decode("utf-8") or "{}")
            raw_text = str(payload.get("text", ""))
            decoded = maybe_decode_subscription(raw_text)
            await send_response(writer, 200, json_bytes({"decoded": decoded, "changed": decoded != raw_text}))
            return

        if method == "POST" and path == "/api/proxy/preview":
            payload = json.loads(body.decode("utf-8") or "{}")
            default_scheme = str(payload.get("default_scheme", "auto"))
            range_ports = str(payload.get("range_ports", "1080,8080"))
            summary = summarize_proxy_list(str(payload.get("proxies_text", "")), default_scheme, range_ports)
            await send_response(writer, 200, json_bytes(summary))
            return

        if method == "GET" and path == "/api/proxy/status":
            job = STATE.proxy_job
            if job is None:
                await send_response(writer, 200, json_bytes({"status": {"state": "idle"}, "results": []}))
                return
            sorted_w = sorted(job.working, key=lambda r: (-r.score, r.ttfb_ms))
            await send_response(
                writer,
                200,
                json_bytes({"status": job.snapshot(), "results": [asdict(r) for r in sorted_w]}),
            )
            return

        if method == "GET" and path == "/api/proxy/events":
            await handle_sse(writer, STATE.proxy_job)
            return

        if method == "POST" and path == "/api/proxy/start":
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
                snap = await STATE.start_proxy_job(payload)
                await send_response(writer, 200, json_bytes(snap))
            except Exception as exc:
                await send_response(writer, 400, json_bytes({"error": str(exc)}))
            return

        if method == "POST" and path == "/api/proxy/pause":
            if STATE.proxy_job:
                STATE.proxy_job.pause()
            await send_response(
                writer,
                200,
                json_bytes(STATE.proxy_job.snapshot() if STATE.proxy_job else {"state": "idle"}),
            )
            return

        if method == "POST" and path == "/api/proxy/resume":
            if STATE.proxy_job:
                STATE.proxy_job.resume()
            await send_response(
                writer,
                200,
                json_bytes(STATE.proxy_job.snapshot() if STATE.proxy_job else {"state": "idle"}),
            )
            return

        if method == "POST" and path == "/api/proxy/stop":
            if STATE.proxy_job:
                STATE.proxy_job.stop()
            await send_response(
                writer,
                200,
                json_bytes(STATE.proxy_job.snapshot() if STATE.proxy_job else {"state": "idle"}),
            )
            return

        if method == "GET" and path == "/api/proxy/export":
            kind = (qs.get("kind") or ["all"])[0]
            data, ctype, filename = build_proxy_export(kind)
            await send_response(
                writer,
                200,
                data,
                content_type=ctype,
                extra_headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
            return

        await send_response(writer, 404, json_bytes({"error": "Not found"}))
    except Exception as exc:
        try:
            await send_response(writer, 500, json_bytes({"error": str(exc)}))
        except Exception:
            pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def serve(host: str, port: int) -> None:
    server = await asyncio.start_server(handle_client, host, port)
    addr = server.sockets[0].getsockname()
    print(f"DNSProbe Web Panel running at: http://{addr[0]}:{addr[1]}/", flush=True)
    print(f"Saved runs directory:          {RUNS_DIR}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    async with server:
        await server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description="DNSProbe Offline Web Panel Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    args = parser.parse_args()
    try:
        asyncio.run(serve(args.host, args.port))
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
