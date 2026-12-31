#!/usr/bin/env python3
"""
proxyprobe.py - CLI interface for the multi-protocol Proxy & Shadowsocks tester.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from proxy_engine import ProxyScanConfig, ProxyScanJob

BASE_DIR = Path(__file__).resolve().parent


async def run_cli(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    if not in_path.is_file():
        print(f"Error: proxy list file not found: {in_path}", file=sys.stderr)
        return 1
    proxies_text = in_path.read_text(encoding="utf-8-sig")

    cfg = ProxyScanConfig(
        proxies_text=proxies_text,
        default_scheme=args.default_scheme,
        range_ports=args.range_ports,
        test_url=args.test_url,
        workers=args.workers,
        rate_qps=args.rate,
        timeout_sec=args.timeout,
        retries=args.retries,
        check_e2e=not args.tcp_only,
        check_tls=not args.no_tls,
        check_trace=not args.no_trace,
        check_udp=args.udp,
        check_jitter=args.jitter,
        check_speed=args.speed,
        insecure_tls=not args.strict_tls,
        save_dir=args.save_dir,
    )

    job = ProxyScanJob(cfg, BASE_DIR / "runs")
    if job.total == 0:
        print("Error: no valid proxies found in input file.", file=sys.stderr)
        return 1

    q = job.subscribe()
    print(
        f"proxyprobe | targets={job.total} workers={cfg.workers} timeout={cfg.timeout_sec}s url={cfg.test_url}",
        file=sys.stderr,
    )
    task = job.start()
    try:
        while True:
            ev = await q.get()
            et = ev["event"]
            d = ev["data"]
            if et == "result" and not args.quiet:
                geo = f"{d['exit_country'] or '--'} {d['exit_ip']}" if d["exit_ip"] else "--"
                spd = f"{d['speed_kbps']}KB/s" if d["speed_kbps"] > 0 else ""
                print(
                    f"  [{d['score']:3d}] {d['detected_protocol'].upper():<8s} "
                    f"{d['host']}:{d['port']:<5d}  {d['ttfb_ms']:6.1f}ms  "
                    f"{d['detail']:<24s}  {geo:<20s} {spd}",
                    flush=True,
                )
            elif et == "done":
                break
    except (KeyboardInterrupt, asyncio.CancelledError):
        job.stop()
    finally:
        job.unsubscribe(q)
        await task

    snap = job.snapshot()
    print("\n" + "=" * 78)
    print(
        f"Finished ({snap['state']}) in {snap['elapsed_sec']}s | "
        f"Tested: {snap['tested']}/{snap['total']} | Working: {snap['working_count']} "
        f"(ss={snap['ss_count']}, socks={snap['socks_count']}, http={snap['http_count']}, "
        f"v2ray={snap['v2ray_count']}, mtproto={snap['mtproto_count']})"
    )
    print(f"Saved results to: {snap['run_dir']}")
    if args.output:
        sorted_w = sorted(job.working, key=lambda r: (-r.score, r.ttfb_ms))
        Path(args.output).write_text("\n".join(r.raw for r in sorted_w) + ("\n" if sorted_w else ""), encoding="utf-8")
        print(f"Exported sorted working URIs to: {args.output}")
    print("=" * 78)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="ProxyProbe - Async Shadowsocks / SOCKS / HTTP / Trojan / VLESS / VMess / MTProto Tester")
    p.add_argument("-i", "--input", required=True, help="Proxy list or Base64 subscription file (.txt)")
    p.add_argument("-o", "--output", help="Optional extra output path for working proxy URIs")
    p.add_argument("--save-dir", help="Custom directory for run artifacts")
    p.add_argument("--default-scheme", choices=["auto", "socks5", "socks4", "http", "https"], default="auto")
    p.add_argument("--range-ports", default="1080,8080", help="Default ports for bare CIDR/IP ranges (e.g. 1080,8080,3128)")
    p.add_argument("--test-url", default="http://cp.cloudflare.com/generate_204")
    p.add_argument("--workers", type=int, default=64)
    p.add_argument("--rate", type=float, default=120.0)
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--retries", type=int, default=0)
    p.add_argument("--tcp-only", action="store_true", help="Skip E2E HTTP tunnel check")
    p.add_argument("--no-tls", action="store_true", help="Skip inner TLS check")
    p.add_argument("--no-trace", action="store_true", help="Skip exit IP / country lookup")
    p.add_argument("--udp", action="store_true", help="Test SOCKS5 UDP Associate")
    p.add_argument("--jitter", action="store_true", help="Measure latency jitter")
    p.add_argument("--speed", action="store_true", help="Run 256KB download speed probe")
    p.add_argument("--strict-tls", action="store_true", help="Verify server TLS certificates strictly")
    p.add_argument("-q", "--quiet", action="store_true")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return asyncio.run(run_cli(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
