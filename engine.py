"""
engine.py - High-concurrency, accuracy-focused async DNS / DoT / DoH protocol probe engine.

Architecture highlights:
  - Multiplexed UDP socket pool (AsyncUDPPool) with enlarged SO_RCVBUF/SO_SNDBUF:
    eliminates per-query socket churn and EMFILE limits while keeping RTT accurate.
  - Smooth token-bucket rate limiter + configurable retries to prevent burst drops.
  - 2-Phase pipeline:
      Phase A: Fast pre-filter (reachability, RA=1, EDNS0, anti-hijack on .invalid)
      Phase B: Deep protocol compatibility matrix on live resolvers across all
               configured domains:
                 * dnstt (long high-entropy multi-label TXT + EDNS0 + DoH/DoT)
                 * Slipstream (concurrent 3x burst TXT pipelining, loss & jitter)
                 * iodine / legacy tunnels (NULL, CNAME, MX forwarding + 0x20 case)
                 * TCP/53 fallback verification
  - Live pause / resume / stop, SSE event fan-out, and incremental disk persistence.
"""

from __future__ import annotations

import asyncio
import csv
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlparse

from dns_codec import (
    DNSResponse,
    QTYPE_A,
    QTYPE_CNAME,
    QTYPE_MX,
    QTYPE_NULL,
    QTYPE_TXT,
    RCODE_FORMERR,
    RCODE_NOERROR,
    RCODE_NOTIMP,
    RCODE_NXDOMAIN,
    RCODE_REFUSED,
    RCODE_SERVFAIL,
    build_dns_query,
    parse_dns_response,
    randomize_case,
)

BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def random_base32(length: int) -> str:
    return "".join(secrets.choice(BASE32_ALPHABET) for _ in range(length))


def make_tunnel_qname(domain: str, strict: bool = True) -> str:
    """
    Build a realistic high-entropy multi-label subdomain query similar to dnstt/Slipstream,
    strictly respecting RFC 1035 limits (<=63 bytes per label, <=253 total chars).
    """
    dom = domain.strip().strip(".")
    budget = 250 - len(dom) - 1
    if budget < 12:
        return dom
    if strict and budget >= 110:
        # 2-3 long high-entropy labels (mirrors real dnstt base32 encoded frames)
        l1 = random_base32(min(50, budget // 3))
        l2 = random_base32(min(50, budget // 3))
        l3 = random_base32(min(40, budget - len(l1) - len(l2) - 2))
        return f"{l1}.{l2}.{l3}.{dom}"
    l1 = random_base32(min(32, budget))
    return f"{l1}.{dom}"


# ---------------------------------------------------------------------------
# Configuration & Result Models
# ---------------------------------------------------------------------------

@dataclass
class ScanConfig:
    resolvers_text: str = ""
    domains_text: str = ""
    mode: str = "all"  # all | udp | tcp | dot | doh
    control_domain: str = "cloudflare.com"
    workers: int = 96
    rate_qps: float = 150.0
    timeout_sec: float = 2.0
    retries: int = 1
    edns_size: int = 1232
    udp_pool_size: int = 8
    check_hijack: bool = True
    check_dnstt: bool = True
    check_slipstream: bool = True
    check_iodine: bool = True
    check_tcp_fallback: bool = False
    strict_labels: bool = True
    require_edns: bool = False
    insecure_tls: bool = False
    save_dir: Optional[str] = None


@dataclass
class DomainCheckResult:
    domain: str
    dnstt_ok: bool = False
    dnstt_live: bool = False  # True if actual TXT answer returned (active dnstt-server)
    dnstt_rcode: str = ""
    dnstt_rtt_ms: float = 0.0
    slipstream_ok: bool = False
    burst_ok: int = 0
    burst_total: int = 0
    jitter_ms: float = 0.0
    iodine_null_ok: bool = False
    iodine_cname_ok: bool = False
    iodine_mx_ok: bool = False
    case_preserved: bool = False


@dataclass
class ResolverResult:
    target: str
    transport: str  # udp | tcp | dot | doh
    ok: bool
    score: int
    rtt_ms: float
    rcode: str
    ra: bool
    edns_size: int
    hijacked: bool
    dnstt_ok: bool
    dnstt_live: bool
    slipstream_ok: bool
    burst_pass: str
    jitter_ms: float
    iodine_ok: bool
    null_ok: bool
    cname_ok: bool
    mx_ok: bool
    case_preserved: bool
    tcp_ok: Optional[bool]
    working_domains: list[str] = field(default_factory=list)
    live_domains: list[str] = field(default_factory=list)
    domain_details: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""


# ---------------------------------------------------------------------------
# Multiplexed Async UDP Socket Pool
# ---------------------------------------------------------------------------

class _MultiplexedUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, pending: dict[tuple[int, str, int], asyncio.Future[bytes]]):
        self.pending = pending

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if len(data) < 2:
            return
        txid = struct.unpack("!H", data[:2])[0]
        ip_str = addr[0]
        if ":" in ip_str:
            try:
                ip_str = ipaddress.ip_address(ip_str.split("%", 1)[0]).compressed
            except ValueError:
                pass
        key = (txid, ip_str, addr[1])
        fut = self.pending.pop(key, None)
        if fut is not None and not fut.done():
            fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        # Individual ICMP unreachable errors should not tear down the shared socket
        pass


class AsyncUDPPool:
    """Fixed pool of reusable UDP sockets with enlarged kernel buffers."""

    def __init__(self, pool_size: int = 8):
        self.pool_size = max(1, min(pool_size, 32))
        self._v4_sockets: list[tuple[asyncio.DatagramTransport, dict[tuple[int, str, int], asyncio.Future[bytes]]]] = []
        self._v6_sockets: list[tuple[asyncio.DatagramTransport, dict[tuple[int, str, int], asyncio.Future[bytes]]]] = []
        self._rr = 0
        self._tx_counter = secrets.randbelow(65536)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        for _ in range(self.pool_size):
            pending: dict[tuple[int, str, int], asyncio.Future[bytes]] = {}
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
                except OSError:
                    pass
            sock.bind(("0.0.0.0", 0))
            transport, _ = await loop.create_datagram_endpoint(
                lambda p=pending: _MultiplexedUDPProtocol(p),
                sock=sock,
            )
            self._v4_sockets.append((transport, pending))

        # Best-effort IPv6 pool (2 sockets)
        for _ in range(min(2, self.pool_size)):
            try:
                pending6: dict[tuple[int, str, int], asyncio.Future[bytes]] = {}
                sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                sock6.setblocking(False)
                for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                    try:
                        sock6.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
                    except OSError:
                        pass
                sock6.bind(("::", 0))
                tr6, _ = await loop.create_datagram_endpoint(
                    lambda p=pending6: _MultiplexedUDPProtocol(p),
                    sock=sock6,
                )
                self._v6_sockets.append((tr6, pending6))
            except OSError:
                break

    def close(self) -> None:
        for tr, pending in self._v4_sockets + self._v6_sockets:
            for fut in pending.values():
                if not fut.done():
                    fut.cancel()
            pending.clear()
            try:
                tr.close()
            except Exception:
                pass
        self._v4_sockets.clear()
        self._v6_sockets.clear()

    async def query(self, ip: str, port: int, qname: str, qtype: int, edns_size: int, timeout: float) -> tuple[DNSResponse, float]:
        loop = asyncio.get_running_loop()
        # Normalize IP literal or resolve hostname so response addr matches pending key
        try:
            ip = ipaddress.ip_address(ip).compressed
        except ValueError:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(ip, port, type=socket.SOCK_DGRAM),
                timeout=timeout,
            )
            if not infos:
                raise OSError(f"Cannot resolve UDP host: {ip}")
            # Prefer IPv4 on dual-stack hosts (avoids unrouted IPv6 timeouts on IPv4-only ISPs)
            v4_infos = [inf for inf in infos if inf[0] == socket.AF_INET]
            chosen = v4_infos[0] if v4_infos else infos[0]
            ip = ipaddress.ip_address(chosen[4][0]).compressed

        is_v6 = ":" in ip
        pool = self._v6_sockets if is_v6 else self._v4_sockets
        if not pool:
            raise OSError("No UDP socket available for address family")

        idx = self._rr % len(pool)
        self._rr += 1
        transport, pending = pool[idx]

        # Allocate a collision-free TXID for (ip, port) on this socket
        txid = 0
        for _ in range(32):
            self._tx_counter = (self._tx_counter + 1) & 0xFFFF
            if (self._tx_counter, ip, port) not in pending:
                txid = self._tx_counter
                break
        else:
            txid = secrets.randbelow(65536)

        _, packet = build_dns_query(qname, qtype=qtype, edns_udp_size=edns_size, txid=txid)
        fut: asyncio.Future[bytes] = loop.create_future()
        key = (txid, ip, port)
        pending[key] = fut

        t0 = time.perf_counter()
        try:
            transport.sendto(packet, (ip, port))
            raw = await asyncio.wait_for(fut, timeout=timeout)
            rtt_ms = (time.perf_counter() - t0) * 1000.0
            return parse_dns_response(raw, expected_txid=txid), rtt_ms
        finally:
            pending.pop(key, None)


# ---------------------------------------------------------------------------
# TCP / DoT / DoH Transports
# ---------------------------------------------------------------------------

async def query_tcp_or_dot(
    host: str,
    port: int,
    qname: str,
    qtype: int,
    edns_size: int,
    timeout: float,
    use_tls: bool,
    ssl_ctx: Optional[ssl.SSLContext] = None,
) -> tuple[DNSResponse, float]:
    txid, packet = build_dns_query(qname, qtype=qtype, edns_udp_size=edns_size)
    t0 = time.perf_counter()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            host,
            port,
            ssl=ssl_ctx if use_tls else None,
            server_hostname=host if use_tls else None,
        ),
        timeout=timeout,
    )
    try:
        writer.write(struct.pack("!H", len(packet)) + packet)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        raw_len = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        msg_len = struct.unpack("!H", raw_len)[0]
        if msg_len == 0 or msg_len > 65535:
            raise ValueError(f"Invalid TCP DNS message length: {msg_len}")
        raw = await asyncio.wait_for(reader.readexactly(msg_len), timeout=timeout)
        rtt_ms = (time.perf_counter() - t0) * 1000.0
        return parse_dns_response(raw, expected_txid=txid), rtt_ms
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(data):
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_str = data[pos:crlf].split(b";", 1)[0].strip()
        if not size_str:
            break
        size = int(size_str, 16)
        if size == 0:
            break
        start = crlf + 2
        out.extend(data[start : start + size])
        pos = start + size + 2
    return bytes(out)


async def query_doh(
    url: str,
    qname: str,
    qtype: int,
    edns_size: int,
    timeout: float,
    ssl_ctx: ssl.SSLContext,
) -> tuple[DNSResponse, float]:
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Invalid DoH URL: {url}")
    port = parsed.port or 443
    path = parsed.path or "/dns-query"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    txid, packet = build_dns_query(qname, qtype=qtype, edns_udp_size=edns_size)
    t0 = time.perf_counter()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host),
        timeout=timeout,
    )
    try:
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: dnsprobe/2.0\r\n"
            f"Accept: application/dns-message\r\n"
            f"Content-Type: application/dns-message\r\n"
            f"Content-Length: {len(packet)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + packet
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        # Read headers first
        raw_headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        head_text = raw_headers.decode("latin1", errors="replace")
        header_lines = head_text.split("\r\n")
        status_parts = header_lines[0].split()
        if len(status_parts) < 2 or status_parts[1] != "200":
            raise ValueError(f"DoH HTTP {header_lines[0]}")

        headers: dict[str, str] = {}
        for hl in header_lines[1:]:
            if ":" in hl:
                k, v = hl.split(":", 1)
                headers[k.strip().lower()] = v.strip().lower()

        if "content-length" in headers:
            clen = int(headers["content-length"])
            body = await asyncio.wait_for(reader.readexactly(clen), timeout=timeout)
        else:
            body = await asyncio.wait_for(reader.read(65536), timeout=timeout)
            if "chunked" in headers.get("transfer-encoding", ""):
                body = _decode_chunked(body)

        rtt_ms = (time.perf_counter() - t0) * 1000.0
        return parse_dns_response(body, expected_txid=txid), rtt_ms
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Token-Bucket Rate Limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    def __init__(self, rate_qps: float):
        self.rate = max(1.0, float(rate_qps))
        self.capacity = max(1.0, min(self.rate * 0.25, 40.0))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self.lock:
                now = time.monotonic()
                elapsed = now - self.updated
                self.updated = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait_s = (1.0 - self.tokens) / self.rate
            await asyncio.sleep(min(wait_s, 0.25))


# ---------------------------------------------------------------------------
# Target & Domain Parsers (Streaming O(1) RAM for CIDRs)
# ---------------------------------------------------------------------------

def parse_domains_text(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in text.lstrip("\ufeff").splitlines():
        line = raw.lstrip("\ufeff").split("#", 1)[0].strip().strip(".")
        if not line:
            continue
        # Strip accidental scheme/path if user pasted URL
        if "://" in line:
            line = urlparse(line).hostname or ""
        line = line.strip().lower()
        if line and "." in line and line not in seen:
            seen.add(line)
            out.append(line)
    return out


def count_targets(resolvers_text: str, mode: str) -> int:
    total = 0
    for raw in resolvers_text.lstrip("\ufeff").splitlines():
        s = raw.lstrip("\ufeff").split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("https://"):
            if mode in ("all", "doh"):
                total += 1
        elif s.startswith("tls://"):
            if mode in ("all", "dot"):
                total += 1
        elif "/" in s:
            if mode in ("all", "udp", "tcp"):
                try:
                    net = ipaddress.ip_network(s, strict=False)
                    total += net.num_addresses if net.num_addresses <= 2 else (net.num_addresses - 2)
                except ValueError:
                    pass
        else:
            if mode in ("all", "udp", "tcp"):
                total += 1
    return total


def iter_targets(resolvers_text: str, mode: str) -> Iterator[tuple[str, str]]:
    for raw in resolvers_text.lstrip("\ufeff").splitlines():
        s = raw.lstrip("\ufeff").split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("https://"):
            if mode in ("all", "doh"):
                yield ("doh", s)
        elif s.startswith("tls://"):
            if mode in ("all", "dot"):
                yield ("dot", s)
        elif "/" in s:
            if mode in ("all", "udp", "tcp"):
                tr = "tcp" if mode == "tcp" else "udp"
                try:
                    net = ipaddress.ip_network(s, strict=False)
                    it = net if net.num_addresses <= 2 else net.hosts()
                    for ip in it:
                        yield (tr, str(ip))
                except ValueError:
                    pass
        else:
            if mode in ("all", "udp", "tcp"):
                tr = "tcp" if mode == "tcp" else "udp"
                yield (tr, s)


def split_host_port(target: str, default_port: int) -> tuple[str, int]:
    if target.startswith("tls://"):
        parsed = urlparse(target)
        return parsed.hostname or "", parsed.port or default_port
    if target.startswith("["):
        end = target.find("]")
        if end == -1:
            raise ValueError(f"Malformed IPv6 target: {target}")
        host = target[1:end]
        rest = target[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if target.count(":") == 1:
        host, p = target.rsplit(":", 1)
        return host, int(p)
    return target, default_port


# ---------------------------------------------------------------------------
# Scoring & Single-Target 2-Phase Probe
# ---------------------------------------------------------------------------

def compute_score(
    rtt_ms: float,
    edns_size: int,
    dnstt_ok: bool,
    dnstt_live: bool,
    slipstream_ok: bool,
    jitter_ms: float,
    iodine_ok: bool,
    null_ok: bool,
    tcp_ok: Optional[bool],
) -> int:
    score = 20  # Passed base reachability + RA + non-hijacked
    if dnstt_ok:
        score += 30
    if dnstt_live:
        score += 10
    if slipstream_ok:
        score += 18
    if edns_size >= 1232:
        score += 10
    elif edns_size >= 512:
        score += 5
    if iodine_ok:
        score += 5
    if null_ok:
        score += 3
    if tcp_ok is True:
        score += 4

    # Latency & jitter penalties
    if rtt_ms > 500:
        score -= 12
    elif rtt_ms > 250:
        score -= 6
    elif rtt_ms > 120:
        score -= 2
    if jitter_ms > 200:
        score -= 5
    return max(0, min(100, score))


class ProbeEngine:
    def __init__(self, config: ScanConfig):
        self.cfg = config
        self.udp_pool = AsyncUDPPool(pool_size=config.udp_pool_size)
        self.limiter = RateLimiter(config.rate_qps)
        self.ssl_ctx = ssl.create_default_context()
        if config.insecure_tls:
            self.ssl_ctx.check_hostname = False
            self.ssl_ctx.verify_mode = ssl.CERT_NONE

    async def start(self) -> None:
        await self.udp_pool.start()

    def close(self) -> None:
        self.udp_pool.close()

    async def _query_once(
        self,
        transport: str,
        target: str,
        qname: str,
        qtype: int,
        edns_size: int,
    ) -> tuple[DNSResponse, float]:
        if transport == "udp":
            host, port = split_host_port(target, 53)
            return await self.udp_pool.query(host, port, qname, qtype, edns_size, self.cfg.timeout_sec)
        if transport == "tcp":
            host, port = split_host_port(target, 53)
            return await query_tcp_or_dot(host, port, qname, qtype, edns_size, self.cfg.timeout_sec, use_tls=False)
        if transport == "dot":
            host, port = split_host_port(target, 853)
            return await query_tcp_or_dot(
                host, port, qname, qtype, edns_size, self.cfg.timeout_sec, use_tls=True, ssl_ctx=self.ssl_ctx
            )
        if transport == "doh":
            return await query_doh(target, qname, qtype, edns_size, self.cfg.timeout_sec, ssl_ctx=self.ssl_ctx)
        raise ValueError(f"Unsupported transport: {transport}")

    async def query(
        self,
        transport: str,
        target: str,
        qname: str,
        qtype: int,
        retries: Optional[int] = None,
        edns_size: Optional[int] = None,
    ) -> tuple[DNSResponse, float]:
        max_retries = self.cfg.retries if retries is None else retries
        esize = self.cfg.edns_size if edns_size is None else edns_size
        last_exc: Optional[Exception] = None
        for attempt in range(max_retries + 1):
            await self.limiter.acquire()
            try:
                return await self._query_once(transport, target, qname, qtype, esize)
            except Exception as exc:
                last_exc = exc
                if attempt < max_retries:
                    await asyncio.sleep(0.05 * (attempt + 1))
        assert last_exc is not None
        raise last_exc

    async def probe(self, transport: str, target: str, domains: list[str]) -> ResolverResult:
        # ------------------------------------------------------------------
        # Phase A: Fast Reachability + RA + TXT + EDNS0 + Anti-Hijack Filter
        # ------------------------------------------------------------------
        try:
            base_resp, base_rtt = await self.query(transport, target, self.cfg.control_domain, QTYPE_TXT)
        except Exception as exc:
            err = str(exc) or type(exc).__name__
            return ResolverResult(
                target=target,
                transport=transport,
                ok=False,
                score=0,
                rtt_ms=0.0,
                rcode="ERR",
                ra=False,
                edns_size=0,
                hijacked=False,
                dnstt_ok=False,
                dnstt_live=False,
                slipstream_ok=False,
                burst_pass="0/0",
                jitter_ms=0.0,
                iodine_ok=False,
                null_ok=False,
                cname_ok=False,
                mx_ok=False,
                case_preserved=False,
                tcp_ok=None,
                error=err[:90],
            )

        if base_resp.rcode != RCODE_NOERROR or not base_resp.ra or base_resp.ancount == 0:
            return ResolverResult(
                target=target,
                transport=transport,
                ok=False,
                score=0,
                rtt_ms=round(base_rtt, 1),
                rcode=base_resp.rcode_name,
                ra=base_resp.ra,
                edns_size=base_resp.edns_size,
                hijacked=False,
                dnstt_ok=False,
                dnstt_live=False,
                slipstream_ok=False,
                burst_pass="0/0",
                jitter_ms=0.0,
                iodine_ok=False,
                null_ok=False,
                cname_ok=False,
                mx_ok=False,
                case_preserved=False,
                tcp_ok=None,
                error=f"base failed: rcode={base_resp.rcode_name} ra={base_resp.ra} ans={base_resp.ancount}",
            )

        if self.cfg.require_edns and base_resp.edns_size < 512:
            return ResolverResult(
                target=target,
                transport=transport,
                ok=False,
                score=0,
                rtt_ms=round(base_rtt, 1),
                rcode=base_resp.rcode_name,
                ra=base_resp.ra,
                edns_size=base_resp.edns_size,
                hijacked=False,
                dnstt_ok=False,
                dnstt_live=False,
                slipstream_ok=False,
                burst_pass="0/0",
                jitter_ms=0.0,
                iodine_ok=False,
                null_ok=False,
                cname_ok=False,
                mx_ok=False,
                case_preserved=False,
                tcp_ok=None,
                error=f"EDNS0 too small ({base_resp.edns_size})",
            )

        # Anti-hijack check on guaranteed nonexistent .invalid TLD
        hijacked = False
        if self.cfg.check_hijack:
            bogus = f"{secrets.token_hex(8)}.nonexistent-probe.invalid"
            try:
                hresp, _ = await self.query(transport, target, bogus, QTYPE_A, retries=0)
                if hresp.rcode == RCODE_NOERROR and len(hresp.a_records) > 0:
                    hijacked = True
            except Exception:
                pass

        if hijacked:
            return ResolverResult(
                target=target,
                transport=transport,
                ok=False,
                score=0,
                rtt_ms=round(base_rtt, 1),
                rcode=base_resp.rcode_name,
                ra=base_resp.ra,
                edns_size=base_resp.edns_size,
                hijacked=True,
                dnstt_ok=False,
                dnstt_live=False,
                slipstream_ok=False,
                burst_pass="0/0",
                jitter_ms=0.0,
                iodine_ok=False,
                null_ok=False,
                cname_ok=False,
                mx_ok=False,
                case_preserved=False,
                tcp_ok=None,
                error="DNS hijack detected (.invalid returned A record)",
            )

        # ------------------------------------------------------------------
        # Phase B: Deep Protocol Compatibility Matrix across all domains
        # ------------------------------------------------------------------
        effective_domains = domains if domains else [self.cfg.control_domain]
        has_user_domains = bool(domains)
        domain_details: list[DomainCheckResult] = []
        working_domains: list[str] = []
        live_domains: list[str] = []
        edns_max = base_resp.edns_size

        for dom in effective_domains:
            dres = DomainCheckResult(domain=dom)

            # 1) dnstt long high-entropy TXT forwarding check
            if self.cfg.check_dnstt:
                qname = make_tunnel_qname(dom, strict=self.cfg.strict_labels)
                try:
                    tresp, trtt = await self.query(transport, target, qname, QTYPE_TXT)
                    edns_max = max(edns_max, tresp.edns_size)
                    dres.dnstt_rcode = tresp.rcode_name
                    dres.dnstt_rtt_ms = round(trtt, 1)
                    # Valid tunnel forwarding: RA=1 and either NOERROR (with TXT or empty) or NXDOMAIN
                    # (SERVFAIL / REFUSED / FORMERR means resolver blocked or failed to reach auth NS)
                    if tresp.ra and tresp.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN):
                        dres.dnstt_ok = True
                        if has_user_domains and tresp.rcode == RCODE_NOERROR and len(tresp.txt_records) > 0:
                            dres.dnstt_live = True
                except Exception:
                    dres.dnstt_rcode = "TIMEOUT"

            # 2) Slipstream (QUIC-over-DNS) burst/pipelining & jitter check
            if self.cfg.check_slipstream:
                burst_n = 3
                dres.burst_total = burst_n
                burst_qnames = [make_tunnel_qname(dom, strict=self.cfg.strict_labels) for _ in range(burst_n)]
                coros = [self.query(transport, target, qn, QTYPE_TXT, retries=0) for qn in burst_qnames]
                burst_results = await asyncio.gather(*coros, return_exceptions=True)
                rtts: list[float] = []
                for br in burst_results:
                    if isinstance(br, tuple):
                        bresp, brtt = br
                        edns_max = max(edns_max, bresp.edns_size)
                        if bresp.ra and bresp.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN):
                            dres.burst_ok += 1
                            rtts.append(brtt)
                if len(rtts) >= 2:
                    dres.jitter_ms = round(max(rtts) - min(rtts), 1)
                # Slipstream needs reliable pipelined delivery (at least 2/3, ideally 3/3) + EDNS0
                dres.slipstream_ok = (dres.burst_ok == burst_n) and (edns_max >= 512)

            # 3) iodine / legacy DNS tunnel record types (NULL, CNAME, MX) + 0x20 case preservation
            if self.cfg.check_iodine:
                mixed_qname = randomize_case(f"{secrets.token_hex(6)}.{dom}")
                probes = [
                    ("null", QTYPE_NULL, mixed_qname),
                    ("cname", QTYPE_CNAME, f"{secrets.token_hex(6)}.{dom}"),
                    ("mx", QTYPE_MX, f"{secrets.token_hex(6)}.{dom}"),
                ]
                ires = await asyncio.gather(
                    *(self.query(transport, target, qn, qt, retries=0) for _, qt, qn in probes),
                    return_exceptions=True,
                )
                for (kind, _qt, sent_qn), ir in zip(probes, ires):
                    if isinstance(ir, tuple):
                        resp_i, _ = ir
                        valid_fwd = resp_i.ra and resp_i.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN)
                        if kind == "null":
                            dres.iodine_null_ok = valid_fwd
                            if resp_i.qname_echo and resp_i.qname_echo == sent_qn:
                                dres.case_preserved = True
                        elif kind == "cname":
                            dres.iodine_cname_ok = valid_fwd
                        elif kind == "mx":
                            dres.iodine_mx_ok = valid_fwd

            if dres.dnstt_ok or dres.slipstream_ok:
                working_domains.append(dom)
            if dres.dnstt_live:
                live_domains.append(dom)
            domain_details.append(dres)

        # 4) Optional TCP/53 fallback test for UDP targets
        tcp_ok: Optional[bool] = None
        if self.cfg.check_tcp_fallback and transport == "udp":
            try:
                tcpresp, _ = await self.query("tcp", target, self.cfg.control_domain, QTYPE_TXT, retries=0)
                tcp_ok = tcpresp.ra and tcpresp.rcode == RCODE_NOERROR
            except Exception:
                tcp_ok = False

        # Aggregate across domains
        any_dnstt = any(d.dnstt_ok for d in domain_details) if self.cfg.check_dnstt else True
        any_live = any(d.dnstt_live for d in domain_details)
        any_slip = any(d.slipstream_ok for d in domain_details)
        total_b_ok = sum(d.burst_ok for d in domain_details)
        total_b_all = sum(d.burst_total for d in domain_details)
        jitters = [d.jitter_ms for d in domain_details if d.burst_ok >= 2]
        avg_jitter = round(sum(jitters) / len(jitters), 1) if jitters else 0.0
        any_null = any(d.iodine_null_ok for d in domain_details)
        any_cname = any(d.iodine_cname_ok for d in domain_details)
        any_mx = any(d.iodine_mx_ok for d in domain_details)
        any_case = any(d.case_preserved for d in domain_details)
        any_iodine = any_null or (any_cname and any_mx)

        score = compute_score(
            rtt_ms=base_rtt,
            edns_size=edns_max,
            dnstt_ok=any_dnstt,
            dnstt_live=any_live,
            slipstream_ok=any_slip,
            jitter_ms=avg_jitter,
            iodine_ok=any_iodine,
            null_ok=any_null,
            tcp_ok=tcp_ok,
        )

        # Overall ok: base passed + non-hijacked + if user gave specific domains, at least 1 protocol passed
        overall_ok = True
        if has_user_domains and (self.cfg.check_dnstt or self.cfg.check_slipstream or self.cfg.check_iodine):
            overall_ok = any_dnstt or any_slip or any_iodine

        return ResolverResult(
            target=target,
            transport=transport,
            ok=overall_ok,
            score=score,
            rtt_ms=round(base_rtt, 1),
            rcode=base_resp.rcode_name,
            ra=base_resp.ra,
            edns_size=edns_max,
            hijacked=False,
            dnstt_ok=any_dnstt,
            dnstt_live=any_live,
            slipstream_ok=any_slip,
            burst_pass=f"{total_b_ok}/{total_b_all}" if total_b_all else "-",
            jitter_ms=avg_jitter,
            iodine_ok=any_iodine,
            null_ok=any_null,
            cname_ok=any_cname,
            mx_ok=any_mx,
            case_preserved=any_case,
            tcp_ok=tcp_ok,
            working_domains=working_domains,
            live_domains=live_domains,
            domain_details=[asdict(d) for d in domain_details],
        )


# ---------------------------------------------------------------------------
# Stateful Scan Job Manager (Pause / Resume / Stop / SSE / Disk Persistence)
# ---------------------------------------------------------------------------

class ScanJob:
    def __init__(self, config: ScanConfig, runs_root: Path):
        self.id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(2)
        self.cfg = config
        self.domains = parse_domains_text(config.domains_text)
        self.total = count_targets(config.resolvers_text, config.mode)
        self.tested = 0
        self.working: list[ResolverResult] = []
        self.failed_count = 0
        self.hijacked_count = 0
        self.state = "idle"  # idle | running | paused | done | stopped | error
        self.error_msg = ""
        self.started_at = 0.0
        self.finished_at = 0.0

        self._pause_event = asyncio.Event()
        self._pause_event.set()
        self._stop_event = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

        self.run_dir = Path(config.save_dir) if config.save_dir else (runs_root / self.id)
        self.run_dir.mkdir(parents=True, exist_ok=True)

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def _broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        msg = {"event": event_type, "data": payload}
        dead: list[asyncio.Queue] = []
        for q in list(self._subscribers):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                # Drop oldest progress event to keep live stream responsive
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except Exception:
                    dead.append(q)
        for q in dead:
            self._subscribers.discard(q)

    def snapshot(self) -> dict[str, Any]:
        elapsed = (self.finished_at or time.monotonic()) - self.started_at if self.started_at else 0.0
        rate = self.tested / elapsed if elapsed > 0.2 else 0.0
        rem = max(0, self.total - self.tested)
        eta = rem / rate if rate > 0.1 else 0.0
        return {
            "id": self.id,
            "state": self.state,
            "total": self.total,
            "tested": self.tested,
            "working_count": len(self.working),
            "dnstt_count": sum(1 for r in self.working if r.dnstt_ok),
            "slipstream_count": sum(1 for r in self.working if r.slipstream_ok),
            "iodine_count": sum(1 for r in self.working if r.iodine_ok),
            "failed_count": self.failed_count,
            "hijacked_count": self.hijacked_count,
            "elapsed_sec": round(elapsed, 1),
            "rate_per_sec": round(rate, 1),
            "eta_sec": round(eta, 1),
            "domains": self.domains,
            "run_dir": str(self.run_dir),
            "error": self.error_msg,
        }

    def start(self) -> asyncio.Task:
        self._task = asyncio.create_task(self._run())
        return self._task

    def pause(self) -> None:
        if self.state == "running":
            self._pause_event.clear()
            self.state = "paused"
            self._broadcast("status", self.snapshot())

    def resume(self) -> None:
        if self.state == "paused":
            self.state = "running"
            self._pause_event.set()
            self._broadcast("status", self.snapshot())

    def stop(self) -> None:
        self._stop_event.set()
        self._pause_event.set()
        if self.state in ("running", "paused"):
            self.state = "stopped"
            self._broadcast("status", self.snapshot())

    def _save_exports(self) -> None:
        sorted_w = sorted(self.working, key=lambda r: (-r.score, r.rtt_ms))
        (self.run_dir / "working_all.txt").write_text(
            "\n".join(r.target for r in sorted_w) + ("\n" if sorted_w else ""), encoding="utf-8"
        )
        dnstt_list = [r.target for r in sorted_w if r.dnstt_ok]
        (self.run_dir / "working_dnstt.txt").write_text(
            "\n".join(dnstt_list) + ("\n" if dnstt_list else ""), encoding="utf-8"
        )
        slip_list = [r.target for r in sorted_w if r.slipstream_ok]
        (self.run_dir / "working_slipstream.txt").write_text(
            "\n".join(slip_list) + ("\n" if slip_list else ""), encoding="utf-8"
        )
        iodine_list = [r.target for r in sorted_w if r.iodine_ok]
        (self.run_dir / "working_iodine.txt").write_text(
            "\n".join(iodine_list) + ("\n" if iodine_list else ""), encoding="utf-8"
        )
        (self.run_dir / "results.json").write_text(
            json.dumps(
                {"summary": self.snapshot(), "working": [asdict(r) for r in sorted_w]},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        csv_path = self.run_dir / "results.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow([
                "target", "transport", "score", "rtt_ms", "edns_size",
                "dnstt_ok", "dnstt_live", "slipstream_ok", "burst_pass",
                "jitter_ms", "iodine_ok", "null_ok", "cname_ok", "mx_ok",
                "case_preserved", "tcp_ok", "working_domains",
            ])
            for r in sorted_w:
                w.writerow([
                    r.target, r.transport, r.score, r.rtt_ms, r.edns_size,
                    r.dnstt_ok, r.dnstt_live, r.slipstream_ok, r.burst_pass,
                    r.jitter_ms, r.iodine_ok, r.null_ok, r.cname_ok, r.mx_ok,
                    r.case_preserved, r.tcp_ok, ";".join(r.working_domains),
                ])

    async def _run(self) -> None:
        self.state = "running"
        self.started_at = time.monotonic()
        self._broadcast("status", self.snapshot())

        engine = ProbeEngine(self.cfg)
        live_fh = (self.run_dir / "working_live.txt").open("w", encoding="utf-8")
        try:
            await engine.start()
            workers_n = max(1, min(self.cfg.workers, 512))
            queue: asyncio.Queue[Optional[tuple[str, str]]] = asyncio.Queue(maxsize=workers_n * 3)
            last_prog = time.monotonic()

            async def producer() -> None:
                for item in iter_targets(self.cfg.resolvers_text, self.cfg.mode):
                    if self._stop_event.is_set():
                        break
                    await self._pause_event.wait()
                    if self._stop_event.is_set():
                        break
                    await queue.put(item)
                for _ in range(workers_n):
                    await queue.put(None)

            async def worker() -> None:
                nonlocal last_prog
                while True:
                    item = await queue.get()
                    if item is None:
                        queue.task_done()
                        return
                    if self._stop_event.is_set():
                        queue.task_done()
                        continue
                    await self._pause_event.wait()
                    if self._stop_event.is_set():
                        queue.task_done()
                        continue

                    transport, target = item
                    res = await engine.probe(transport, target, self.domains)
                    self.tested += 1
                    if res.ok:
                        self.working.append(res)
                        live_fh.write(f"{res.target}\n")
                        live_fh.flush()
                        self._broadcast("result", asdict(res))
                    else:
                        self.failed_count += 1
                        if res.hijacked:
                            self.hijacked_count += 1

                    now = time.monotonic()
                    if now - last_prog >= 0.35 or self.tested == self.total:
                        last_prog = now
                        self._broadcast("status", self.snapshot())
                    queue.task_done()

            prod = asyncio.create_task(producer())
            ws = [asyncio.create_task(worker()) for _ in range(workers_n)]
            await prod
            await asyncio.gather(*ws)

            self.finished_at = time.monotonic()
            self.working.sort(key=lambda r: (-r.score, r.rtt_ms))
            self.state = "stopped" if self._stop_event.is_set() else "done"
            self._save_exports()
            self._broadcast("status", self.snapshot())
            self._broadcast("done", self.snapshot())
        except Exception as exc:
            self.finished_at = time.monotonic()
            self.state = "error"
            self.error_msg = str(exc)
            self._broadcast("status", self.snapshot())
        finally:
            live_fh.close()
            engine.close()
