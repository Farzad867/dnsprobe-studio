"""
proxy_engine.py - High-concurrency async multi-protocol proxy tester engine.

Supports native pure-Python + cryptography end-to-end testing for:
  - Shadowsocks (ss://) — AEAD (aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305),
    Shadowsocks 2022 (2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm,
    2022-blake3-chacha20-poly1305), and legacy stream ciphers
    (aes-128/256-cfb, aes-128/256-ctr, chacha20-ietf, rc4-md5, none)
  - SOCKS5 / SOCKS5h (socks5://, socks5h://, socks://) — Auth + CONNECT + UDP Associate
  - SOCKS4 / SOCKS4a (socks4://, socks4a://)
  - HTTP / HTTPS Proxy (http://, https://) — CONNECT tunnel + plain proxy fallback + Basic Auth
  - Trojan (trojan://) — TLS + TCP / WebSocket
  - VLESS (vless://) — TCP / TLS / WebSocket (+ optional xray/sing-box for REALITY/gRPC)
  - VMess AEAD (vmess://) — TCP / TLS / WebSocket (AlterId=0)
  - MTProto Telegram Proxy (tg://proxy, https://t.me/proxy) — Fake-TLS & Obfuscated2 handshake
  - Hysteria2 / TUIC (hy2://, hysteria2://, tuic://) — via optional sing-box/xray or reachability probe
  - Auto Base64 subscription decoding + raw ip:port / ip:port:user:pass parsing
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import tempfile
import time
import uuid
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import parse_qs, unquote, urlparse

from dns_codec import QTYPE_A, build_dns_query, parse_dns_response
from engine import RateLimiter

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB_MODE
    except ImportError:
        _CFB_MODE = modes.CFB

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    _CFB_MODE = None


# ---------------------------------------------------------------------------
# Minimal Verified Pure-Python BLAKE3 (for Shadowsocks 2022 SIP022)
# ---------------------------------------------------------------------------

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_B3_DERIVE_KEY_CONTEXT = 1 << 5
_B3_DERIVE_KEY_MATERIAL = 1 << 6
_M32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _M32)) & _M32


def _b3_g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _M32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _M32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(cv: tuple[int, ...], block_words: list[int], counter: int, block_len: int, flags: int) -> list[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _M32, (counter >> 32) & _M32, block_len, flags,
    ]
    m = list(block_words)
    for _ in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _b3_hash_with_key(data: bytes, key_words: tuple[int, ...], flags: int, out_len: int = 32) -> bytes:
    """BLAKE3 hash supporting arbitrary length inputs (single/multi-chunk)."""
    def compress_chunk(chunk: bytes, chunk_idx: int, is_root: bool) -> tuple[tuple[int, ...], list[int], int, int]:
        cv = key_words
        pos = 0
        n = len(chunk)
        blocks = max(1, (n + 63) // 64)
        last_bw: list[int] = [0] * 16
        last_bl = 0
        last_fl = flags
        for bi in range(blocks):
            blk = chunk[pos : pos + 64]
            pos += 64
            bl = len(blk)
            padded = blk + b"\x00" * (64 - bl)
            bw = list(struct.unpack("<16I", padded))
            fl = flags
            if bi == 0:
                fl |= _B3_CHUNK_START
            if bi == blocks - 1:
                fl |= _B3_CHUNK_END
                if is_root:
                    return cv, bw, bl, fl
                out = _b3_compress(cv, bw, chunk_idx, bl, fl)
                return tuple(out[:8]), bw, bl, fl
            out = _b3_compress(cv, bw, chunk_idx, bl, fl)
            cv = tuple(out[:8])
        return cv, last_bw, last_bl, last_fl

    if len(data) <= 1024:
        cv, bw, bl, fl = compress_chunk(data, 0, True)
        root_out = bytearray()
        ctr = 0
        while len(root_out) < out_len:
            words = _b3_compress(cv, bw, ctr, bl, fl | _B3_ROOT)
            root_out.extend(struct.pack("<16I", *words))
            ctr += 1
        return bytes(root_out[:out_len])

    # Multi-chunk tree
    cv_stack: list[tuple[int, ...]] = []
    chunk_idx = 0
    pos = 0
    while pos < len(data):
        chunk = data[pos : pos + 1024]
        pos += 1024
        cv, _, _, _ = compress_chunk(chunk, chunk_idx, False)
        total_chunks = chunk_idx + 1
        if pos < len(data):
            while total_chunks % 2 == 0:
                left = cv_stack.pop()
                parent_words = list(left) + list(cv)
                cv = tuple(_b3_compress(key_words, parent_words, 0, 64, flags | _B3_PARENT)[:8])
                total_chunks //= 2
        cv_stack.append(cv)
        chunk_idx += 1

    while len(cv_stack) > 2:
        right = cv_stack.pop()
        left = cv_stack.pop()
        parent_words = list(left) + list(right)
        cv = tuple(_b3_compress(key_words, parent_words, 0, 64, flags | _B3_PARENT)[:8])
        cv_stack.append(cv)

    right = cv_stack.pop()
    left = cv_stack.pop()
    parent_words = list(left) + list(right)
    root_out = bytearray()
    ctr = 0
    while len(root_out) < out_len:
        words = _b3_compress(key_words, parent_words, ctr, 64, flags | _B3_PARENT | _B3_ROOT)
        root_out.extend(struct.pack("<16I", *words))
        ctr += 1
    return bytes(root_out[:out_len])


def blake3_hash(data: bytes, out_len: int = 32) -> bytes:
    return _b3_hash_with_key(data, _B3_IV, 0, out_len)


def blake3_derive_key(context: str, key_material: bytes, out_len: int = 32) -> bytes:
    ctx_hash = _b3_hash_with_key(context.encode("utf-8"), _B3_IV, _B3_DERIVE_KEY_CONTEXT, 32)
    ctx_words = struct.unpack("<8I", ctx_hash)
    return _b3_hash_with_key(key_material, ctx_words, _B3_DERIVE_KEY_MATERIAL, out_len)


# ---------------------------------------------------------------------------
# Crypto Helpers (Shadowsocks EVP_BytesToKey, RC4, VMess AEAD KDF, FNV1a)
# ---------------------------------------------------------------------------

def evp_bytes_to_key(password: bytes, key_len: int) -> bytes:
    m: list[bytes] = []
    i = 0
    while len(b"".join(m)) < key_len:
        data = password if i == 0 else m[i - 1] + password
        m.append(hashlib.md5(data).digest())
        i += 1
    return b"".join(m)[:key_len]


class RC4Cipher:
    def __init__(self, key: bytes):
        s = list(range(256))
        j = 0
        kl = len(key)
        for i in range(256):
            j = (j + s[i] + key[i % kl]) & 255
            s[i], s[j] = s[j], s[i]
        self.s = s
        self.i = 0
        self.j = 0

    def process(self, data: bytes) -> bytes:
        s = self.s
        i = self.i
        j = self.j
        out = bytearray(len(data))
        for idx, b in enumerate(data):
            i = (i + 1) & 255
            j = (j + s[i]) & 255
            s[i], s[j] = s[j], s[i]
            out[idx] = b ^ s[(s[i] + s[j]) & 255]
        self.i = i
        self.j = j
        return bytes(out)


def fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


class _RecursiveHMAC:
    """RFC 2104 nested HMAC matching v2ray-core VMess AEAD KDF."""

    block_size = 64

    def __init__(self, key: bytes, inner_factory):
        self.inner_factory = inner_factory
        if len(key) > 64:
            h = inner_factory()
            h.update(key)
            key = h.digest()
        key = key.ljust(64, b"\x00")
        self._ipad = bytes(b ^ 0x36 for b in key)
        self._opad = bytes(b ^ 0x5C for b in key)
        self._inner = inner_factory()
        self._inner.update(self._ipad)

    def update(self, data: bytes) -> None:
        self._inner.update(data)

    def digest(self) -> bytes:
        inner_d = self._inner.digest()
        outer = self.inner_factory()
        outer.update(self._opad)
        outer.update(inner_d)
        return outer.digest()


def vmess_kdf(key: bytes, path: list[bytes]) -> bytes:
    factory = lambda: _RecursiveHMAC(b"VMess AEAD KDF", hashlib.sha256)
    for p in path:
        prev = factory
        factory = lambda p=p, prev=prev: _RecursiveHMAC(p, prev)
    h = factory()
    h.update(key)
    return h.digest()


def vmess_kdf16(key: bytes, path: list[bytes]) -> bytes:
    return vmess_kdf(key, path)[:16]


def aes_ecb_encrypt(key: bytes, block16: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block16) + enc.finalize()


def aes_128_ecb_encrypt(key: bytes, block16: bytes) -> bytes:
    return aes_ecb_encrypt(key, block16)


# ---------------------------------------------------------------------------
# Address Encoding Helpers
# ---------------------------------------------------------------------------

def encode_socks5_addr(host: str, port: int) -> bytes:
    """SOCKS5 / Shadowsocks / Trojan ATYP+ADDR+PORT (1=IPv4, 3=Domain, 4=IPv6)."""
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            return b"\x01" + ip.packed + struct.pack("!H", port)
        return b"\x04" + ip.packed + struct.pack("!H", port)
    except ValueError:
        hb = host.encode("idna")
        return b"\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port)


def encode_vless_vmess_addr(host: str, port: int) -> bytes:
    """VLESS / VMess PORT+ATYP+ADDR (1=IPv4, 2=Domain, 3=IPv6)."""
    p = struct.pack("!H", port)
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            return p + b"\x01" + ip.packed
        return p + b"\x03" + ip.packed
    except ValueError:
        hb = host.encode("idna")
        return p + b"\x02" + bytes([len(hb)]) + hb


def safe_b64decode(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad))


# ---------------------------------------------------------------------------
# Models & Configuration
# ---------------------------------------------------------------------------

@dataclass
class ProxyTarget:
    raw: str
    protocol: str  # ss | socks5 | socks4 | http | https | trojan | vless | vmess | mtproto | hy2 | tuic | auto
    host: str
    port: int
    remark: str = ""
    username: str = ""
    password: str = ""
    method: str = ""
    uuid_str: str = ""
    security: str = "none"  # none | tls | reality
    sni: str = ""
    network: str = "tcp"  # tcp | ws | grpc | xhttp | h2
    ws_path: str = "/"
    ws_host: str = ""
    plugin: str = ""
    secret: str = ""  # MTProto secret
    alpn: str = ""
    flow: str = ""
    allow_insecure: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def display_name(self) -> str:
        base = f"{self.host}:{self.port}"
        return f"{self.remark} ({base})" if self.remark else base

    def detail_label(self) -> str:
        if self.protocol == "ss":
            p = f" + {self.plugin.split(';')[0]}" if self.plugin else ""
            return f"{self.method}{p}"
        if self.protocol in ("vless", "vmess", "trojan"):
            parts = [self.network.upper()]
            if self.security and self.security != "none":
                parts.append(self.security.upper())
            if self.method:
                parts.append(self.method)
            return "/".join(parts)
        if self.protocol == "mtproto":
            if self.secret.lower().startswith("ee"):
                return "Fake-TLS (ee)"
            if self.secret.lower().startswith("dd"):
                return "Padded (dd)"
            return "Standard"
        if self.username:
            return "AUTH"
        return "DIRECT"


@dataclass
class ProxyScanConfig:
    proxies_text: str = ""
    default_scheme: str = "auto"  # auto | socks5 | http | socks4
    range_ports: str = "1080,8080"  # Ports used when a CIDR/range has no explicit port
    test_url: str = "http://cp.cloudflare.com/generate_204"
    workers: int = 64
    rate_qps: float = 120.0
    timeout_sec: float = 5.0
    retries: int = 0
    check_e2e: bool = True
    check_tls: bool = True
    check_trace: bool = True
    check_udp: bool = False
    check_speed: bool = False
    check_jitter: bool = False
    insecure_tls: bool = True
    external_core: str = "auto"  # auto | none | /path/to/xray_or_singbox
    save_dir: Optional[str] = None


@dataclass
class ProxyResult:
    raw: str
    protocol: str
    detected_protocol: str
    host: str
    port: int
    remark: str
    detail: str
    ok: bool
    verify_level: str  # e2e | handshake | tcp_only | fail
    score: int
    tcp_ms: float
    ttfb_ms: float
    jitter_ms: float
    http_status: int
    tls_ok: Optional[bool]
    udp_ok: Optional[bool]
    exit_ip: str
    exit_country: str
    exit_colo: str
    speed_kbps: float
    used_core: str
    error: str = ""


# ---------------------------------------------------------------------------
# Capabilities Detection (crypto + optional xray / sing-box)
# ---------------------------------------------------------------------------

def detect_capabilities(custom_core: str = "auto") -> dict[str, Any]:
    xray_path = shutil.which("xray")
    singbox_path = shutil.which("sing-box")
    custom_valid = None
    if custom_core and custom_core not in ("auto", "none"):
        if Path(custom_core).is_file():
            custom_valid = custom_core
    return {
        "has_crypto": HAS_CRYPTO,
        "native_protocols": [
            "ss (AEAD + SS-2022 + Stream)" if HAS_CRYPTO else "ss (requires cryptography)",
            "socks5 (TCP + Auth + UDP)",
            "socks4 / socks4a",
            "http / https",
            "trojan (TCP + WS)",
            "vless (TCP + TLS + WS)",
            "vmess (AEAD TCP + TLS + WS)" if HAS_CRYPTO else "vmess (requires cryptography)",
            "mtproto (Fake-TLS + Obfuscated2)",
        ],
        "xray_path": xray_path or "",
        "singbox_path": singbox_path or "",
        "custom_core": custom_valid or "",
        "has_external_core": bool(custom_valid or singbox_path or xray_path),
    }


# ---------------------------------------------------------------------------
# Subscription / Multi-Protocol URI Parser
# ---------------------------------------------------------------------------

_SCHEME_RE = re.compile(
    r"^(ss|socks5h?|socks4a?|socks|https?|trojan|vless|vmess|tg|hy2|hysteria2|tuic)://",
    re.IGNORECASE,
)


def maybe_decode_subscription(text: str) -> str:
    """If the pasted text is a Base64-encoded subscription blob, decode it into lines."""
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return ""
    # Already has obvious proxy URIs or IP:PORT lines?
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if len(lines) == 1 and "://" not in lines[0] and ":" not in lines[0] and len(lines[0]) >= 16:
        try:
            decoded = safe_b64decode(lines[0]).decode("utf-8", errors="strict")
            if "://" in decoded or "\n" in decoded:
                return decoded
        except Exception:
            pass
    # Also handle multi-line wrapped base64 subscription
    joined = "".join(lines)
    if "://" not in joined and ":" not in joined and len(joined) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_\-]+", joined):
        try:
            decoded = safe_b64decode(joined).decode("utf-8", errors="strict")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return text


def _parse_ss_uri(line: str) -> Optional[ProxyTarget]:
    """Parse SIP002 and Legacy Shadowsocks URIs (ss://...)."""
    body = line[5:]
    remark = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        remark = unquote(frag).strip()

    query_str = ""
    if "?" in body:
        body, query_str = body.split("?", 1)
    qs = parse_qs(query_str)
    plugin = (qs.get("plugin") or [""])[0]

    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = unquote(userinfo)
        if ":" in userinfo and not _looks_like_ss_b64(userinfo):
            method, password = userinfo.split(":", 1)
        else:
            try:
                dec = safe_b64decode(userinfo).decode("utf-8")
                if ":" in dec:
                    method, password = dec.split(":", 1)
                else:
                    return None
            except Exception:
                if ":" in userinfo:
                    method, password = userinfo.split(":", 1)
                else:
                    return None
        host, port = _split_hostport(hostport.rstrip("/"))
    else:
        # Legacy ss://BASE64(method:password@host:port)
        try:
            dec = safe_b64decode(body.rstrip("/")).decode("utf-8")
        except Exception:
            return None
        if "@" not in dec:
            return None
        userinfo, hostport = dec.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        host, port = _split_hostport(hostport)

    if not host or not (1 <= port <= 65535) or not method:
        return None
    return ProxyTarget(
        raw=line,
        protocol="ss",
        host=host,
        port=port,
        remark=remark,
        method=method.strip().lower(),
        password=password,
        plugin=plugin,
    )


def _looks_like_ss_b64(userinfo: str) -> bool:
    """Distinguish ss-2022 plain `2022-blake3-aes-128-gcm:base64key` from full base64 userinfo."""
    low = userinfo.lower()
    known_prefixes = (
        "aes-", "chacha20", "2022-blake3-", "rc4-md5", "xchacha20", "none:", "plain:",
    )
    if any(low.startswith(p) for p in known_prefixes):
        return False
    return ":" not in userinfo


def _split_hostport(hp: str) -> tuple[str, int]:
    hp = hp.strip()
    if hp.startswith("["):
        end = hp.find("]")
        if end == -1:
            return "", 0
        host = hp[1:end]
        rest = hp[end + 1 :]
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return host, 0
        return host, 0
    if ":" in hp:
        h, p = hp.rsplit(":", 1)
        try:
            return h.strip(), int(p.strip())
        except ValueError:
            return "", 0
    return "", 0


def _parse_vmess_uri(line: str) -> Optional[ProxyTarget]:
    payload = line[8:].strip()
    if "#" in payload:
        payload = payload.split("#", 1)[0]
    try:
        cfg = json.loads(safe_b64decode(payload).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(cfg, dict):
        return None
    host = str(cfg.get("add") or "").strip()
    try:
        port = int(cfg.get("port") or 0)
    except (ValueError, TypeError):
        return None
    uid = str(cfg.get("id") or "").strip()
    if not host or not (1 <= port <= 65535) or not uid:
        return None
    net = str(cfg.get("net") or "tcp").lower()
    tls_val = str(cfg.get("tls") or "").lower()
    sec = "tls" if tls_val in ("tls", "1", "true") else "none"
    sni = str(cfg.get("sni") or cfg.get("host") or host).strip()
    ws_host = str(cfg.get("host") or sni or host).strip()
    ws_path = str(cfg.get("path") or "/").strip() or "/"
    scy = str(cfg.get("scy") or "auto").lower()
    remark = str(cfg.get("ps") or "").strip()
    return ProxyTarget(
        raw=line,
        protocol="vmess",
        host=host,
        port=port,
        remark=remark,
        uuid_str=uid,
        method=scy,
        security=sec,
        sni=sni,
        network=net,
        ws_path=ws_path,
        ws_host=ws_host,
        alpn=str(cfg.get("alpn") or ""),
        extra={"aid": int(cfg.get("aid") or 0), "type": str(cfg.get("type") or "none")},
    )


def _parse_vless_uri(line: str) -> Optional[ProxyTarget]:
    parsed = urlparse(line)
    host = parsed.hostname or ""
    port = parsed.port or 443
    uid = unquote(parsed.username or "").strip()
    if not host or not uid or not (1 <= port <= 65535):
        return None
    qs = parse_qs(parsed.query)
    q1 = lambda k, d="": (qs.get(k) or [d])[0]
    sec = q1("security", "none").lower()
    net = q1("type", "tcp").lower()
    sni = q1("sni") or q1("host") or host
    ws_host = q1("host") or sni or host
    ws_path = unquote(q1("path", "/")) or "/"
    allow_ins = q1("allowInsecure", "0") in ("1", "true", "True")
    return ProxyTarget(
        raw=line,
        protocol="vless",
        host=host,
        port=port,
        remark=unquote(parsed.fragment or "").strip(),
        uuid_str=uid,
        security=sec,
        sni=sni,
        network=net,
        ws_path=ws_path,
        ws_host=ws_host,
        alpn=q1("alpn"),
        flow=q1("flow"),
        allow_insecure=allow_ins,
        extra={
            "pbk": q1("pbk"),
            "sid": q1("sid"),
            "fp": q1("fp"),
            "serviceName": q1("serviceName"),
        },
    )


def _parse_trojan_uri(line: str) -> Optional[ProxyTarget]:
    parsed = urlparse(line)
    host = parsed.hostname or ""
    port = parsed.port or 443
    pwd = unquote(parsed.username or "")
    if not host or not pwd or not (1 <= port <= 65535):
        return None
    qs = parse_qs(parsed.query)
    q1 = lambda k, d="": (qs.get(k) or [d])[0]
    net = q1("type", "tcp").lower()
    sec = q1("security", "tls").lower() or "tls"
    sni = q1("sni") or q1("peer") or q1("host") or host
    ws_host = q1("host") or sni or host
    ws_path = unquote(q1("path", "/")) or "/"
    allow_ins = q1("allowInsecure", "0") in ("1", "true", "True")
    return ProxyTarget(
        raw=line,
        protocol="trojan",
        host=host,
        port=port,
        remark=unquote(parsed.fragment or "").strip(),
        password=pwd,
        security=sec,
        sni=sni,
        network=net,
        ws_path=ws_path,
        ws_host=ws_host,
        alpn=q1("alpn"),
        allow_insecure=allow_ins,
    )


def _parse_mtproto_uri(line: str) -> Optional[ProxyTarget]:
    parsed = urlparse(line)
    qs = parse_qs(parsed.query)
    q1 = lambda k, d="": (qs.get(k) or [d])[0]
    host = q1("server").strip()
    try:
        port = int(q1("port", "0"))
    except ValueError:
        return None
    secret = q1("secret").strip()
    if not host or not (1 <= port <= 65535) or not secret:
        return None
    return ProxyTarget(
        raw=line,
        protocol="mtproto",
        host=host,
        port=port,
        remark=unquote(parsed.fragment or "").strip() or "Telegram MTProto",
        secret=secret,
    )


def _parse_standard_proxy_uri(line: str) -> Optional[ProxyTarget]:
    parsed = urlparse(line)
    scheme = parsed.scheme.lower()
    if scheme in ("socks", "socks5", "socks5h"):
        proto = "socks5"
        def_port = 1080
    elif scheme in ("socks4", "socks4a"):
        proto = "socks4"
        def_port = 1080
    elif scheme == "https":
        # Check if it's a Telegram proxy link
        if (parsed.hostname or "").lower() in ("t.me", "telegram.me") and parsed.path.rstrip("/") == "/proxy":
            return _parse_mtproto_uri(line)
        proto = "https"
        def_port = 443
    elif scheme == "http":
        proto = "http"
        def_port = 8080
    elif scheme in ("hy2", "hysteria2"):
        proto = "hy2"
        def_port = 443
    elif scheme == "tuic":
        proto = "tuic"
        def_port = 443
    else:
        return None

    host = parsed.hostname or ""
    port = parsed.port or def_port
    if not host or not (1 <= port <= 65535):
        return None
    qs = parse_qs(parsed.query)
    sni = (qs.get("sni") or [""])[0] or host
    return ProxyTarget(
        raw=line,
        protocol=proto,
        host=host,
        port=port,
        remark=unquote(parsed.fragment or "").strip(),
        username=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
        security="tls" if proto in ("https", "hy2", "tuic") else "none",
        sni=sni,
    )


def parse_proxy_line(raw_line: str, default_scheme: str = "auto") -> Optional[ProxyTarget]:
    line = raw_line.lstrip("\ufeff").strip()
    if not line or line.startswith("#") or line.startswith("//"):
        return None

    low = line.lower()
    if low.startswith("ss://"):
        return _parse_ss_uri(line)
    if low.startswith("vmess://"):
        return _parse_vmess_uri(line)
    if low.startswith("vless://"):
        return _parse_vless_uri(line)
    if low.startswith("trojan://"):
        return _parse_trojan_uri(line)
    if low.startswith("tg://proxy"):
        return _parse_mtproto_uri(line)
    if _SCHEME_RE.match(line):
        return _parse_standard_proxy_uri(line)

    # Bare formats:
    #   ip:port
    #   ip:port:user:pass
    #   user:pass@ip:port
    #   ip:port # remark
    clean = line.split("#", 1)[0].strip()
    remark = line.split("#", 1)[1].strip() if "#" in line else ""
    if not clean:
        return None

    user, pwd = "", ""
    if "@" in clean:
        auth, hostport = clean.rsplit("@", 1)
        if ":" in auth:
            user, pwd = auth.split(":", 1)
        else:
            user = auth
        host, port = _split_hostport(hostport)
    else:
        parts = clean.split(":")
        if len(parts) == 2:
            host, port = _split_hostport(clean)
        elif len(parts) == 4 and parts[1].isdigit():
            host, port, user, pwd = parts[0].strip(), int(parts[1]), parts[2], parts[3]
        elif clean.startswith("["):
            host, port = _split_hostport(clean)
        else:
            return None

    if not host or not (1 <= port <= 65535):
        return None
    scheme = default_scheme if default_scheme in ("auto", "socks5", "socks4", "http", "https") else "auto"
    raw_uri = line if scheme == "auto" else f"{scheme}://{f'{user}:{pwd}@' if user else ''}{host}:{port}"
    return ProxyTarget(
        raw=raw_uri,
        protocol=scheme,
        host=host,
        port=port,
        remark=remark,
        username=user,
        password=pwd,
    )


# ---------------------------------------------------------------------------
# CIDR / IP-Range Helpers (Streaming O(1) RAM)
# ---------------------------------------------------------------------------

_CIDR_RE = re.compile(r"^([0-9a-fA-F:.]+/\d{1,3})$")
_DASH_IP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$")
_RANGE_URI_RE = re.compile(
    r"^(?P<scheme>ss|socks5h?|socks4a?|socks|https?)://(?:(?P<auth>[^/@#?]+)@)?(?P<host>(?:\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})|(?:\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}))(?::(?P<ports>[0-9,-]+))?(?:\?(?P<query>[^#]*))?(?:#(?P<frag>.*))?$",
    re.IGNORECASE,
)


def parse_ports_spec(ports_str: str, fallback: Optional[list[int]] = None) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    for part in re.split(r"[\s,;]+", str(ports_str or "").strip()):
        if not part:
            continue
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                pa, pb = int(a), int(b)
                if 1 <= pa <= pb <= 65535 and (pb - pa) <= 32:
                    for p in range(pa, pb + 1):
                        if p not in seen:
                            seen.add(p)
                            ports.append(p)
            except ValueError:
                pass
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535 and p not in seen:
                seen.add(p)
                ports.append(p)
        if len(ports) >= 32:
            break
    if not ports:
        return list(fallback) if fallback else [1080, 8080]
    return ports[:32]


def _host_range_count(host_spec: str) -> int:
    s = host_spec.strip()
    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
            return net.num_addresses if net.num_addresses <= 2 else (net.num_addresses - 2)
        except ValueError:
            return 0
    m = _DASH_IP_RE.match(s)
    if m:
        try:
            a = ipaddress.IPv4Address(m.group(1))
            b = ipaddress.IPv4Address(m.group(2))
            return (int(b) - int(a) + 1) if b >= a else 0
        except ValueError:
            return 0
    return 0


def _iter_host_range(host_spec: str) -> Iterator[str]:
    s = host_spec.strip()
    if "/" in s:
        net = ipaddress.ip_network(s, strict=False)
        it = net if net.num_addresses <= 2 else net.hosts()
        for ip in it:
            yield str(ip)
        return
    m = _DASH_IP_RE.match(s)
    if m:
        a = int(ipaddress.IPv4Address(m.group(1)))
        b = int(ipaddress.IPv4Address(m.group(2)))
        for n in range(a, b + 1):
            yield str(ipaddress.IPv4Address(n))


def _is_host_range(host_spec: str) -> bool:
    return _host_range_count(host_spec) > 0


def _parse_range_line(
    raw_line: str,
    default_scheme: str,
    default_ports: list[int],
) -> Optional[tuple[str, str, list[int], str, str, str, str, str]]:
    """
    Parse a CIDR or IP-dash range line.
    Returns (protocol, host_range, ports, username, password, method, plugin, remark) or None.
    """
    line = raw_line.lstrip("\ufeff").strip()
    if not line or line.startswith("#") or line.startswith("//"):
        return None

    # 1) Scheme-prefixed range: socks5://[user:pass@]192.168.1.0/24[:1080,1081][#tag]
    #    or ss://method:pass@192.168.1.0/24:8388
    m = _RANGE_URI_RE.match(line)
    if m:
        sc = m.group("scheme").lower()
        auth = unquote(m.group("auth") or "")
        hrange = m.group("host")
        if not _is_host_range(hrange):
            return None
        ports_raw = m.group("ports")
        qs = parse_qs(m.group("query") or "")
        plugin = (qs.get("plugin") or [""])[0]
        remark = unquote(m.group("frag") or "").strip()

        if sc == "ss":
            if not auth:
                return None
            if ":" in auth and not _looks_like_ss_b64(auth):
                method, password = auth.split(":", 1)
            else:
                try:
                    dec = safe_b64decode(auth).decode("utf-8")
                    if ":" not in dec:
                        return None
                    method, password = dec.split(":", 1)
                except Exception:
                    return None
            ports = parse_ports_spec(ports_raw, fallback=[8388]) if ports_raw else [8388]
            return ("ss", hrange, ports, "", password, method.strip().lower(), plugin, remark)

        if sc in ("socks", "socks5", "socks5h"):
            proto, def_p = "socks5", [1080]
        elif sc in ("socks4", "socks4a"):
            proto, def_p = "socks4", [1080]
        elif sc == "https":
            proto, def_p = "https", [443]
        else:
            proto, def_p = "http", [8080]

        user, pwd = ("", "")
        if auth:
            if ":" in auth:
                user, pwd = auth.split(":", 1)
            else:
                user = auth
        ports = parse_ports_spec(ports_raw, fallback=def_p) if ports_raw else def_p
        return (proto, hrange, ports, user, pwd, "", "", remark)

    # 2) Bare CIDR or Dash range:
    #    192.168.1.0/24
    #    192.168.1.0/24:1080
    #    192.168.1.0/24:1080,8080
    #    192.168.1.0/24:1080:user:pass
    #    user:pass@192.168.1.0/24:1080
    #    192.168.1.1-192.168.1.50[:1080,8080]
    if "://" in line:
        return None
    clean = line.split("#", 1)[0].strip()
    remark = line.split("#", 1)[1].strip() if "#" in line else ""
    if not clean:
        return None

    user, pwd = "", ""
    if "@" in clean:
        auth, rest = clean.rsplit("@", 1)
        if ":" in auth:
            user, pwd = auth.split(":", 1)
        else:
            user = auth
        clean = rest

    # Check bare CIDR/dash without port
    if _is_host_range(clean):
        scheme = default_scheme if default_scheme in ("auto", "socks5", "socks4", "http", "https") else "auto"
        return (scheme, clean, default_ports, user, pwd, "", "", remark)

    # Check <range>:<ports> or <range>:<port>:<user>:<pass>
    parts = clean.split(":")
    if len(parts) == 2 and _is_host_range(parts[0]):
        ports = parse_ports_spec(parts[1], fallback=default_ports)
        scheme = default_scheme if default_scheme in ("auto", "socks5", "socks4", "http", "https") else "auto"
        return (scheme, parts[0], ports, user, pwd, "", "", remark)
    if len(parts) == 4 and _is_host_range(parts[0]) and parts[1].isdigit():
        ports = parse_ports_spec(parts[1], fallback=default_ports)
        scheme = default_scheme if default_scheme in ("auto", "socks5", "socks4", "http", "https") else "auto"
        return (scheme, parts[0], ports, parts[2], parts[3], "", "", remark)

    return None


def _build_concrete_uri(
    proto: str,
    ip: str,
    port: int,
    username: str,
    password: str,
    method: str,
    plugin: str,
    remark: str,
) -> str:
    frag = f"#{remark}" if remark else ""
    if proto == "ss":
        b64 = base64.b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii")
        q = f"?plugin={plugin}" if plugin else ""
        return f"ss://{b64}@{ip}:{port}{q}{frag}"
    auth = f"{username}:{password}@" if (username or password) else ""
    if proto == "auto":
        return f"{auth}{ip}:{port}{frag}"
    return f"{proto}://{auth}{ip}:{port}{frag}"


def iter_proxy_targets(
    text: str,
    default_scheme: str = "auto",
    range_ports: str = "1080,8080",
) -> Iterator[ProxyTarget]:
    """Stream ProxyTarget objects with O(1) RAM even for large CIDR ranges."""
    decoded = maybe_decode_subscription(text)
    def_ports = parse_ports_spec(range_ports, fallback=[1080, 8080])
    seen_singles: set[str] = set()

    for raw in decoded.splitlines():
        r_spec = _parse_range_line(raw, default_scheme=default_scheme, default_ports=def_ports)
        if r_spec is not None:
            proto, hrange, ports, user, pwd, method, plugin, remark = r_spec
            for ip in _iter_host_range(hrange):
                for port in ports:
                    concrete = _build_concrete_uri(proto, ip, port, user, pwd, method, plugin, remark)
                    yield ProxyTarget(
                        raw=concrete,
                        protocol=proto,
                        host=ip,
                        port=port,
                        remark=remark,
                        username=user,
                        password=pwd,
                        method=method,
                        plugin=plugin,
                        security="tls" if proto == "https" else "none",
                        sni=ip if proto == "https" else "",
                    )
            continue

        item = parse_proxy_line(raw, default_scheme=default_scheme)
        if item is None:
            continue
        dedup_key = f"{item.protocol}|{item.host}|{item.port}|{item.method}|{item.password}|{item.uuid_str}|{item.username}|{item.secret}|{item.ws_path}"
        if dedup_key not in seen_singles:
            seen_singles.add(dedup_key)
            yield item


def parse_proxy_list(
    text: str,
    default_scheme: str = "auto",
    range_ports: str = "1080,8080",
) -> list[ProxyTarget]:
    return list(iter_proxy_targets(text, default_scheme=default_scheme, range_ports=range_ports))


def summarize_proxy_list(
    text: str,
    default_scheme: str = "auto",
    range_ports: str = "1080,8080",
) -> dict[str, Any]:
    """Compute total target count & protocol breakdown in O(lines) time without expanding CIDRs."""
    decoded = maybe_decode_subscription(text)
    def_ports = parse_ports_spec(range_ports, fallback=[1080, 8080])
    counts: dict[str, int] = {}
    range_lines = 0
    seen_singles: set[str] = set()
    total = 0

    for raw in decoded.splitlines():
        r_spec = _parse_range_line(raw, default_scheme=default_scheme, default_ports=def_ports)
        if r_spec is not None:
            proto, hrange, ports, *_ = r_spec
            n = _host_range_count(hrange) * len(ports)
            if n > 0:
                total += n
                range_lines += 1
                counts[proto] = counts.get(proto, 0) + n
            continue

        item = parse_proxy_line(raw, default_scheme=default_scheme)
        if item is None:
            continue
        dedup_key = f"{item.protocol}|{item.host}|{item.port}|{item.method}|{item.password}|{item.uuid_str}|{item.username}|{item.secret}|{item.ws_path}"
        if dedup_key not in seen_singles:
            seen_singles.add(dedup_key)
            total += 1
            counts[item.protocol] = counts.get(item.protocol, 0) + 1

    return {"total": total, "by_protocol": counts, "range_lines": range_lines}


# ---------------------------------------------------------------------------
# Stream Abstraction + Minimal RFC 6455 WebSocket Transport
# ---------------------------------------------------------------------------

class BaseByteStream:
    async def write(self, data: bytes) -> None:
        raise NotImplementedError

    async def read(self, n: int = 65536) -> bytes:
        raise NotImplementedError

    async def readexactly(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = await self.read(n - len(buf))
            if not chunk:
                raise EOFError(f"Expected {n} bytes, got {len(buf)}")
            buf.extend(chunk)
        return bytes(buf)

    async def close(self) -> None:
        pass


class TCPStream(BaseByteStream):
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer

    async def write(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def read(self, n: int = 65536) -> bytes:
        return await self.reader.read(n)

    async def readexactly(self, n: int) -> bytes:
        return await self.reader.readexactly(n)

    async def close(self) -> None:
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass


class WebSocketStream(BaseByteStream):
    """Lightweight RFC 6455 client binary WebSocket stream for VLESS/Trojan/VMess over WS."""

    def __init__(self, inner: TCPStream):
        self.inner = inner
        self._buf = bytearray()

    @classmethod
    async def connect(
        cls,
        inner: TCPStream,
        host_header: str,
        path: str,
        timeout: float,
    ) -> "WebSocketStream":
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        path = path if path.startswith("/") else "/" + path
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"User-Agent: Mozilla/5.0\r\n\r\n"
        ).encode("ascii")
        await asyncio.wait_for(inner.write(req), timeout=timeout)
        raw_head = await asyncio.wait_for(inner.reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        status_line = raw_head.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        if "101" not in status_line:
            raise ValueError(f"WS upgrade failed: {status_line[:60]}")
        return cls(inner)

    async def write(self, data: bytes) -> None:
        # Masked binary frame (opcode=0x02, FIN=1)
        length = len(data)
        mask = os.urandom(4)
        header = bytearray([0x82])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        await self.inner.write(bytes(header) + masked)

    async def _read_frame(self) -> bytes:
        while True:
            try:
                hdr = await self.inner.readexactly(2)
            except (asyncio.IncompleteReadError, EOFError) as exc:
                if not getattr(exc, "partial", b""):
                    return b""
                raise
            opcode = hdr[0] & 0x0F
            masked = bool(hdr[1] & 0x80)
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", await self.inner.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", await self.inner.readexactly(8))[0]
            mask = await self.inner.readexactly(4) if masked else b""
            payload = await self.inner.readexactly(length) if length else b""
            if masked:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x08:  # Close
                return b""
            if opcode == 0x09:  # Ping -> Pong
                pong_mask = os.urandom(4)
                p = bytes(b ^ pong_mask[i & 3] for i, b in enumerate(payload))
                await self.inner.write(bytes([0x8A, 0x80 | min(len(p), 125)]) + pong_mask + p[:125])
                continue
            if opcode == 0x0A:  # Pong
                continue
            return payload

    async def read(self, n: int = 65536) -> bytes:
        if not self._buf:
            frame = await self._read_frame()
            if not frame:
                return b""
            self._buf.extend(frame)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def close(self) -> None:
        await self.inner.close()


# ---------------------------------------------------------------------------
# Shadowsocks AEAD / SS-2022 / Stream Tunnel Wrapper
# ---------------------------------------------------------------------------

SS_AEAD_SPECS: dict[str, tuple[int, str]] = {
    "aes-128-gcm": (16, "aesgcm"),
    "aes-256-gcm": (32, "aesgcm"),
    "chacha20-ietf-poly1305": (32, "chacha"),
    "chacha20-poly1305": (32, "chacha"),
}

SS_2022_SPECS: dict[str, tuple[int, str]] = {
    "2022-blake3-aes-128-gcm": (16, "aesgcm"),
    "2022-blake3-aes-256-gcm": (32, "aesgcm"),
    "2022-blake3-chacha20-poly1305": (32, "chacha"),
}

SS_STREAM_SPECS: dict[str, tuple[int, int]] = {
    "aes-128-cfb": (16, 16),
    "aes-256-cfb": (32, 16),
    "aes-128-ctr": (16, 16),
    "aes-256-ctr": (32, 16),
    "chacha20-ietf": (32, 12),
    "rc4-md5": (16, 16),
    "none": (0, 0),
    "plain": (0, 0),
}


def _make_aead(kind: str, key: bytes):
    return AESGCM(key) if kind == "aesgcm" else ChaCha20Poly1305(key)


class ShadowsocksAEADStream(BaseByteStream):
    """Native Shadowsocks Classic AEAD (SIP004) stream."""

    def __init__(self, inner: BaseByteStream, method: str, password: str, dst_host: str, dst_port: int):
        if not HAS_CRYPTO:
            raise RuntimeError("Python cryptography library is required for Shadowsocks")
        key_len, kind = SS_AEAD_SPECS[method]
        self.inner = inner
        self.key_len = key_len
        self.kind = kind
        self.master_key = evp_bytes_to_key(password.encode("utf-8"), key_len)
        self.dst_addr = encode_socks5_addr(dst_host, dst_port)

        self._tx_salt = os.urandom(key_len)
        tx_subkey = HKDF(algorithm=hashes.SHA1(), length=key_len, salt=self._tx_salt, info=b"ss-subkey").derive(
            self.master_key
        )
        self._enc = _make_aead(kind, tx_subkey)
        self._tx_nonce = 0
        self._sent_header = False

        self._dec = None
        self._rx_nonce = 0
        self._rx_buf = bytearray()

    def _next_tx_nonce(self) -> bytes:
        n = struct.pack("<Q", self._tx_nonce) + b"\x00\x00\x00\x00"
        self._tx_nonce += 1
        return n

    def _next_rx_nonce(self) -> bytes:
        n = struct.pack("<Q", self._rx_nonce) + b"\x00\x00\x00\x00"
        self._rx_nonce += 1
        return n

    def _encrypt_chunks(self, payload: bytes) -> bytes:
        out = bytearray()
        pos = 0
        while pos < len(payload):
            chunk = payload[pos : pos + 0x3FFF]
            pos += len(chunk)
            enc_len = self._enc.encrypt(self._next_tx_nonce(), struct.pack("!H", len(chunk)), None)
            enc_body = self._enc.encrypt(self._next_tx_nonce(), chunk, None)
            out.extend(enc_len)
            out.extend(enc_body)
        return bytes(out)

    async def write(self, data: bytes) -> None:
        if not self._sent_header:
            self._sent_header = True
            pkt = self._tx_salt + self._encrypt_chunks(self.dst_addr + data)
            await self.inner.write(pkt)
        elif data:
            await self.inner.write(self._encrypt_chunks(data))

    async def read(self, n: int = 65536) -> bytes:
        if self._rx_buf:
            out = bytes(self._rx_buf[:n])
            del self._rx_buf[:n]
            return out
        if self._dec is None:
            rx_salt = await self.inner.readexactly(self.key_len)
            rx_subkey = HKDF(algorithm=hashes.SHA1(), length=self.key_len, salt=rx_salt, info=b"ss-subkey").derive(
                self.master_key
            )
            self._dec = _make_aead(self.kind, rx_subkey)
        try:
            enc_len = await self.inner.readexactly(18)  # 2 + 16 tag
        except (asyncio.IncompleteReadError, EOFError) as exc:
            if not getattr(exc, "partial", b""):
                return b""
            raise
        plen = struct.unpack("!H", self._dec.decrypt(self._next_rx_nonce(), enc_len, None))[0] & 0x3FFF
        enc_body = await self.inner.readexactly(plen + 16)
        plain = self._dec.decrypt(self._next_rx_nonce(), enc_body, None)
        self._rx_buf.extend(plain)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    async def close(self) -> None:
        await self.inner.close()


class Shadowsocks2022Stream(BaseByteStream):
    """Native Shadowsocks 2022 (SIP022 BLAKE3 AEAD) stream."""

    def __init__(self, inner: BaseByteStream, method: str, password: str, dst_host: str, dst_port: int):
        if not HAS_CRYPTO:
            raise RuntimeError("Python cryptography library is required for Shadowsocks 2022")
        key_len, kind = SS_2022_SPECS[method]
        self.inner = inner
        self.key_len = key_len
        self.kind = kind
        # Support single PSK or colon-separated iPSK:uPSK (SIP022 Extensible Identity Header)
        psk_parts = [p for p in password.split(":") if p]
        self.psks = [safe_b64decode(p) for p in psk_parts]
        if not self.psks or any(len(p) != key_len for p in self.psks):
            raise ValueError(f"SS-2022 PSK length mismatch (expected {key_len} bytes)")
        self.psk = self.psks[-1]
        self.dst_addr = encode_socks5_addr(dst_host, dst_port)

        self._tx_salt = os.urandom(key_len)
        tx_subkey = blake3_derive_key("shadowsocks 2022 session subkey", self.psk + self._tx_salt, key_len)
        self._enc = _make_aead(kind, tx_subkey)
        self._tx_nonce = 0
        self._sent_header = False

        self._dec = None
        self._rx_nonce = 0
        self._rx_buf = bytearray()

    def _build_eih(self) -> bytes:
        if len(self.psks) <= 1 or self.kind != "aesgcm":
            return b""
        out = bytearray()
        salt16 = self._tx_salt[:16]
        for i in range(len(self.psks) - 1):
            ipsk = self.psks[i]
            next_hash = blake3_hash(self.psks[i + 1], 16)
            xored = bytes(a ^ b for a, b in zip(next_hash, salt16))
            out.extend(aes_ecb_encrypt(ipsk, xored))
        return bytes(out)

    def _next_tx_nonce(self) -> bytes:
        n = struct.pack("<Q", self._tx_nonce) + b"\x00\x00\x00\x00"
        self._tx_nonce += 1
        return n

    def _next_rx_nonce(self) -> bytes:
        n = struct.pack("<Q", self._rx_nonce) + b"\x00\x00\x00\x00"
        self._rx_nonce += 1
        return n

    async def write(self, data: bytes) -> None:
        if not self._sent_header:
            self._sent_header = True
            pad_len = 0 if data else 16
            var_hdr = self.dst_addr + struct.pack("!H", pad_len) + os.urandom(pad_len) + data[:16000]
            rest = data[16000:]
            fixed_hdr = struct.pack("!BQH", 0x00, int(time.time()), len(var_hdr))
            enc_fixed = self._enc.encrypt(self._next_tx_nonce(), fixed_hdr, None)
            enc_var = self._enc.encrypt(self._next_tx_nonce(), var_hdr, None)
            pkt = bytearray(self._tx_salt)
            pkt.extend(self._build_eih())
            pkt.extend(enc_fixed)
            pkt.extend(enc_var)
            pos = 0
            while pos < len(rest):
                ch = rest[pos : pos + 0xFFFF]
                pos += len(ch)
                pkt.extend(self._enc.encrypt(self._next_tx_nonce(), struct.pack("!H", len(ch)), None))
                pkt.extend(self._enc.encrypt(self._next_tx_nonce(), ch, None))
            await self.inner.write(bytes(pkt))
        elif data:
            out = bytearray()
            pos = 0
            while pos < len(data):
                ch = data[pos : pos + 0xFFFF]
                pos += len(ch)
                out.extend(self._enc.encrypt(self._next_tx_nonce(), struct.pack("!H", len(ch)), None))
                out.extend(self._enc.encrypt(self._next_tx_nonce(), ch, None))
            await self.inner.write(bytes(out))

    async def read(self, n: int = 65536) -> bytes:
        if self._rx_buf:
            out = bytes(self._rx_buf[:n])
            del self._rx_buf[:n]
            return out
        if self._dec is None:
            rx_salt = await self.inner.readexactly(self.key_len)
            rx_subkey = blake3_derive_key("shadowsocks 2022 session subkey", self.psk + rx_salt, self.key_len)
            self._dec = _make_aead(self.kind, rx_subkey)
            fixed_len = 1 + 8 + self.key_len + 2 + 16
            enc_fixed = await self.inner.readexactly(fixed_len)
            fixed = self._dec.decrypt(self._next_rx_nonce(), enc_fixed, None)
            if fixed[0] != 0x01:
                raise ValueError(f"SS-2022 invalid response type: {fixed[0]}")
            req_salt_echo = fixed[9 : 9 + self.key_len]
            if req_salt_echo != self._tx_salt:
                raise ValueError("SS-2022 request salt echo mismatch")
            first_len = struct.unpack("!H", fixed[9 + self.key_len : 11 + self.key_len])[0]
            enc_first = await self.inner.readexactly(first_len + 16)
            plain = self._dec.decrypt(self._next_rx_nonce(), enc_first, None)
            self._rx_buf.extend(plain)
        else:
            try:
                enc_len = await self.inner.readexactly(18)
            except (asyncio.IncompleteReadError, EOFError) as exc:
                if not getattr(exc, "partial", b""):
                    return b""
                raise
            plen = struct.unpack("!H", self._dec.decrypt(self._next_rx_nonce(), enc_len, None))[0]
            enc_body = await self.inner.readexactly(plen + 16)
            plain = self._dec.decrypt(self._next_rx_nonce(), enc_body, None)
            self._rx_buf.extend(plain)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    async def close(self) -> None:
        await self.inner.close()


class ShadowsocksLegacyStream(BaseByteStream):
    """Native Shadowsocks Legacy Stream Cipher (CFB / CTR / ChaCha20-IETF / RC4-MD5 / none)."""

    def __init__(self, inner: BaseByteStream, method: str, password: str, dst_host: str, dst_port: int):
        self.inner = inner
        self.method = method
        self.key_len, self.iv_len = SS_STREAM_SPECS[method]
        self.key = evp_bytes_to_key(password.encode("utf-8"), self.key_len) if self.key_len else b""
        self.dst_addr = encode_socks5_addr(dst_host, dst_port)
        self._tx_iv = os.urandom(self.iv_len) if self.iv_len else b""
        self._enc = self._make_cipher(self._tx_iv, encrypt=True)
        self._dec = None
        self._sent_header = False

    def _make_cipher(self, iv: bytes, encrypt: bool):
        if self.method in ("none", "plain"):
            return None
        if self.method == "rc4-md5":
            return RC4Cipher(hashlib.md5(self.key + iv).digest())
        if not HAS_CRYPTO:
            raise RuntimeError("Python cryptography library is required for this Shadowsocks cipher")
        if self.method.endswith("-cfb"):
            c = Cipher(algorithms.AES(self.key), _CFB_MODE(iv))
            return c.encryptor() if encrypt else c.decryptor()
        if self.method.endswith("-ctr"):
            c = Cipher(algorithms.AES(self.key), modes.CTR(iv))
            return c.encryptor() if encrypt else c.decryptor()
        if self.method == "chacha20-ietf":
            c = Cipher(algorithms.ChaCha20(self.key, b"\x00\x00\x00\x00" + iv), mode=None)
            return c.encryptor() if encrypt else c.decryptor()
        raise ValueError(f"Unsupported stream cipher: {self.method}")

    def _apply(self, cipher_obj, data: bytes) -> bytes:
        if cipher_obj is None:
            return data
        if isinstance(cipher_obj, RC4Cipher):
            return cipher_obj.process(data)
        return cipher_obj.update(data)

    async def write(self, data: bytes) -> None:
        if not self._sent_header:
            self._sent_header = True
            await self.inner.write(self._tx_iv + self._apply(self._enc, self.dst_addr + data))
        elif data:
            await self.inner.write(self._apply(self._enc, data))

    async def read(self, n: int = 65536) -> bytes:
        if self._dec is None and self.iv_len:
            rx_iv = await self.inner.readexactly(self.iv_len)
            self._dec = self._make_cipher(rx_iv, encrypt=False)
        raw = await self.inner.read(n)
        if not raw:
            return b""
        return self._apply(self._dec, raw)

    async def close(self) -> None:
        await self.inner.close()


# ---------------------------------------------------------------------------
# VLESS & VMess AEAD Tunnel Wrappers
# ---------------------------------------------------------------------------

class VLESSStream(BaseByteStream):
    """Native VLESS v0 stream wrapper."""

    def __init__(self, inner: BaseByteStream, uuid_str: str, dst_host: str, dst_port: int):
        self.inner = inner
        uid_bytes = uuid.UUID(uuid_str).bytes
        # VLESS header: ver(0) + uuid(16) + addons_len(0) + cmd(1=TCP) + port(2) + atyp + addr
        self._header = b"\x00" + uid_bytes + b"\x00\x01" + encode_vless_vmess_addr(dst_host, dst_port)
        self._sent_header = False
        self._got_resp_header = False

    async def write(self, data: bytes) -> None:
        if not self._sent_header:
            self._sent_header = True
            await self.inner.write(self._header + data)
        elif data:
            await self.inner.write(data)

    async def read(self, n: int = 65536) -> bytes:
        if not self._got_resp_header:
            self._got_resp_header = True
            rh = await self.inner.readexactly(2)
            if rh[0] != 0x00:
                raise ValueError(f"VLESS invalid response version: {rh[0]}")
            addon_len = rh[1]
            if addon_len:
                await self.inner.readexactly(addon_len)
        return await self.inner.read(n)

    async def close(self) -> None:
        await self.inner.close()


class VMessAEADStream(BaseByteStream):
    """Native VMess AEAD (AlterId=0, AES-128-GCM body) stream wrapper."""

    def __init__(self, inner: BaseByteStream, uuid_str: str, dst_host: str, dst_port: int):
        if not HAS_CRYPTO:
            raise RuntimeError("Python cryptography library is required for VMess")
        self.inner = inner
        uid_bytes = uuid.UUID(uuid_str).bytes
        self.cmd_key = hashlib.md5(uid_bytes + b"c48619fe-8f02-49e0-b9e9-edf763e17e21").digest()
        self.data_iv = os.urandom(16)
        self.data_key = os.urandom(16)
        self.resp_auth = secrets.randbelow(256)
        self.dst_addr = encode_vless_vmess_addr(dst_host, dst_port)

        self._tx_aead = AESGCM(self.data_key)
        self._tx_count = 0
        self._sent_header = False

        self.resp_key = hashlib.sha256(self.data_key).digest()[:16]
        self.resp_iv = hashlib.sha256(self.data_iv).digest()[:16]
        self._rx_aead = AESGCM(self.resp_key)
        self._rx_count = 0
        self._got_resp_header = False
        self._rx_buf = bytearray()

    def _build_header_packet(self) -> bytes:
        ts = struct.pack(">Q", int(time.time()))
        rnd = os.urandom(4)
        crc = struct.pack(">I", zlib.crc32(ts + rnd) & 0xFFFFFFFF)
        k_auth = vmess_kdf16(self.cmd_key, [b"AES Auth ID Encryption"])
        auth_id = aes_128_ecb_encrypt(k_auth, ts + rnd + crc)
        conn_nonce = os.urandom(8)

        pad_len = secrets.randbelow(16)
        # opt=0x01 (StandardFormat), sec=0x03 (AES-128-GCM)
        hdr = bytearray([1])
        hdr.extend(self.data_iv)
        hdr.extend(self.data_key)
        hdr.append(self.resp_auth)
        hdr.append(0x01)
        hdr.append((pad_len << 4) | 0x03)
        hdr.append(0x00)
        hdr.append(0x01)  # CMD=TCP
        hdr.extend(self.dst_addr)
        hdr.extend(os.urandom(pad_len))
        hdr.extend(struct.pack(">I", fnv1a_32(bytes(hdr))))
        hdr_bytes = bytes(hdr)

        len_key = vmess_kdf16(self.cmd_key, [b"VMess Header AEAD Key_Length", auth_id, conn_nonce])
        len_iv = vmess_kdf(self.cmd_key, [b"VMess Header AEAD Nonce_Length", auth_id, conn_nonce])[:12]
        enc_len = AESGCM(len_key).encrypt(len_iv, struct.pack(">H", len(hdr_bytes)), auth_id)

        hdr_key = vmess_kdf16(self.cmd_key, [b"VMess Header AEAD Key", auth_id, conn_nonce])
        hdr_iv = vmess_kdf(self.cmd_key, [b"VMess Header AEAD Nonce", auth_id, conn_nonce])[:12]
        enc_hdr = AESGCM(hdr_key).encrypt(hdr_iv, hdr_bytes, auth_id)

        return auth_id + enc_len + conn_nonce + enc_hdr

    def _encrypt_chunk(self, chunk: bytes) -> bytes:
        nonce = struct.pack(">H", self._tx_count & 0xFFFF) + self.data_iv[2:12]
        self._tx_count += 1
        ct = self._tx_aead.encrypt(nonce, chunk, b"")
        return struct.pack(">H", len(ct)) + ct

    async def write(self, data: bytes) -> None:
        out = bytearray()
        if not self._sent_header:
            self._sent_header = True
            out.extend(self._build_header_packet())
        pos = 0
        while pos < len(data):
            ch = data[pos : pos + 16368]
            pos += len(ch)
            out.extend(self._encrypt_chunk(ch))
        await self.inner.write(bytes(out))

    async def read(self, n: int = 65536) -> bytes:
        if self._rx_buf:
            out = bytes(self._rx_buf[:n])
            del self._rx_buf[:n]
            return out
        if not self._got_resp_header:
            self._got_resp_header = True
            rlen_key = vmess_kdf16(self.resp_key, [b"AEAD Resp Header Len Key"])
            rlen_iv = vmess_kdf(self.resp_iv, [b"AEAD Resp Header Len IV"])[:12]
            enc_rlen = await self.inner.readexactly(18)
            rh_len = struct.unpack(">H", AESGCM(rlen_key).decrypt(rlen_iv, enc_rlen, b""))[0]
            rh_key = vmess_kdf16(self.resp_key, [b"AEAD Resp Header Key"])
            rh_iv = vmess_kdf(self.resp_iv, [b"AEAD Resp Header IV"])[:12]
            enc_rh = await self.inner.readexactly(rh_len + 16)
            rh = AESGCM(rh_key).decrypt(rh_iv, enc_rh, b"")
            if not rh or rh[0] != self.resp_auth:
                raise ValueError("VMess response auth mismatch")

        try:
            raw_l = await self.inner.readexactly(2)
        except (asyncio.IncompleteReadError, EOFError) as exc:
            if not getattr(exc, "partial", b""):
                return b""
            raise
        clen = struct.unpack(">H", raw_l)[0]
        if clen <= 16:
            if clen == 16:
                await self.inner.readexactly(16)
            return b""
        enc_chunk = await self.inner.readexactly(clen)
        nonce = struct.pack(">H", self._rx_count & 0xFFFF) + self.resp_iv[2:12]
        self._rx_count += 1
        plain = self._rx_aead.decrypt(nonce, enc_chunk, b"")
        self._rx_buf.extend(plain)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    async def close(self) -> None:
        await self.inner.close()


# ---------------------------------------------------------------------------
# Trojan Tunnel Wrapper
# ---------------------------------------------------------------------------

class TrojanStream(BaseByteStream):
    def __init__(self, inner: BaseByteStream, password: str, dst_host: str, dst_port: int):
        self.inner = inner
        pwd_hash = hashlib.sha224(password.encode("utf-8")).hexdigest().encode("ascii")
        self._header = pwd_hash + b"\r\n\x01" + encode_socks5_addr(dst_host, dst_port) + b"\r\n"
        self._sent_header = False

    async def write(self, data: bytes) -> None:
        if not self._sent_header:
            self._sent_header = True
            await self.inner.write(self._header + data)
        elif data:
            await self.inner.write(data)

    async def read(self, n: int = 65536) -> bytes:
        return await self.inner.read(n)

    async def close(self) -> None:
        await self.inner.close()


# ---------------------------------------------------------------------------
# TLS-over-Tunnel Helper (using ssl.MemoryBIO so TLS works over ANY proxy stream!)
# ---------------------------------------------------------------------------

class TLSOverStream(BaseByteStream):
    """Wraps any BaseByteStream with TLS using stdlib ssl.MemoryBIO."""

    def __init__(self, inner: BaseByteStream, ssl_ctx: ssl.SSLContext, server_hostname: str):
        self.inner = inner
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.ssl_obj = ssl_ctx.wrap_bio(self.in_bio, self.out_bio, server_side=False, server_hostname=server_hostname)

    async def _flush_out(self) -> None:
        data = self.out_bio.read()
        if data:
            await self.inner.write(data)

    async def do_handshake(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.ssl_obj.do_handshake()
                await self._flush_out()
                return
            except ssl.SSLWantReadError:
                await self._flush_out()
                rem = max(0.05, deadline - time.monotonic())
                chunk = await asyncio.wait_for(self.inner.read(16384), timeout=rem)
                if not chunk:
                    raise EOFError("EOF during inner TLS handshake")
                self.in_bio.write(chunk)
            except ssl.SSLWantWriteError:
                await self._flush_out()

    async def write(self, data: bytes) -> None:
        mv = memoryview(data)
        pos = 0
        while pos < len(mv):
            try:
                n = self.ssl_obj.write(mv[pos:])
                pos += n
                await self._flush_out()
            except ssl.SSLWantWriteError:
                await self._flush_out()
            except ssl.SSLWantReadError:
                await self._flush_out()
                chunk = await self.inner.read(16384)
                if not chunk:
                    raise EOFError("EOF during inner TLS write")
                self.in_bio.write(chunk)

    async def read(self, n: int = 65536) -> bytes:
        while True:
            try:
                return self.ssl_obj.read(n)
            except ssl.SSLWantReadError:
                await self._flush_out()
                chunk = await self.inner.read(16384)
                if not chunk:
                    return b""
                self.in_bio.write(chunk)
            except ssl.SSLWantWriteError:
                await self._flush_out()
            except ssl.SSLEOFError:
                return b""

    async def close(self) -> None:
        await self.inner.close()


# ---------------------------------------------------------------------------
# Protocol Connectors
# ---------------------------------------------------------------------------

def _make_ssl_ctx(insecure: bool, alpn: Optional[list[str]] = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        try:
            ctx.set_alpn_protocols(alpn)
        except Exception:
            pass
    return ctx


class _TCPConnectError(OSError):
    """Raised when initial TCP connection itself fails (closed/filtered/unreachable)."""


async def _connect_socks5(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
) -> tuple[BaseByteStream, float]:
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(target.host, target.port), timeout=timeout)
    except Exception as exc:
        raise _TCPConnectError(str(exc) or type(exc).__name__) from exc
    tcp_ms = (time.perf_counter() - t0) * 1000.0
    stream = TCPStream(reader, writer)
    try:
        methods = b"\x00\x02" if target.username else b"\x00"
        await asyncio.wait_for(stream.write(bytes([0x05, len(methods)]) + methods), timeout=timeout)
        greet = await asyncio.wait_for(stream.readexactly(2), timeout=min(timeout, 1.5))
        if greet[0] != 0x05:
            raise ValueError(f"Not SOCKS5 (ver={greet[0]})")
        if greet[1] == 0xFF:
            raise ValueError("SOCKS5 auth method rejected")
        if greet[1] == 0x02:
            u = target.username.encode("utf-8")
            p = target.password.encode("utf-8")
            await asyncio.wait_for(
                stream.write(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p),
                timeout=timeout,
            )
            auth_rep = await asyncio.wait_for(stream.readexactly(2), timeout=timeout)
            if auth_rep[1] != 0x00:
                raise ValueError("SOCKS5 authentication failed")
        req = b"\x05\x01\x00" + encode_socks5_addr(dst_host, dst_port)
        await asyncio.wait_for(stream.write(req), timeout=timeout)
        rep = await asyncio.wait_for(stream.readexactly(4), timeout=timeout)
        if rep[0] != 0x05 or rep[1] != 0x00:
            raise ValueError(f"SOCKS5 CONNECT failed (rep={rep[1]})")
        atyp = rep[3]
        if atyp == 1:
            await asyncio.wait_for(stream.readexactly(6), timeout=timeout)
        elif atyp == 3:
            dlen = (await asyncio.wait_for(stream.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(stream.readexactly(dlen + 2), timeout=timeout)
        elif atyp == 4:
            await asyncio.wait_for(stream.readexactly(18), timeout=timeout)
        return stream, tcp_ms
    except Exception:
        await stream.close()
        raise


async def _test_socks5_udp(target: ProxyTarget, timeout: float) -> bool:
    """Verify SOCKS5 UDP ASSOCIATE by sending a real DNS query to 1.1.1.1:53 via the UDP relay."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(target.host, target.port), timeout=timeout)
    except Exception:
        return False
    stream = TCPStream(reader, writer)
    udp_sock = None
    try:
        methods = b"\x00\x02" if target.username else b"\x00"
        await asyncio.wait_for(stream.write(bytes([0x05, len(methods)]) + methods), timeout=timeout)
        greet = await asyncio.wait_for(stream.readexactly(2), timeout=timeout)
        if greet[0] != 0x05 or greet[1] == 0xFF:
            return False
        if greet[1] == 0x02:
            u = target.username.encode("utf-8")
            p = target.password.encode("utf-8")
            await asyncio.wait_for(
                stream.write(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p),
                timeout=timeout,
            )
            auth_rep = await asyncio.wait_for(stream.readexactly(2), timeout=timeout)
            if auth_rep[1] != 0x00:
                return False

        # CMD=0x03 UDP ASSOCIATE, 0.0.0.0:0
        await asyncio.wait_for(stream.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00"), timeout=timeout)
        rep = await asyncio.wait_for(stream.readexactly(4), timeout=timeout)
        if rep[0] != 0x05 or rep[1] != 0x00:
            return False
        atyp = rep[3]
        if atyp == 1:
            addr_b = await asyncio.wait_for(stream.readexactly(4), timeout=timeout)
            relay_host = socket.inet_ntop(socket.AF_INET, addr_b)
        elif atyp == 4:
            addr_b = await asyncio.wait_for(stream.readexactly(16), timeout=timeout)
            relay_host = socket.inet_ntop(socket.AF_INET6, addr_b)
        elif atyp == 3:
            dlen = (await asyncio.wait_for(stream.readexactly(1), timeout=timeout))[0]
            relay_host = (await asyncio.wait_for(stream.readexactly(dlen), timeout=timeout)).decode("ascii", "replace")
        else:
            return False
        relay_port = struct.unpack("!H", await asyncio.wait_for(stream.readexactly(2), timeout=timeout))[0]
        if relay_port == 0:
            return False
        if relay_host in ("0.0.0.0", "::", ""):
            relay_host = target.host

        # Build SOCKS5 UDP encapsulated DNS query to 1.1.1.1:53
        txid, dns_pkt = build_dns_query("cloudflare.com", qtype=QTYPE_A, edns_udp_size=512)
        udp_pkt = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + dns_pkt

        loop = asyncio.get_running_loop()
        fam = socket.AF_INET6 if ":" in relay_host else socket.AF_INET
        udp_sock = socket.socket(fam, socket.SOCK_DGRAM)
        udp_sock.setblocking(False)
        udp_sock.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", 0))
        await loop.sock_sendto(udp_sock, udp_pkt, (relay_host, relay_port))
        resp = await asyncio.wait_for(loop.sock_recv(udp_sock, 4096), timeout=timeout)
        if len(resp) < 12 or resp[2] != 0x00:
            return False
        ratyp = resp[3]
        hdr_len = 10 if ratyp == 1 else (22 if ratyp == 4 else (7 + resp[4] if ratyp == 3 else 0))
        if hdr_len == 0 or len(resp) <= hdr_len:
            return False
        dns_resp = parse_dns_response(resp[hdr_len:], expected_txid=txid)
        return dns_resp.rcode == 0 and dns_resp.ancount > 0
    except Exception:
        return False
    finally:
        if udp_sock is not None:
            try:
                udp_sock.close()
            except Exception:
                pass
        await stream.close()


async def _connect_socks4(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
) -> tuple[BaseByteStream, float]:
    t0 = time.perf_counter()
    reader, writer = await asyncio.wait_for(asyncio.open_connection(target.host, target.port), timeout=timeout)
    tcp_ms = (time.perf_counter() - t0) * 1000.0
    stream = TCPStream(reader, writer)
    try:
        uid = target.username.encode("utf-8")
        try:
            ip = ipaddress.IPv4Address(dst_host)
            req = b"\x04\x01" + struct.pack("!H", dst_port) + ip.packed + uid + b"\x00"
        except ValueError:
            # SOCKS4a domain extension
            req = b"\x04\x01" + struct.pack("!H", dst_port) + b"\x00\x00\x00\x01" + uid + b"\x00" + dst_host.encode("idna") + b"\x00"
        await asyncio.wait_for(stream.write(req), timeout=timeout)
        rep = await asyncio.wait_for(stream.readexactly(8), timeout=timeout)
        if rep[1] != 0x5A:
            raise ValueError(f"SOCKS4 CONNECT rejected (code={rep[1]})")
        return stream, tcp_ms
    except Exception:
        await stream.close()
        raise


async def _connect_http_proxy(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
    insecure_tls: bool,
) -> tuple[BaseByteStream, float]:
    t0 = time.perf_counter()
    ssl_ctx = _make_ssl_ctx(insecure_tls) if target.protocol == "https" else None
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            target.host,
            target.port,
            ssl=ssl_ctx,
            server_hostname=(target.sni or target.host) if ssl_ctx else None,
        ),
        timeout=timeout,
    )
    tcp_ms = (time.perf_counter() - t0) * 1000.0
    stream = TCPStream(reader, writer)
    try:
        auth_hdr = ""
        if target.username or target.password:
            tok = base64.b64encode(f"{target.username}:{target.password}".encode("utf-8")).decode("ascii")
            auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
        req = (
            f"CONNECT {dst_host}:{dst_port} HTTP/1.1\r\n"
            f"Host: {dst_host}:{dst_port}\r\n"
            f"{auth_hdr}"
            f"Proxy-Connection: Keep-Alive\r\n\r\n"
        ).encode("ascii")
        await asyncio.wait_for(stream.write(req), timeout=timeout)
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        first_line = raw_head.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        parts = first_line.split()
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise ValueError(f"HTTP CONNECT {first_line[:60]}")
        return stream, tcp_ms
    except Exception:
        await stream.close()
        raise


async def _http_plain_proxy_request(
    target: ProxyTarget,
    url: str,
    timeout: float,
    insecure_tls: bool,
) -> tuple[int, bytes, float, float]:
    """Fallback for HTTP proxies that disallow CONNECT on port 80."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    t0 = time.perf_counter()
    ssl_ctx = _make_ssl_ctx(insecure_tls) if target.protocol == "https" else None
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            target.host,
            target.port,
            ssl=ssl_ctx,
            server_hostname=(target.sni or target.host) if ssl_ctx else None,
        ),
        timeout=timeout,
    )
    tcp_ms = (time.perf_counter() - t0) * 1000.0
    try:
        auth_hdr = ""
        if target.username or target.password:
            tok = base64.b64encode(f"{target.username}:{target.password}".encode("utf-8")).decode("ascii")
            auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
        req = (
            f"GET {url} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"{auth_hdr}"
            f"User-Agent: ProxyProbe/1.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        t1 = time.perf_counter()
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        raw = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        ttfb_ms = (time.perf_counter() - t1) * 1000.0
        status, body = _parse_http_response(raw)
        return status, body, tcp_ms, ttfb_ms
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _connect_ss(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
) -> tuple[BaseByteStream, float]:
    method = target.method.lower()
    if method not in SS_AEAD_SPECS and method not in SS_2022_SPECS and method not in SS_STREAM_SPECS:
        raise ValueError(f"Unsupported Shadowsocks cipher: {method}")

    t0 = time.perf_counter()
    reader, writer = await asyncio.wait_for(asyncio.open_connection(target.host, target.port), timeout=timeout)
    tcp_ms = (time.perf_counter() - t0) * 1000.0
    raw_stream = TCPStream(reader, writer)
    try:
        if method in SS_2022_SPECS:
            return Shadowsocks2022Stream(raw_stream, method, target.password, dst_host, dst_port), tcp_ms
        if method in SS_AEAD_SPECS:
            return ShadowsocksAEADStream(raw_stream, method, target.password, dst_host, dst_port), tcp_ms
        return ShadowsocksLegacyStream(raw_stream, method, target.password, dst_host, dst_port), tcp_ms
    except Exception:
        await raw_stream.close()
        raise


async def _connect_transport_tcp_tls_ws(
    target: ProxyTarget,
    timeout: float,
    insecure_tls: bool,
) -> tuple[BaseByteStream, float]:
    use_tls = target.security == "tls" or (target.protocol == "trojan" and target.security != "none")
    alpn_list = ["http/1.1"] if target.network == "ws" else None
    ssl_ctx = _make_ssl_ctx(insecure_tls or target.allow_insecure, alpn=alpn_list) if use_tls else None
    t0 = time.perf_counter()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            target.host,
            target.port,
            ssl=ssl_ctx,
            server_hostname=(target.sni or target.host) if use_tls else None,
        ),
        timeout=timeout,
    )
    tcp_ms = (time.perf_counter() - t0) * 1000.0
    stream: BaseByteStream = TCPStream(reader, writer)
    if target.network == "ws":
        try:
            stream = await WebSocketStream.connect(
                stream,
                host_header=target.ws_host or target.sni or target.host,
                path=target.ws_path or "/",
                timeout=timeout,
            )
        except Exception:
            await stream.close()
            raise
    return stream, tcp_ms


async def _connect_trojan(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
    insecure_tls: bool,
) -> tuple[BaseByteStream, float]:
    if target.network not in ("tcp", "ws"):
        raise ValueError(f"NEEDS_CORE:Trojan network={target.network}")
    inner, tcp_ms = await _connect_transport_tcp_tls_ws(target, timeout, insecure_tls)
    return TrojanStream(inner, target.password, dst_host, dst_port), tcp_ms


async def _connect_vless(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
    insecure_tls: bool,
) -> tuple[BaseByteStream, float]:
    if target.security == "reality":
        raise ValueError("NEEDS_CORE:VLESS-REALITY")
    if target.network not in ("tcp", "ws"):
        raise ValueError(f"NEEDS_CORE:VLESS network={target.network}")
    inner, tcp_ms = await _connect_transport_tcp_tls_ws(target, timeout, insecure_tls)
    return VLESSStream(inner, target.uuid_str, dst_host, dst_port), tcp_ms


async def _connect_vmess(
    target: ProxyTarget,
    dst_host: str,
    dst_port: int,
    timeout: float,
    insecure_tls: bool,
) -> tuple[BaseByteStream, float]:
    if target.network not in ("tcp", "ws"):
        raise ValueError(f"NEEDS_CORE:VMess network={target.network}")
    if target.extra.get("type", "none") not in ("none", ""):
        raise ValueError(f"NEEDS_CORE:VMess header type={target.extra.get('type')}")
    inner, tcp_ms = await _connect_transport_tcp_tls_ws(target, timeout, insecure_tls)
    return VMessAEADStream(inner, target.uuid_str, dst_host, dst_port), tcp_ms


# ---------------------------------------------------------------------------
# MTProto Handshake Probe (Fake-TLS ee... + Obfuscated2 dd.../plain)
# ---------------------------------------------------------------------------

def _build_mtproto_faketls_hello(secret16: bytes, domain: str) -> bytes:
    """Build a valid MTProto Fake-TLS ClientHello with HMAC-SHA256 timestamped random."""
    sni_b = domain.encode("ascii", errors="ignore")[:128] or b"cloudflare.com"
    sni_ext_body = struct.pack("!HBH", len(sni_b) + 3, 0, len(sni_b)) + sni_b
    sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_body)) + sni_ext_body
    # Supported versions extension (TLS 1.3 + TLS 1.2)
    sv_ext = struct.pack("!HHBH", 0x002B, 3, 2, 0x0303)
    # Key share dummy X25519
    ks_pub = os.urandom(32)
    ks_entry = struct.pack("!HH", 0x001D, 32) + ks_pub
    ks_ext = struct.pack("!HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry
    extensions = sni_ext + sv_ext + ks_ext

    session_id = os.urandom(32)
    ciphers = struct.pack("!HHHH", 0x1301, 0x1302, 0x1303, 0xC02F)
    ch_body = bytearray()
    ch_body.extend(b"\x03\x03")  # TLS 1.2 legacy version
    ch_body.extend(b"\x00" * 32)  # Placeholder for HMAC random
    ch_body.append(len(session_id))
    ch_body.extend(session_id)
    ch_body.extend(struct.pack("!H", len(ciphers)) + ciphers)
    ch_body.extend(b"\x01\x00")  # compression: null
    ch_body.extend(struct.pack("!H", len(extensions)) + extensions)

    # Pad to 512 bytes (Telegram Fake-TLS standard ClientHello size)
    if len(ch_body) < 508:
        pad_n = 508 - len(ch_body)
        if pad_n >= 4:
            pad_ext = struct.pack("!HH", 0x0015, pad_n - 4) + b"\x00" * (pad_n - 4)
            # Rebuild extensions length
            ext_len_off = 2 + 32 + 1 + len(session_id) + 2 + len(ciphers) + 2
            new_ext_len = struct.unpack("!H", ch_body[ext_len_off : ext_len_off + 2])[0] + len(pad_ext)
            ch_body[ext_len_off : ext_len_off + 2] = struct.pack("!H", new_ext_len)
            ch_body.extend(pad_ext)

    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + bytes(ch_body)
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    digest = bytearray(hmac.new(secret16, record, hashlib.sha256).digest())
    ts_bytes = struct.pack("<I", int(time.time()))
    for i in range(4):
        digest[28 + i] ^= ts_bytes[i]

    # Inject digest into random offset (5 record hdr + 4 hs hdr + 2 version = 11)
    out = bytearray(record)
    out[11:43] = digest
    return bytes(out)


async def _probe_mtproto(target: ProxyTarget, timeout: float) -> tuple[bool, str, float, float, str]:
    sec_raw = target.secret.strip()
    try:
        if re.fullmatch(r"[0-9a-fA-F]+", sec_raw):
            sec_bytes = bytes.fromhex(sec_raw)
        else:
            sec_bytes = safe_b64decode(sec_raw)
    except Exception:
        return False, "fail", 0.0, 0.0, "Invalid MTProto secret"

    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(target.host, target.port), timeout=timeout)
    except Exception as exc:
        return False, "fail", 0.0, 0.0, str(exc) or type(exc).__name__
    tcp_ms = (time.perf_counter() - t0) * 1000.0

    try:
        if len(sec_bytes) >= 17 and sec_bytes[0] == 0xEE:
            secret16 = sec_bytes[1:17]
            domain = sec_bytes[17:].decode("ascii", errors="ignore") or "cloudflare.com"
            hello = _build_mtproto_faketls_hello(secret16, domain)
            t1 = time.perf_counter()
            writer.write(hello)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            resp = await asyncio.wait_for(reader.read(64), timeout=timeout)
            ttfb_ms = (time.perf_counter() - t1) * 1000.0
            if len(resp) >= 5 and resp[0] == 0x16 and resp[1] == 0x03:
                return True, "handshake", tcp_ms, ttfb_ms, ""
            return False, "fail", tcp_ms, ttfb_ms, "MTProto Fake-TLS handshake rejected"

        # Standard / dd-padded Obfuscated2 init
        secret16 = sec_bytes[1:17] if (len(sec_bytes) == 17 and sec_bytes[0] == 0xDD) else sec_bytes[:16]
        if len(secret16) != 16:
            return False, "fail", tcp_ms, 0.0, "MTProto secret must be 16 bytes"
        if HAS_CRYPTO:
            init = bytearray(os.urandom(64))
            while init[0] == 0xEF or bytes(init[:4]) in (b"HEAD", b"POST", b"GET ", b"OPTI", b"\xee\xee\xee\xee") or bytes(init[4:8]) == b"\x00\x00\x00\x00":
                init = bytearray(os.urandom(64))
            init[56:60] = b"\xdd\xdd\xdd\xdd" if (len(sec_bytes) == 17 and sec_bytes[0] == 0xDD) else b"\xef\xef\xef\xef"
            enc_key = hashlib.sha256(bytes(init[8:40]) + secret16).digest()
            enc_iv = bytes(init[40:56])
            enc = Cipher(algorithms.AES(enc_key), modes.CTR(enc_iv)).encryptor()
            ct = enc.update(bytes(init)) + enc.finalize()
            pkt = bytes(init[:56]) + ct[56:64]
            t1 = time.perf_counter()
            writer.write(pkt)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            # Check server does not immediately RST/EOF
            try:
                peek = await asyncio.wait_for(reader.read(16), timeout=min(0.6, timeout))
                if peek == b"":
                    return False, "fail", tcp_ms, 0.0, "MTProto closed connection after init"
            except asyncio.TimeoutError:
                pass
            ttfb_ms = (time.perf_counter() - t1) * 1000.0
            return True, "handshake", tcp_ms, ttfb_ms, ""
        return True, "tcp_only", tcp_ms, tcp_ms, ""
    except Exception as exc:
        return False, "fail", tcp_ms, 0.0, str(exc) or type(exc).__name__
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# HTTP Request Over Any Proxy Stream
# ---------------------------------------------------------------------------

def _parse_http_response(raw: bytes) -> tuple[int, bytes]:
    if not raw:
        raise EOFError("Empty HTTP response")
    sep = raw.find(b"\r\n\r\n")
    head = raw[:sep] if sep != -1 else raw
    body = raw[sep + 4 :] if sep != -1 else b""
    first_line = head.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
    parts = first_line.split()
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        raise ValueError(f"Invalid HTTP response: {first_line[:50]}")
    try:
        status = int(parts[1])
    except ValueError:
        raise ValueError(f"Invalid HTTP status: {first_line[:50]}")
    return status, body


async def _http_request_over_stream(
    stream: BaseByteStream,
    host: str,
    path: str,
    use_tls: bool,
    timeout: float,
    insecure_tls: bool,
    read_max: int = 8192,
) -> tuple[int, bytes, float]:
    t0 = time.perf_counter()
    active_stream = stream
    if use_tls:
        tls_s = TLSOverStream(stream, _make_ssl_ctx(insecure_tls), host)
        await tls_s.do_handshake(timeout=timeout)
        active_stream = tls_s

    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Mozilla/5.0 (ProxyProbe/1.0)\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    await asyncio.wait_for(active_stream.write(req), timeout=timeout)

    buf = bytearray()
    deadline = time.monotonic() + timeout
    while len(buf) < read_max:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            chunk = await asyncio.wait_for(active_stream.read(min(8192, read_max - len(buf))), timeout=rem)
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        # Stop early as soon as we have headers for 204 responses
        if b"\r\n\r\n" in buf:
            head = bytes(buf[: buf.find(b"\r\n\r\n")])
            if b" 204 " in head.split(b"\r\n", 1)[0]:
                break
            if b"content-length:" in head.lower():
                m = re.search(rb"content-length:\s*(\d+)", head, re.I)
                if m and len(buf) >= buf.find(b"\r\n\r\n") + 4 + int(m.group(1)):
                    break

    ttfb_ms = (time.perf_counter() - t0) * 1000.0
    status, body = _parse_http_response(bytes(buf))
    return status, body, ttfb_ms


async def _speed_test_over_stream(
    stream: BaseByteStream,
    timeout: float,
    insecure_tls: bool,
    target_bytes: int = 262144,
) -> float:
    """Download ~256KB from Cloudflare speed endpoint through the proxy to estimate KB/s."""
    host = "speed.cloudflare.com"
    path = f"/__down?bytes={target_bytes}"
    tls_s = TLSOverStream(stream, _make_ssl_ctx(insecure_tls), host)
    await tls_s.do_handshake(timeout=timeout)
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: ProxyProbe/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    await asyncio.wait_for(tls_s.write(req), timeout=timeout)

    got_headers = False
    body_bytes = 0
    t_start = 0.0
    deadline = time.monotonic() + max(timeout, 6.0)
    buf = bytearray()
    while body_bytes < target_bytes:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        chunk = await asyncio.wait_for(tls_s.read(16384), timeout=rem)
        if not chunk:
            break
        if not got_headers:
            buf.extend(chunk)
            idx = buf.find(b"\r\n\r\n")
            if idx != -1:
                got_headers = True
                t_start = time.perf_counter()
                body_bytes += len(buf) - (idx + 4)
        else:
            body_bytes += len(chunk)

    elapsed = max(0.01, time.perf_counter() - t_start) if t_start else 0.0
    if body_bytes < 16384 or elapsed <= 0:
        return 0.0
    return round((body_bytes / 1024.0) / elapsed, 1)


# ---------------------------------------------------------------------------
# Optional External Core (sing-box / xray) Fallback for REALITY / Hy2 / TUIC
# ---------------------------------------------------------------------------

def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _build_singbox_outbound(target: ProxyTarget) -> Optional[dict[str, Any]]:
    if target.protocol == "vless":
        ob: dict[str, Any] = {
            "type": "vless",
            "tag": "proxy",
            "server": target.host,
            "server_port": target.port,
            "uuid": target.uuid_str,
        }
        if target.flow:
            ob["flow"] = target.flow
        if target.security in ("tls", "reality"):
            tls_obj: dict[str, Any] = {"enabled": True, "server_name": target.sni or target.host, "insecure": True}
            if target.security == "reality":
                tls_obj["reality"] = {
                    "enabled": True,
                    "public_key": target.extra.get("pbk", ""),
                    "short_id": target.extra.get("sid", ""),
                }
                tls_obj["utls"] = {"enabled": True, "fingerprint": target.extra.get("fp") or "chrome"}
            ob["tls"] = tls_obj
        if target.network == "ws":
            ob["transport"] = {"type": "ws", "path": target.ws_path, "headers": {"Host": target.ws_host or target.host}}
        elif target.network == "grpc":
            ob["transport"] = {"type": "grpc", "service_name": target.extra.get("serviceName", "")}
        return ob
    if target.protocol == "hy2":
        return {
            "type": "hysteria2",
            "tag": "proxy",
            "server": target.host,
            "server_port": target.port,
            "password": target.username or target.password,
            "tls": {"enabled": True, "server_name": target.sni or target.host, "insecure": True},
        }
    if target.protocol == "tuic":
        return {
            "type": "tuic",
            "tag": "proxy",
            "server": target.host,
            "server_port": target.port,
            "uuid": target.username,
            "password": target.password,
            "tls": {"enabled": True, "server_name": target.sni or target.host, "insecure": True},
        }
    return None


async def _test_via_singbox(
    singbox_bin: str,
    target: ProxyTarget,
    test_url: str,
    timeout: float,
    insecure_tls: bool,
) -> tuple[bool, int, float, str]:
    ob = _build_singbox_outbound(target)
    if ob is None:
        raise ValueError("Unsupported external core outbound")
    port = _find_free_port()
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [ob],
    }
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    try:
        json.dump(cfg, tmp)
        tmp.close()
        proc = await asyncio.create_subprocess_exec(
            singbox_bin, "run", "-c", tmp.name,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            # Wait for local socks port
            ready = False
            for _ in range(25):
                if proc.returncode is not None:
                    break
                try:
                    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=0.15)
                    w.close()
                    await w.wait_closed()
                    ready = True
                    break
                except Exception:
                    await asyncio.sleep(0.08)
            if not ready:
                raise RuntimeError("sing-box failed to start")
            local_t = ProxyTarget(raw=f"socks5://127.0.0.1:{port}", protocol="socks5", host="127.0.0.1", port=port)
            parsed = urlparse(test_url)
            dst_host = parsed.hostname or "cp.cloudflare.com"
            use_tls = parsed.scheme == "https"
            dst_port = parsed.port or (443 if use_tls else 80)
            path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            stream, _ = await _connect_socks5(local_t, dst_host, dst_port, timeout)
            try:
                status, _body, ttfb_ms = await _http_request_over_stream(
                    stream, dst_host, path, use_tls, timeout, insecure_tls
                )
                return (200 <= status < 400), status, ttfb_ms, ""
            finally:
                await stream.close()
        finally:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
                except Exception:
                    proc.kill()
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Scoring & ProxyProbeEngine
# ---------------------------------------------------------------------------

def compute_proxy_score(
    ok: bool,
    verify_level: str,
    ttfb_ms: float,
    tcp_ms: float,
    jitter_ms: float,
    tls_ok: Optional[bool],
    udp_ok: Optional[bool],
    exit_ip: str,
    speed_kbps: float,
) -> int:
    if not ok:
        return 0
    if verify_level == "e2e":
        score = 55
    elif verify_level == "handshake":
        score = 45
    else:
        score = 25

    if tls_ok is True:
        score += 15
    if exit_ip:
        score += 5
    if udp_ok is True:
        score += 8

    lat = ttfb_ms if ttfb_ms > 0 else tcp_ms
    if lat <= 180:
        score += 14
    elif lat <= 400:
        score += 10
    elif lat <= 800:
        score += 5
    elif lat > 2000:
        score -= 10
    elif lat > 1200:
        score -= 5

    if jitter_ms > 350:
        score -= 8
    elif jitter_ms > 150:
        score -= 4

    if speed_kbps >= 1500:
        score += 8
    elif speed_kbps >= 400:
        score += 4
    return max(1, min(100, score))


class ProxyProbeEngine:
    def __init__(self, config: ProxyScanConfig):
        self.cfg = config
        self.limiter = RateLimiter(config.rate_qps)
        self.caps = detect_capabilities(config.external_core)
        parsed = urlparse(config.test_url or "http://cp.cloudflare.com/generate_204")
        self.test_scheme = parsed.scheme if parsed.scheme in ("http", "https") else "http"
        self.test_host = parsed.hostname or "cp.cloudflare.com"
        self.test_port = parsed.port or (443 if self.test_scheme == "https" else 80)
        self.test_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        self.expect_204 = "generate_204" in self.test_path.lower()

    def _is_valid_status(self, status: int) -> bool:
        if self.expect_204:
            return status == 204
        return 200 <= status < 400

    async def _open_tunnel(
        self,
        target: ProxyTarget,
        proto: str,
        dst_host: str,
        dst_port: int,
    ) -> tuple[BaseByteStream, float]:
        t = self.cfg.timeout_sec
        if proto == "ss":
            return await _connect_ss(target, dst_host, dst_port, t)
        if proto == "socks5":
            return await _connect_socks5(target, dst_host, dst_port, t)
        if proto == "socks4":
            return await _connect_socks4(target, dst_host, dst_port, t)
        if proto in ("http", "https"):
            return await _connect_http_proxy(target, dst_host, dst_port, t, self.cfg.insecure_tls)
        if proto == "trojan":
            return await _connect_trojan(target, dst_host, dst_port, t, self.cfg.insecure_tls)
        if proto == "vless":
            return await _connect_vless(target, dst_host, dst_port, t, self.cfg.insecure_tls)
        if proto == "vmess":
            return await _connect_vmess(target, dst_host, dst_port, t, self.cfg.insecure_tls)
        raise ValueError(f"NEEDS_CORE:{proto}")

    async def _tcp_only_probe(self, target: ProxyTarget) -> tuple[bool, float, str]:
        t0 = time.perf_counter()
        use_tls = target.security in ("tls", "reality") or target.protocol in ("trojan", "https")
        ssl_ctx = _make_ssl_ctx(True) if use_tls and target.security != "reality" else None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    target.host,
                    target.port,
                    ssl=ssl_ctx,
                    server_hostname=(target.sni or target.host) if ssl_ctx else None,
                ),
                timeout=self.cfg.timeout_sec,
            )
            ms = (time.perf_counter() - t0) * 1000.0
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True, ms, ""
        except Exception as exc:
            return False, 0.0, str(exc) or type(exc).__name__

    async def _probe_once(self, target: ProxyTarget) -> ProxyResult:
        # Special case: MTProto
        if target.protocol == "mtproto":
            ok, level, tcp_ms, ttfb_ms, err = await _probe_mtproto(target, self.cfg.timeout_sec)
            score = compute_proxy_score(ok, level, ttfb_ms, tcp_ms, 0.0, None, None, "", 0.0)
            return ProxyResult(
                raw=target.raw, protocol="mtproto", detected_protocol="mtproto",
                host=target.host, port=target.port, remark=target.remark,
                detail=target.detail_label(), ok=ok, verify_level=level,
                score=score, tcp_ms=round(tcp_ms, 1), ttfb_ms=round(ttfb_ms, 1),
                jitter_ms=0.0, http_status=0, tls_ok=None, udp_ok=None,
                exit_ip="", exit_country="", exit_colo="", speed_kbps=0.0,
                used_core="native", error=err[:100],
            )

        # If E2E check is disabled, only do fast TCP/TLS reachability
        if not self.cfg.check_e2e:
            ok, tcp_ms, err = await self._tcp_only_probe(target)
            score = compute_proxy_score(ok, "tcp_only", tcp_ms, tcp_ms, 0.0, None, None, "", 0.0)
            return ProxyResult(
                raw=target.raw, protocol=target.protocol, detected_protocol=target.protocol,
                host=target.host, port=target.port, remark=target.remark,
                detail=target.detail_label(), ok=ok, verify_level="tcp_only" if ok else "fail",
                score=score, tcp_ms=round(tcp_ms, 1), ttfb_ms=round(tcp_ms, 1),
                jitter_ms=0.0, http_status=0, tls_ok=None, udp_ok=None,
                exit_ip="", exit_country="", exit_colo="", speed_kbps=0.0,
                used_core="native", error=err[:100],
            )

        # Determine protocols to attempt (auto tries socks5 -> http -> socks4)
        candidates = ["socks5", "http", "socks4"] if target.protocol == "auto" else [target.protocol]

        last_err = ""
        needs_core_reason = ""
        detected_proto = target.protocol
        tcp_ms = 0.0
        ttfb_ms = 0.0
        http_status = 0
        e2e_ok = False
        used_core = "native"

        for idx, proto in enumerate(candidates):
            tcp_connected = False
            try:
                stream, tcp_ms = await self._open_tunnel(target, proto, self.test_host, self.test_port)
                tcp_connected = True
                try:
                    status, _body, ttfb_ms = await _http_request_over_stream(
                        stream,
                        self.test_host,
                        self.test_path,
                        use_tls=(self.test_scheme == "https"),
                        timeout=self.cfg.timeout_sec,
                        insecure_tls=self.cfg.insecure_tls,
                    )
                    http_status = status
                    if self._is_valid_status(status):
                        e2e_ok = True
                        detected_proto = proto
                        break
                    last_err = f"HTTP {status}" + (" (expected 204)" if self.expect_204 else "")
                finally:
                    await stream.close()
            except Exception as exc:
                msg = str(exc) or type(exc).__name__
                if msg.startswith("NEEDS_CORE:"):
                    needs_core_reason = msg.split(":", 1)[1]
                    break
                # Fast-fail when initial TCP connect itself fails (closed/unreachable port)
                # so dead IPs in CIDR ranges fail in 1 attempt instead of retrying every protocol.
                if isinstance(exc, _TCPConnectError):
                    last_err = msg
                    break
                # Fallback for HTTP proxies that disallow CONNECT on port 80
                if proto in ("http", "https") and self.test_scheme == "http" and not isinstance(exc, (ConnectionRefusedError, TimeoutError, asyncio.TimeoutError)):
                    try:
                        status, _body, tcp_ms, ttfb_ms = await _http_plain_proxy_request(
                            target, self.cfg.test_url, self.cfg.timeout_sec, self.cfg.insecure_tls
                        )
                        http_status = status
                        if self._is_valid_status(status):
                            e2e_ok = True
                            detected_proto = proto
                            break
                        last_err = f"HTTP {status}" + (" (expected 204)" if self.expect_204 else "")
                        continue
                    except Exception as exc2:
                        msg = str(exc2) or type(exc2).__name__
                last_err = msg

        # Handle protocols requiring sing-box/xray (VLESS-REALITY, Hy2, TUIC, gRPC)
        if needs_core_reason:
            singbox_bin = self.caps.get("singbox_path") or (
                self.caps.get("custom_core") if "sing-box" in (self.caps.get("custom_core") or "") else ""
            )
            if singbox_bin and self.cfg.external_core != "none":
                try:
                    ok_sb, st_sb, ttfb_sb, err_sb = await _test_via_singbox(
                        singbox_bin, target, self.cfg.test_url, self.cfg.timeout_sec, self.cfg.insecure_tls
                    )
                    if ok_sb:
                        e2e_ok = True
                        http_status = st_sb
                        ttfb_ms = ttfb_sb
                        tcp_ms = ttfb_sb
                        used_core = "sing-box"
                    else:
                        last_err = err_sb or f"HTTP {st_sb}"
                except Exception as exc:
                    last_err = str(exc) or type(exc).__name__
            else:
                # Honest TCP reachability fallback for TCP-based protocols (not UDP-only hy2/tuic)
                if target.protocol in ("vless", "vmess", "trojan"):
                    ok_tcp, tcp_ms, err_tcp = await self._tcp_only_probe(target)
                    score = compute_proxy_score(ok_tcp, "tcp_only", tcp_ms, tcp_ms, 0.0, None, None, "", 0.0)
                    return ProxyResult(
                        raw=target.raw, protocol=target.protocol, detected_protocol=target.protocol,
                        host=target.host, port=target.port, remark=target.remark,
                        detail=target.detail_label(), ok=ok_tcp,
                        verify_level="tcp_only" if ok_tcp else "fail",
                        score=score, tcp_ms=round(tcp_ms, 1), ttfb_ms=round(tcp_ms, 1),
                        jitter_ms=0.0, http_status=0, tls_ok=None, udp_ok=None,
                        exit_ip="", exit_country="", exit_colo="", speed_kbps=0.0,
                        used_core="tcp-probe",
                        error="" if ok_tcp else (err_tcp[:90] or f"Needs sing-box ({needs_core_reason})"),
                    )
                return ProxyResult(
                    raw=target.raw, protocol=target.protocol, detected_protocol=target.protocol,
                    host=target.host, port=target.port, remark=target.remark,
                    detail=target.detail_label(), ok=False, verify_level="fail",
                    score=0, tcp_ms=0.0, ttfb_ms=0.0, jitter_ms=0.0, http_status=0,
                    tls_ok=None, udp_ok=None, exit_ip="", exit_country="", exit_colo="",
                    speed_kbps=0.0, used_core="none",
                    error=f"نیاز به نصب sing-box ({needs_core_reason})",
                )

        if not e2e_ok:
            return ProxyResult(
                raw=target.raw, protocol=target.protocol, detected_protocol=detected_proto,
                host=target.host, port=target.port, remark=target.remark,
                detail=target.detail_label(), ok=False, verify_level="fail",
                score=0, tcp_ms=round(tcp_ms, 1), ttfb_ms=round(ttfb_ms, 1),
                jitter_ms=0.0, http_status=http_status, tls_ok=None, udp_ok=None,
                exit_ip="", exit_country="", exit_colo="", speed_kbps=0.0,
                used_core=used_core, error=last_err[:100],
            )

        # ------------------------------------------------------------------
        # Phase 2: Optional Deep Checks (TLS, Cloudflare Trace IP/Geo, Jitter, UDP, Speed)
        # ------------------------------------------------------------------
        tls_ok: Optional[bool] = True if self.test_scheme == "https" else None
        exit_ip = ""
        exit_country = ""
        exit_colo = ""
        jitter_ms = 0.0
        udp_ok: Optional[bool] = None
        speed_kbps = 0.0

        # Run Trace + TLS check in one ultra-fast HTTPS request to 1.1.1.1/cdn-cgi/trace or cp.cloudflare.com!
        if used_core == "native" and (self.cfg.check_trace or (self.cfg.check_tls and tls_ok is None)):
            use_tls_trace = self.cfg.check_tls
            trace_port = 443 if use_tls_trace else 80
            try:
                s2, _ = await self._open_tunnel(target, detected_proto, "cp.cloudflare.com", trace_port)
                try:
                    st2, body2, ttfb2 = await _http_request_over_stream(
                        s2, "cp.cloudflare.com", "/cdn-cgi/trace",
                        use_tls=use_tls_trace, timeout=self.cfg.timeout_sec, insecure_tls=self.cfg.insecure_tls,
                    )
                    if 200 <= st2 < 400:
                        if use_tls_trace:
                            tls_ok = True
                        if self.cfg.check_trace:
                            for ln in body2.decode("utf-8", errors="ignore").splitlines():
                                if ln.startswith("ip="):
                                    exit_ip = ln[3:].strip()
                                elif ln.startswith("loc="):
                                    exit_country = ln[4:].strip().upper()
                                elif ln.startswith("colo="):
                                    exit_colo = ln[5:].strip().upper()
                        if self.cfg.check_jitter:
                            jitter_ms = round(abs(ttfb2 - ttfb_ms), 1)
                finally:
                    await s2.close()
            except Exception:
                if use_tls_trace and tls_ok is None:
                    tls_ok = False
                # If TLS failed but user still wants exit IP, try plain HTTP trace
                if self.cfg.check_trace and not exit_ip and use_tls_trace:
                    try:
                        s3, _ = await self._open_tunnel(target, detected_proto, "cp.cloudflare.com", 80)
                        try:
                            st3, body3, _ = await _http_request_over_stream(
                                s3, "cp.cloudflare.com", "/cdn-cgi/trace",
                                use_tls=False, timeout=self.cfg.timeout_sec, insecure_tls=True,
                            )
                            if 200 <= st3 < 400:
                                for ln in body3.decode("utf-8", errors="ignore").splitlines():
                                    if ln.startswith("ip="):
                                        exit_ip = ln[3:].strip()
                                    elif ln.startswith("loc="):
                                        exit_country = ln[4:].strip().upper()
                                    elif ln.startswith("colo="):
                                        exit_colo = ln[5:].strip().upper()
                        finally:
                            await s3.close()
                    except Exception:
                        pass
        elif used_core == "native" and self.cfg.check_jitter:
            # Extra quick ping to measure jitter
            try:
                sj, _ = await self._open_tunnel(target, detected_proto, self.test_host, self.test_port)
                try:
                    _, _, ttfb2 = await _http_request_over_stream(
                        sj, self.test_host, self.test_path,
                        use_tls=(self.test_scheme == "https"),
                        timeout=self.cfg.timeout_sec, insecure_tls=self.cfg.insecure_tls,
                    )
                    jitter_ms = round(abs(ttfb2 - ttfb_ms), 1)
                finally:
                    await sj.close()
            except Exception:
                pass

        # SOCKS5 UDP Associate check
        if self.cfg.check_udp and detected_proto == "socks5":
            udp_ok = await _test_socks5_udp(target, self.cfg.timeout_sec)

        # Lightweight Bandwidth / Speed test (~256KB)
        if self.cfg.check_speed and used_core == "native":
            try:
                sspd, _ = await self._open_tunnel(target, detected_proto, "speed.cloudflare.com", 443)
                try:
                    speed_kbps = await _speed_test_over_stream(sspd, self.cfg.timeout_sec, self.cfg.insecure_tls)
                finally:
                    await sspd.close()
            except Exception:
                speed_kbps = 0.0

        score = compute_proxy_score(
            ok=True, verify_level="e2e", ttfb_ms=ttfb_ms, tcp_ms=tcp_ms,
            jitter_ms=jitter_ms, tls_ok=tls_ok, udp_ok=udp_ok,
            exit_ip=exit_ip, speed_kbps=speed_kbps,
        )
        export_raw = target.raw
        if target.protocol == "auto" and "://" not in export_raw:
            export_raw = _build_concrete_uri(
                detected_proto, target.host, target.port,
                target.username, target.password, "", "", target.remark,
            )
        return ProxyResult(
            raw=export_raw,
            protocol=target.protocol,
            detected_protocol=detected_proto,
            host=target.host,
            port=target.port,
            remark=target.remark,
            detail=target.detail_label(),
            ok=True,
            verify_level="e2e",
            score=score,
            tcp_ms=round(tcp_ms, 1),
            ttfb_ms=round(ttfb_ms, 1),
            jitter_ms=jitter_ms,
            http_status=http_status,
            tls_ok=tls_ok,
            udp_ok=udp_ok,
            exit_ip=exit_ip,
            exit_country=exit_country,
            exit_colo=exit_colo,
            speed_kbps=speed_kbps,
            used_core=used_core,
        )

    async def probe(self, target: ProxyTarget) -> ProxyResult:
        res: Optional[ProxyResult] = None
        for attempt in range(self.cfg.retries + 1):
            await self.limiter.acquire()
            res = await self._probe_once(target)
            if res.ok:
                return res
            if attempt < self.cfg.retries:
                await asyncio.sleep(0.1 * (attempt + 1))
        assert res is not None
        return res


# ---------------------------------------------------------------------------
# Stateful ProxyScanJob (Pause / Resume / Stop / SSE / Disk Persistence)
# ---------------------------------------------------------------------------

class ProxyScanJob:
    def __init__(self, config: ProxyScanConfig, runs_root: Path):
        self.id = "proxy_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(2)
        self.cfg = config
        self.total = summarize_proxy_list(
            config.proxies_text, default_scheme=config.default_scheme, range_ports=config.range_ports
        )["total"]
        self.tested = 0
        self.working: list[ProxyResult] = []
        self.failed_count = 0
        self.state = "idle"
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

        by_proto: dict[str, int] = {}
        rtts: list[float] = []
        for r in self.working:
            p = r.detected_protocol
            by_proto[p] = by_proto.get(p, 0) + 1
            if r.ttfb_ms > 0:
                rtts.append(r.ttfb_ms)
        avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else 0.0

        return {
            "id": self.id,
            "state": self.state,
            "total": self.total,
            "tested": self.tested,
            "working_count": len(self.working),
            "failed_count": self.failed_count,
            "ss_count": by_proto.get("ss", 0),
            "socks_count": by_proto.get("socks5", 0) + by_proto.get("socks4", 0),
            "http_count": by_proto.get("http", 0) + by_proto.get("https", 0),
            "v2ray_count": by_proto.get("vless", 0) + by_proto.get("vmess", 0) + by_proto.get("trojan", 0),
            "mtproto_count": by_proto.get("mtproto", 0),
            "by_protocol": by_proto,
            "avg_rtt_ms": avg_rtt,
            "elapsed_sec": round(elapsed, 1),
            "rate_per_sec": round(rate, 1),
            "eta_sec": round(eta, 1),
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
        sorted_w = sorted(self.working, key=lambda r: (-r.score, r.ttfb_ms))
        all_txt = "\n".join(r.raw for r in sorted_w) + ("\n" if sorted_w else "")
        (self.run_dir / "working_all.txt").write_text(all_txt, encoding="utf-8")
        (self.run_dir / "working_base64.txt").write_text(
            base64.b64encode(all_txt.encode("utf-8")).decode("ascii"), encoding="utf-8"
        )
        groups = {
            "ss": ("ss",),
            "socks": ("socks5", "socks4"),
            "http": ("http", "https"),
            "v2ray": ("vless", "vmess", "trojan"),
            "mtproto": ("mtproto",),
        }
        for name, protos in groups.items():
            lines = [r.raw for r in sorted_w if r.detected_protocol in protos]
            if lines:
                (self.run_dir / f"working_{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

        (self.run_dir / "results.json").write_text(
            json.dumps(
                {"summary": self.snapshot(), "working": [asdict(r) for r in sorted_w]},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        with (self.run_dir / "results.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow([
                "protocol", "host", "port", "remark", "detail", "score", "verify_level",
                "tcp_ms", "ttfb_ms", "jitter_ms", "http_status", "tls_ok", "udp_ok",
                "exit_ip", "exit_country", "exit_colo", "speed_kbps", "raw",
            ])
            for r in sorted_w:
                w.writerow([
                    r.detected_protocol, r.host, r.port, r.remark, r.detail, r.score, r.verify_level,
                    r.tcp_ms, r.ttfb_ms, r.jitter_ms, r.http_status, r.tls_ok, r.udp_ok,
                    r.exit_ip, r.exit_country, r.exit_colo, r.speed_kbps, r.raw,
                ])

    async def _run(self) -> None:
        self.state = "running"
        self.started_at = time.monotonic()
        self._broadcast("status", self.snapshot())

        engine = ProxyProbeEngine(self.cfg)
        live_fh = (self.run_dir / "working_live.txt").open("w", encoding="utf-8")
        try:
            workers_n = max(1, min(self.cfg.workers, 256))
            queue: asyncio.Queue[Optional[ProxyTarget]] = asyncio.Queue(maxsize=workers_n * 3)
            last_prog = time.monotonic()

            async def producer() -> None:
                for item in iter_proxy_targets(
                    self.cfg.proxies_text,
                    default_scheme=self.cfg.default_scheme,
                    range_ports=self.cfg.range_ports,
                ):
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

                    res = await engine.probe(item)
                    self.tested += 1
                    if res.ok:
                        self.working.append(res)
                        live_fh.write(f"{res.raw}\n")
                        live_fh.flush()
                        self._broadcast("result", asdict(res))
                    else:
                        self.failed_count += 1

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
            self.working.sort(key=lambda r: (-r.score, r.ttfb_ms))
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
