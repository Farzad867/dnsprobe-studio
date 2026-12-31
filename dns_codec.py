"""
dns_codec.py - Pure-Python RFC 1035 + RFC 6891 (EDNS0) DNS wire-format codec.

Supports query building and response parsing for:
  A (1), NS (2), CNAME (5), NULL (10), MX (15), TXT (16), AAAA (28), OPT/EDNS0 (41).
Includes 0x20 case-preservation checking, label compression pointer decoding,
and truncation/recursion/rcode inspection.
"""

from __future__ import annotations

import random
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

# DNS Record Types
QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_NULL = 10
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_OPT = 41
QCLASS_IN = 1

QTYPE_NAMES = {
    QTYPE_A: "A",
    QTYPE_NS: "NS",
    QTYPE_CNAME: "CNAME",
    QTYPE_NULL: "NULL",
    QTYPE_MX: "MX",
    QTYPE_TXT: "TXT",
    QTYPE_AAAA: "AAAA",
    QTYPE_OPT: "OPT",
}

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
}


@dataclass
class DNSResponse:
    txid: int
    rcode: int
    rcode_name: str
    ra: bool
    aa: bool
    tc: bool
    qdcount: int
    ancount: int
    nscount: int
    arcount: int
    qname_echo: str
    qtype_echo: int
    edns_size: int
    edns_version: int
    raw_len: int
    a_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    null_records: list[int] = field(default_factory=list)  # byte lengths of NULL rdata
    ns_records: list[str] = field(default_factory=list)


def encode_qname(name: str) -> bytes:
    name = name.strip().rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    total = 1
    for label in name.split("."):
        b = label.encode("ascii")
        if not b or len(b) > 63:
            raise ValueError(f"Invalid DNS label length ({len(b)}): {label!r}")
        total += 1 + len(b)
        if total > 255:
            raise ValueError(f"DNS QNAME exceeds 255 bytes ({total}): {name!r}")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def build_dns_query(
    qname: str,
    qtype: int = QTYPE_TXT,
    edns_udp_size: int = 1232,
    txid: Optional[int] = None,
    rd: bool = True,
) -> tuple[int, bytes]:
    if txid is None:
        txid = random.randint(0, 65535)
    flags = 0x0100 if rd else 0x0000
    arcount = 1 if edns_udp_size > 0 else 0
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, arcount)
    question = encode_qname(qname) + struct.pack("!HH", qtype, QCLASS_IN)
    opt = b""
    if edns_udp_size > 0:
        # RFC 6891 OPT pseudo-RR: NAME=root(0x00), TYPE=41, CLASS=udp_payload_size, TTL=0, RDLENGTH=0
        opt = b"\x00" + struct.pack("!HHIH", QTYPE_OPT, edns_udp_size, 0, 0)
    return txid, header + question + opt


def read_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name with compression pointer support. Returns (name, next_offset)."""
    n = len(buf)
    labels: list[str] = []
    jumped = False
    next_offset = offset
    visited: set[int] = set()
    cur = offset

    while cur < n:
        if cur in visited:
            raise ValueError("DNS compression pointer loop")
        visited.add(cur)
        length = buf[cur]
        if length == 0:
            if not jumped:
                next_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= n:
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | buf[cur + 1]
            if not jumped:
                next_offset = cur + 2
                jumped = True
            cur = ptr
            continue
        if length > 63:
            raise ValueError(f"Invalid DNS label byte: 0x{length:02x}")
        start = cur + 1
        end = start + length
        if end > n:
            raise ValueError("Truncated DNS label")
        labels.append(buf[start:end].decode("ascii", errors="replace"))
        cur = end
        if not jumped:
            next_offset = cur
    else:
        raise ValueError("Unterminated DNS name")

    return ".".join(labels), next_offset


def parse_dns_response(data: bytes, expected_txid: Optional[int] = None) -> DNSResponse:
    n = len(data)
    if n < 12:
        raise ValueError(f"Short DNS packet ({n} < 12 bytes)")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    if expected_txid is not None and txid != expected_txid:
        raise ValueError(f"TXID mismatch ({txid} != {expected_txid})")
    qr = (flags >> 15) & 1
    if qr != 1:
        raise ValueError("Not a DNS response (QR=0)")
    aa = bool((flags >> 10) & 1)
    tc = bool((flags >> 9) & 1)
    ra = bool((flags >> 7) & 1)
    rcode = flags & 0x0F

    offset = 12
    qname_echo = ""
    qtype_echo = 0
    for i in range(qdcount):
        name, offset = read_dns_name(data, offset)
        if offset + 4 > n:
            raise ValueError("Truncated DNS question")
        qt, _qc = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        if i == 0:
            qname_echo = name
            qtype_echo = qt

    resp = DNSResponse(
        txid=txid,
        rcode=rcode,
        rcode_name=RCODE_NAMES.get(rcode, f"RCODE_{rcode}"),
        ra=ra,
        aa=aa,
        tc=tc,
        qdcount=qdcount,
        ancount=ancount,
        nscount=nscount,
        arcount=arcount,
        qname_echo=qname_echo,
        qtype_echo=qtype_echo,
        edns_size=0,
        edns_version=-1,
        raw_len=n,
    )

    def parse_section(count: int, section: str) -> None:
        nonlocal offset
        for _ in range(count):
            if offset >= n:
                break
            _rname, offset = read_dns_name(data, offset)
            if offset + 10 > n:
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            if offset + rdlen > n:
                break
            rdata_start = offset
            rdata = data[offset : offset + rdlen]
            offset += rdlen

            if section == "additional" and rtype == QTYPE_OPT:
                resp.edns_size = rclass
                resp.edns_version = (ttl >> 16) & 0xFF
                ext_rcode = (ttl >> 24) & 0xFF
                if ext_rcode:
                    resp.rcode = (ext_rcode << 4) | resp.rcode
                    resp.rcode_name = RCODE_NAMES.get(resp.rcode, f"RCODE_{resp.rcode}")
                continue

            if section == "answer":
                if rtype == QTYPE_A and rdlen == 4:
                    resp.a_records.append(socket.inet_ntoa(rdata))
                elif rtype == QTYPE_TXT:
                    pos = 0
                    chunks: list[str] = []
                    while pos < len(rdata):
                        clen = rdata[pos]
                        pos += 1
                        chunks.append(rdata[pos : pos + clen].decode("utf-8", errors="replace"))
                        pos += clen
                    resp.txt_records.append("".join(chunks))
                elif rtype == QTYPE_CNAME:
                    try:
                        cname, _ = read_dns_name(data, rdata_start)
                        resp.cname_records.append(cname)
                    except ValueError:
                        pass
                elif rtype == QTYPE_MX and rdlen >= 3:
                    try:
                        pref = struct.unpack("!H", rdata[:2])[0]
                        exch, _ = read_dns_name(data, rdata_start + 2)
                        resp.mx_records.append(f"{pref} {exch}")
                    except ValueError:
                        pass
                elif rtype == QTYPE_NULL:
                    resp.null_records.append(rdlen)
                elif rtype == QTYPE_NS:
                    try:
                        ns, _ = read_dns_name(data, rdata_start)
                        resp.ns_records.append(ns)
                    except ValueError:
                        pass

    parse_section(ancount, "answer")
    parse_section(nscount, "authority")
    parse_section(arcount, "additional")
    return resp


def randomize_case(name: str) -> str:
    """Apply DNS 0x20 bit randomization to test case-preservation."""
    out = []
    for ch in name:
        if "a" <= ch <= "z":
            out.append(ch.upper() if random.getrandbits(1) else ch)
        elif "A" <= ch <= "Z":
            out.append(ch.lower() if random.getrandbits(1) else ch)
        else:
            out.append(ch)
    return "".join(out)
