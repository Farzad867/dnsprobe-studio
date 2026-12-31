#!/usr/bin/env python3
"""
dnsprobe.py - CLI interface for the dnsprobe multiplexed DNS / DoT / DoH protocol engine.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from engine import ScanConfig, ScanJob

BASE_DIR = Path(__file__).resolve().parent


async def run_cli(args: argparse.Namespace) -> int:
    in_path = Path(args.input) if args.input else (BASE_DIR / "public_resolvers.txt")
    if not in_path.is_file():
        print(f"Error: resolvers file not found: {in_path}", file=sys.stderr)
        return 1
    resolvers_text = in_path.read_text(encoding="utf-8-sig")

    domains_text = ""
    if args.domains_file:
        dp = Path(args.domains_file)
        if not dp.is_file():
            print(f"Error: domains file not found: {dp}", file=sys.stderr)
            return 1
        domains_text = dp.read_text(encoding="utf-8-sig")
    elif args.dnstt_domain:
        domains_text = "\n".join(args.dnstt_domain)

    cfg = ScanConfig(
        resolvers_text=resolvers_text,
        domains_text=domains_text,
        mode=args.mode,
        control_domain=args.control_domain,
        workers=args.workers,
        rate_qps=args.rate,
        timeout_sec=args.timeout,
        retries=args.retries,
        edns_size=args.edns_size,
        udp_pool_size=args.udp_pool,
        check_hijack=not args.no_hijack_check,
        check_dnstt=not args.no_dnstt,
        check_slipstream=not args.no_slipstream,
        check_iodine=not args.no_iodine,
        check_tcp_fallback=args.tcp_fallback,
        strict_labels=args.strict,
        require_edns=args.require_edns,
        insecure_tls=args.insecure,
        save_dir=args.save_dir,
    )

    job = ScanJob(cfg, BASE_DIR / "runs")
    q = job.subscribe()
    print(
        f"dnsprobe v2 | targets={job.total} domains={len(job.domains) or 1} "
        f"mode={cfg.mode} workers={cfg.workers} rate={cfg.rate_qps}/s",
        file=sys.stderr,
    )
    task = job.start()

    try:
        while True:
            ev = await q.get()
            et = ev["event"]
            data = ev["data"]
            if et == "result" and not args.quiet:
                d_mark = "dnstt:OK" if data["dnstt_ok"] else "dnstt:--"
                if data["dnstt_live"]:
                    d_mark = "dnstt:LIVE"
                s_mark = f"slip:{data['burst_pass']}" if data["slipstream_ok"] else f"slip:--({data['burst_pass']})"
                i_mark = "iodine:OK" if data["iodine_ok"] else "iodine:--"
                print(
                    f"  [{data['score']:3d}] {data['transport'].upper():3s} {data['target']:<36s} "
                    f"{data['rtt_ms']:6.1f}ms  edns={data['edns_size']:<4d} {d_mark:<10s} {s_mark:<13s} {i_mark}",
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
        f"(dnstt={snap['dnstt_count']}, slipstream={snap['slipstream_count']}, iodine={snap['iodine_count']})"
    )
    print(f"Saved results to: {snap['run_dir']}")
    if args.output:
        sorted_w = sorted(job.working, key=lambda r: (-r.score, r.rtt_ms))
        Path(args.output).write_text("\n".join(r.target for r in sorted_w) + ("\n" if sorted_w else ""), encoding="utf-8")
        print(f"Exported sorted list to: {args.output}")
    if args.json:
        src = Path(snap["run_dir"]) / "results.json"
        if src.is_file():
            Path(args.json).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    print("=" * 78)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DNSProbe v2 - Async DNS / dnstt / Slipstream / iodine Protocol Tester")
    p.add_argument("-i", "--input", help="Resolvers/CIDRs .txt file (default: public_resolvers.txt)")
    p.add_argument("-d", "--domains-file", help="Tunnel domains .txt file (one domain per line)")
    p.add_argument("--dnstt-domain", action="append", help="Single tunnel domain (repeatable)")
    p.add_argument("-o", "--output", help="Optional extra output path for sorted working resolvers")
    p.add_argument("--json", help="Optional extra path for JSON report")
    p.add_argument("--save-dir", help="Custom directory to store run artifacts")
    p.add_argument("--mode", choices=["all", "udp", "tcp", "dot", "doh"], default="all")
    p.add_argument("--control-domain", default="cloudflare.com")
    p.add_argument("--workers", type=int, default=96)
    p.add_argument("--rate", type=float, default=150.0)
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--retries", type=int, default=1)
    p.add_argument("--edns-size", type=int, default=1232)
    p.add_argument("--udp-pool", type=int, default=8)
    p.add_argument("--no-hijack-check", action="store_true")
    p.add_argument("--no-dnstt", action="store_true")
    p.add_argument("--no-slipstream", action="store_true")
    p.add_argument("--no-iodine", action="store_true")
    p.add_argument("--tcp-fallback", action="store_true")
    p.add_argument("--strict", action="store_true", default=True)
    p.add_argument("--require-edns", action="store_true")
    p.add_argument("--insecure", action="store_true")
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
