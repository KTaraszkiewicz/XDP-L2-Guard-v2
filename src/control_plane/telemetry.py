#!/usr/bin/env python3
"""Live per-CPU eBPF telemetry monitor and SOC exporter (table, JSON, ECS, CEF)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Callable

try:
    from .bpf_codec import (
        ACTION_DROP,
        EVENT_RULE_DROP,
        XdpEvent,
        parse_action_map_dump,
        parse_source_stats_dump,
        parse_total_dropped_dump,
    )
    from .ecs_exporter import event_to_cef, event_to_ecs
except ImportError:  # pragma: no cover - direct script execution fallback
    from bpf_codec import (
        ACTION_DROP,
        EVENT_RULE_DROP,
        XdpEvent,
        parse_action_map_dump,
        parse_source_stats_dump,
        parse_total_dropped_dump,
    )
    from ecs_exporter import event_to_cef, event_to_ecs


def _run_bpftool(map_name: str) -> str:
    res = subprocess.run(
        ["bpftool", "-j", "map", "dump", "name", map_name],
        text=True,
        capture_output=True,
    )
    if res.returncode != 0:
        return ""
    return res.stdout


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def build_snapshot_events(
    source_stats: list[tuple[str, int]],
    action_rules_json: str,
) -> list[XdpEvent]:
    """Build XdpEvent objects from active drop rules and source statistics."""
    events: list[XdpEvent] = []
    now_ns = time.time_ns()
    rules = {r.src_ip: r for r in parse_action_map_dump(action_rules_json)}
    for src_ip, pkt_count in source_stats:
        rule = rules.get(src_ip)
        if rule and rule.target == ACTION_DROP:
            events.append(
                XdpEvent(
                    timestamp_ns=now_ns,
                    src_ip=src_ip,
                    dst_ip="0.0.0.0",
                    src_port=0,
                    dst_port=0,
                    protocol=0,
                    action=rule.target,
                    event_type=EVENT_RULE_DROP,
                    pps_estimate=rule.dropped_packets or pkt_count,
                )
            )
    return events


def render_once(
    fmt: str,
    top_n: int,
    dump_fn: Callable[[str], str] = _run_bpftool,
) -> bool:
    """Fetch telemetry once and emit in the requested format. Returns False if maps are missing."""
    stats_raw = dump_fn("src_stats_map")
    dropped_raw = dump_fn("total_dropped")
    action_raw = dump_fn("action_map")

    if not stats_raw and not dropped_raw and not action_raw:
        return False

    stats = parse_source_stats_dump(stats_raw)[:top_n]
    total_dropped = parse_total_dropped_dump(dropped_raw)

    if fmt == "table":
        clear_screen()
        print("=== XDP-L2-Guard v2 Telemetry (PERCPU) ===")
        print(f"Total Dropped Packets: {total_dropped}\n")
        print(f"{'SOURCE IP':<18} | {'PACKETS':<12}")
        print("-" * 33)
        for ip_addr, count in stats:
            print(f"{ip_addr:<18} | {count:<12}")
        return True

    if fmt == "json":
        payload = {
            "total_dropped": total_dropped,
            "sources": [{"source_ip": ip_addr, "packets": count} for ip_addr, count in stats],
        }
        print(json.dumps(payload))
        return True

    events = build_snapshot_events(stats, action_raw)
    if fmt == "ecs":
        for ev in events:
            print(json.dumps(event_to_ecs(ev)))
        return True

    if fmt == "cef":
        for ev in events:
            print(event_to_cef(ev))
        return True

    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="XDP-L2-Guard v2 Live Telemetry Monitor")
    parser.add_argument(
        "--format",
        choices=["table", "json", "ecs", "cef"],
        default="table",
        help="Output format (default: table)",
    )
    parser.add_argument("--interval", type=float, default=1.0, help="Refresh interval in seconds")
    parser.add_argument("--once", action="store_true", help="Print one snapshot and exit")
    parser.add_argument("--top", type=int, default=25, help="Maximum source IPs to display")
    args = parser.parse_args(argv)

    try:
        while True:
            ok = render_once(fmt=args.format, top_n=max(1, args.top))
            if not ok:
                print("Error: XDP telemetry maps not found. Is the XDP program loaded?", file=sys.stderr)
                return 1
            if args.once:
                return 0
            time.sleep(max(0.1, args.interval))
    except KeyboardInterrupt:
        print("\nExiting...")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
