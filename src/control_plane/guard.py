#!/usr/bin/env python3
"""XDP-L2-Guard v2 CLI for managing eBPF packet filtering and auto-mitigation policies."""

from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable

try:
    from .bpf_codec import (
        ACTION_NAT,
        ACTION_REDIRECT,
        ACTION_VALUES,
        GuardConfig,
        bytes_to_hex,
        ip_to_hex,
        pack_action_cfg,
        pack_guard_cfg,
        parse_action_map_dump,
        parse_guard_config_dump,
    )
except ImportError:  # pragma: no cover - direct script execution fallback
    from bpf_codec import (
        ACTION_NAT,
        ACTION_REDIRECT,
        ACTION_VALUES,
        GuardConfig,
        bytes_to_hex,
        ip_to_hex,
        pack_action_cfg,
        pack_guard_cfg,
        parse_action_map_dump,
        parse_guard_config_dump,
    )


@dataclass
class CmdResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


CmdRunner = Callable[[str], CmdResult]


def run_cmd(cmd: str) -> CmdResult:
    res = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    return CmdResult(returncode=res.returncode, stdout=res.stdout, stderr=res.stderr)


def get_map_id(name: str, cmd_runner: CmdRunner = run_cmd) -> str | None:
    res = cmd_runner(f"bpftool map list | grep -m 1 {name}")
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return res.stdout.splitlines()[0].split(":")[0].strip()


def get_ifindex(iface: str, cmd_runner: CmdRunner = run_cmd) -> int | None:
    res = cmd_runner(f"ip -o link show dev {iface}")
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        return int(res.stdout.split(":")[0].strip())
    except (IndexError, ValueError):
        return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="XDP-L2-Guard v2 CLI")
    parser.add_argument("-A", "--append", action="store_true", help="Add or update filtering rule")
    parser.add_argument("-D", "--delete", action="store_true", help="Delete filtering rule")
    parser.add_argument("-L", "--list", action="store_true", help="List active rules and drop counts")
    parser.add_argument("-s", "--source", help="Source IPv4 address to filter")
    parser.add_argument("-d", "--destination", help="Alias for source IPv4 address")
    parser.add_argument(
        "-j",
        "--jump",
        choices=["PASS", "DROP", "TX", "REDIRECT", "NAT"],
        help="Action target",
    )
    parser.add_argument("--to-destination", help="NAT or DNAT target IPv4 address")
    parser.add_argument("--oif", help="Redirect output network interface")

    parser.add_argument(
        "--auto-mitigate",
        choices=["on", "off"],
        help="Enable or disable autonomous PPS flood mitigation in kernel",
    )
    parser.add_argument(
        "--pps-threshold",
        type=int,
        default=1000,
        help="Per-source packets-per-second threshold for auto-ban (default: 1000)",
    )
    parser.add_argument(
        "--ban-ttl",
        type=int,
        default=60,
        help="Auto-ban duration in seconds (default: 60)",
    )
    parser.add_argument(
        "--syn-only",
        action="store_true",
        help="Count only TCP SYN packets toward the auto-mitigation threshold",
    )
    parser.add_argument(
        "--show-config",
        action="store_true",
        help="Display current kernel auto-mitigation configuration",
    )
    return parser


def handle_show_config(cmd_runner: CmdRunner) -> int:
    cfg_map_id = get_map_id("guard_cfg_map", cmd_runner)
    if not cfg_map_id:
        print("Error: guard_cfg_map not found")
        return 1
    res = cmd_runner(f"bpftool -j map dump id {cfg_map_id}")
    if res.returncode != 0:
        print(f"Error reading guard_cfg_map: {res.stderr}")
        return 1
    cfg = parse_guard_config_dump(res.stdout)
    print(
        f"Auto-Mitigate: {'ON' if cfg.auto_mitigate_enabled else 'OFF'} | "
        f"PPS Threshold: {cfg.pps_threshold} | "
        f"Ban TTL: {cfg.ban_ttl_sec}s | "
        f"SYN-Only: {'YES' if cfg.syn_only else 'NO'}"
    )
    return 0


def handle_auto_mitigate(args: argparse.Namespace, cmd_runner: CmdRunner) -> int:
    cfg_map_id = get_map_id("guard_cfg_map", cmd_runner)
    if not cfg_map_id:
        print("Error: guard_cfg_map not found")
        return 1

    cfg = GuardConfig(
        auto_mitigate_enabled=(args.auto_mitigate == "on"),
        pps_threshold=max(0, args.pps_threshold),
        ban_ttl_sec=max(1, args.ban_ttl),
        syn_only=bool(args.syn_only),
    )
    val_hex = bytes_to_hex(pack_guard_cfg(cfg))
    res = cmd_runner(f"bpftool map update id {cfg_map_id} key hex 00 00 00 00 value hex {val_hex}")
    if res.returncode != 0:
        print(f"Error updating guard_cfg_map: {res.stderr}")
        return 1
    print(
        f"Updated auto-mitigation: {'ON' if cfg.auto_mitigate_enabled else 'OFF'} "
        f"(threshold={cfg.pps_threshold} pps, ttl={cfg.ban_ttl_sec}s, syn_only={cfg.syn_only})"
    )
    return 0


def handle_list_rules(act_map_id: str, cmd_runner: CmdRunner) -> int:
    print(f"{'SOURCE IP':<15} | {'ACTION':<10} | {'PKTS':<8} | {'DETAILS'}")
    print("-" * 60)
    res = cmd_runner(f"bpftool -j map dump id {act_map_id}")
    if res.stdout:
        for rule in parse_action_map_dump(res.stdout):
            details = ""
            if rule.target == ACTION_NAT:
                details = f"to {rule.new_ip}"
            elif rule.target == ACTION_REDIRECT:
                details = f"to ifindex {rule.ifindex}"
                if rule.new_ip and rule.new_ip != "0.0.0.0":
                    details += f" (dnat {rule.new_ip})"
            print(f"{rule.src_ip:<15} | {rule.action_name:<10} | {rule.dropped_packets:<8} | {details}")
    return 0


def main(argv: list[str] | None = None, cmd_runner: CmdRunner = run_cmd) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.show_config:
        return handle_show_config(cmd_runner)

    if args.auto_mitigate is not None:
        return handle_auto_mitigate(args, cmd_runner)

    act_map_id = get_map_id("action_map", cmd_runner)
    dev_map_id = get_map_id("dev_map", cmd_runner)

    if not act_map_id:
        print("Error: action_map not found")
        return 1

    if args.list:
        return handle_list_rules(act_map_id, cmd_runner)

    target_ip = args.source or args.destination

    if args.append:
        if not target_ip or not args.jump:
            print("Error: -A requires -s <IP> and -j <ACTION>")
            return 1

        target = ACTION_VALUES[args.jump]
        new_ip = "0.0.0.0"

        if args.jump in ("NAT", "REDIRECT"):
            if args.to_destination:
                new_ip = args.to_destination
            elif args.jump == "NAT":
                print("Error: NAT requires --to-destination <IP>")
                return 1

        ifindex = 0
        if args.jump == "REDIRECT":
            if not args.oif:
                print("Error: REDIRECT requires --oif <IFACE>")
                return 1
            if not dev_map_id:
                print("Error: dev_map not found")
                return 1
            resolved_ifindex = get_ifindex(args.oif, cmd_runner)
            if not resolved_ifindex:
                print(f"Error: Interface {args.oif} not found")
                return 1
            ifindex = resolved_ifindex

            ifindex_hex = bytes_to_hex(ifindex.to_bytes(4, byteorder="little"))
            cmd_runner(f"bpftool map update id {dev_map_id} key hex {ifindex_hex} value hex {ifindex_hex}")

        val_hex = bytes_to_hex(pack_action_cfg(target=target, new_ip=new_ip, ifindex=ifindex))
        res = cmd_runner(
            f"bpftool map update id {act_map_id} key hex {ip_to_hex(target_ip)} value hex {val_hex}"
        )
        if res.returncode == 0:
            print(f"Added rule: {target_ip} -> {args.jump}")
            return 0
        print(f"Error adding rule: {res.stderr}")
        return 1

    if args.delete:
        if not target_ip:
            print("Error: -D requires -s <IP>")
            return 1
        res = cmd_runner(f"bpftool map delete id {act_map_id} key hex {ip_to_hex(target_ip)}")
        if res.returncode == 0:
            print(f"Deleted rule for {target_ip}")
            return 0
        print(f"Error deleting rule: {res.stderr}")
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
