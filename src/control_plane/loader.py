#!/usr/bin/env python3
"""XDP-L2-Guard v2 CO-RE loader and lifecycle orchestrator."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from bpf_codec import parse_action_map_dump, parse_total_dropped_dump
from utils import setup_logger


def run_cmd(cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, shell=True, text=True, capture_output=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="XDP-L2-Guard v2 CO-RE Control Plane")
    parser.add_argument("-i", "--interface", required=True, help="Network interface")
    parser.add_argument("--generic", action="store_true", help="Force XDP generic mode")
    parser.add_argument("--debug", action="store_true", help="Compile data plane with DEBUG_XDP=1")
    parser.add_argument("-n", "--non-interactive", action="store_true", help="Exit after attachment")
    args = parser.parse_args()

    logger = setup_logger()
    interface = args.interface
    control_plane_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.abspath(os.path.join(control_plane_dir, "../../"))
    bpf_obj_file = os.path.join(project_root, "src/data_plane/filter.o")

    logger.info(f"Initializing engine on {interface}")

    make_target = "DEBUG=1 all" if args.debug else "all"
    compile_res = run_cmd(f"make -C {project_root} clean && make -C {project_root} {make_target}")
    if compile_res.returncode != 0:
        logger.error(f"Compilation error:\n{compile_res.stderr}")
        sys.exit(1)

    if not os.path.exists(bpf_obj_file):
        logger.error("Error: filter.o not found")
        sys.exit(1)

    xdp_mode = "xdpgeneric" if args.generic else "xdpdrv"
    if not args.generic:
        logger.info("Attaching in native mode")

    run_cmd(f"ip link set dev {interface} xdpgeneric off")
    run_cmd(f"ip link set dev {interface} xdpdrv off")
    run_cmd(f"ip link set dev {interface} xdp off")

    attach_res = run_cmd(
        f"ip -force link set dev {interface} {xdp_mode} obj {bpf_obj_file} sec xdp"
    )
    if attach_res.returncode != 0:
        logger.error(f"Mount error:\n{attach_res.stderr}")
        sys.exit(1)

    logger.info("Attached to XDP")

    if args.non_interactive:
        return

    logger.info("Monitoring active (Ctrl+C to abort)")

    try:
        while True:
            time.sleep(1)
            dump_res = run_cmd("bpftool -j map dump name action_map")
            total_res = run_cmd("bpftool -j map dump name total_dropped")
            total_drops = (
                parse_total_dropped_dump(total_res.stdout)
                if total_res.returncode == 0 and total_res.stdout.strip()
                else 0
            )

            if dump_res.returncode == 0 and dump_res.stdout.strip():
                rules = parse_action_map_dump(dump_res.stdout)
                if rules:
                    print("\n" + "-" * 50)
                    logger.info(f"Total dropped: {total_drops} | Active rules: {len(rules)}")
                    for rule in rules:
                        logger.info(
                            f" -> Source [{rule.src_ip}] action={rule.action_name} "
                            f"blocked={rule.dropped_packets} pkts"
                        )
                    print("-" * 50)
                else:
                    sys.stdout.write(". ")
                    sys.stdout.flush()
            else:
                sys.stdout.write(". ")
                sys.stdout.flush()

    except KeyboardInterrupt:
        print()
        logger.info("SIGINT caught. Dismantling...")
    finally:
        logger.info(f"Detaching XDP from {interface}...")
        run_cmd(f"ip link set dev {interface} {xdp_mode} off")
        run_cmd(f"ip link set dev {interface} xdp off")
        logger.info("Cleanup complete")


if __name__ == "__main__":
    main()
