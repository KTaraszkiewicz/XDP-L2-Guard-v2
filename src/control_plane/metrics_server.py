#!/usr/bin/env python3
"""Lightweight Prometheus /metrics and /healthz HTTP exporter for XDP-L2-Guard v2."""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

try:
    from .bpf_codec import (
        GuardConfig,
        parse_action_map_dump,
        parse_guard_config_dump,
        parse_source_stats_dump,
        parse_total_dropped_dump,
    )
    from .ecs_exporter import render_prometheus_metrics
except ImportError:  # pragma: no cover - direct script execution fallback
    from bpf_codec import (
        GuardConfig,
        parse_action_map_dump,
        parse_guard_config_dump,
        parse_source_stats_dump,
        parse_total_dropped_dump,
    )
    from ecs_exporter import render_prometheus_metrics


@dataclass(frozen=True)
class MetricsSnapshot:
    """Point-in-time telemetry snapshot extracted from eBPF maps."""

    total_dropped: int
    source_stats: list[tuple[str, int]]
    active_rules: int
    guard_config: GuardConfig


MetricsProvider = Callable[[], MetricsSnapshot]


class DemoMetricsProvider:
    """Monotonic synthetic telemetry generator for live Grafana/Prometheus demos."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._start = self._clock()
        self._last = self._start
        self._total_dropped = 0
        self._sources: dict[str, int] = {
            "10.0.0.2": 0,
            "203.0.113.45": 0,
            "198.51.100.7": 0,
            "192.0.2.88": 0,
        }

    def __call__(self) -> MetricsSnapshot:
        with self._lock:
            now = self._clock()
            dt = max(0.05, now - self._last)
            elapsed = max(0.0, now - self._start)
            self._last = now

            wave = 0.5 + 0.5 * math.sin(elapsed / 8.0)
            burst = 1.0 if (int(elapsed) % 20) < 10 else 0.25

            inc_map = {
                "10.0.0.2": max(1, int(dt * (180 + 420 * burst))),
                "203.0.113.45": max(1, int(dt * (90 + 310 * wave))),
                "198.51.100.7": max(1, int(dt * (45 + 110 * wave))),
                "192.0.2.88": max(1, int(dt * 30)),
            }
            for ip_addr, delta in inc_map.items():
                self._sources[ip_addr] += delta

            dropped_delta = int(inc_map["10.0.0.2"] * 0.85 + inc_map["203.0.113.45"] * 0.6)
            self._total_dropped += max(1, dropped_delta)

            sorted_sources = sorted(self._sources.items(), key=lambda row: row[1], reverse=True)
            return MetricsSnapshot(
                total_dropped=self._total_dropped,
                source_stats=sorted_sources,
                active_rules=3,
                guard_config=GuardConfig(
                    auto_mitigate_enabled=True,
                    pps_threshold=1000,
                    ban_ttl_sec=60,
                    syn_only=True,
                ),
            )


def _bpftool_dump(map_name: str) -> str:
    res = subprocess.run(
        ["bpftool", "-j", "map", "dump", "name", map_name],
        text=True,
        capture_output=True,
    )
    if res.returncode != 0:
        return ""
    return res.stdout


def collect_bpftool_snapshot() -> MetricsSnapshot:
    """Read live counters and configuration from pinned/loaded eBPF maps via bpftool."""
    total_dropped = parse_total_dropped_dump(_bpftool_dump("total_dropped"))
    source_stats = parse_source_stats_dump(_bpftool_dump("src_stats_map"))
    rules = parse_action_map_dump(_bpftool_dump("action_map"))
    gcfg = parse_guard_config_dump(_bpftool_dump("guard_cfg_map"))
    return MetricsSnapshot(
        total_dropped=total_dropped,
        source_stats=source_stats,
        active_rules=len(rules),
        guard_config=gcfg,
    )


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with SO_REUSEADDR enabled for fast restarts."""

    allow_reuse_address = True


def create_metrics_server(
    host: str = "127.0.0.1",
    port: int = 9108,
    provider: MetricsProvider = collect_bpftool_snapshot,
    ecs_log_path: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer exposing `/metrics` and `/healthz`."""

    class MetricsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/metrics":
                snap = provider()
                body = render_prometheus_metrics(
                    total_dropped=snap.total_dropped,
                    source_stats=snap.source_stats,
                    active_rules=snap.active_rules,
                    auto_mitigate_enabled=snap.guard_config.auto_mitigate_enabled,
                    pps_threshold=snap.guard_config.pps_threshold,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/healthz":
                snap = provider()
                payload = {
                    "status": "ok",
                    "active_rules": snap.active_rules,
                    "total_dropped": snap.total_dropped,
                    "auto_mitigate_enabled": snap.guard_config.auto_mitigate_enabled,
                    "ecs_log_configured": bool(ecs_log_path),
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return ReusableThreadingHTTPServer((host, port), MetricsHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="XDP-L2-Guard v2 Prometheus Metrics Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9108, help="Listen port (default: 9108)")
    parser.add_argument("--ecs-log", default=None, help="Optional ECS JSONL file path reference")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Serve synthetic monotonic flood telemetry without requiring eBPF/bpftool",
    )
    args = parser.parse_args(argv)

    ecs_path = Path(args.ecs_log) if args.ecs_log else None
    provider: MetricsProvider = DemoMetricsProvider() if args.demo else collect_bpftool_snapshot
    server = create_metrics_server(
        host=args.host,
        port=args.port,
        provider=provider,
        ecs_log_path=ecs_path,
    )
    actual_host, actual_port = server.server_address[:2]
    mode = "DEMO" if args.demo else "eBPF"
    print(f"Serving XDP-L2-Guard [{mode}] metrics on http://{actual_host}:{actual_port}/metrics")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down metrics server...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
