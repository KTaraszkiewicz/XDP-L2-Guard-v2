"""SIEM/SOC exporters for XDP-L2-Guard v2 (ECS 8.x, Syslog CEF, Prometheus)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

try:
    from .bpf_codec import XdpEvent
except ImportError:  # pragma: no cover - direct script execution fallback
    from bpf_codec import XdpEvent


def _iso_utc_now(now_dt: datetime | None = None) -> str:
    dt = now_dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _escape_cef_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|")


def _escape_cef_ext(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def event_to_ecs(event: XdpEvent, observed_at: datetime | None = None) -> dict[str, Any]:
    """Normalize an `XdpEvent` into Elastic Common Schema (ECS 8.x) JSON."""
    payload: dict[str, Any] = {
        "@timestamp": _iso_utc_now(observed_at),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert",
            "category": ["network", "intrusion_detection"],
            "type": ["denied"] if event.action_name == "DROP" else ["connection"],
            "action": f"xdp_{event.action_name.lower()}",
            "module": "xdp_l2_guard",
            "severity": 73 if event.event_name in ("AUTO_BAN", "AUTO_DROP") else 47,
        },
        "source": {
            "ip": event.src_ip,
            "port": event.src_port,
        },
        "destination": {
            "ip": event.dst_ip,
            "port": event.dst_port,
        },
        "network": {
            "transport": event.protocol_name,
            "direction": "ingress",
        },
        "threat": {
            "framework": "MITRE ATT&CK",
            "technique": {
                "id": "T1498",
                "name": "Network Denial of Service",
            },
        },
        "xdp": {
            "action": event.action_name,
            "event_type": event.event_name,
            "tcp_flags": event.tcp_flags,
            "pps_estimate": event.pps_estimate,
            "kernel_timestamp_ns": event.timestamp_ns,
        },
    }
    return payload


def event_to_cef(event: XdpEvent) -> str:
    """Format an `XdpEvent` as a Syslog Common Event Format (CEF) line."""
    severity = 8 if event.event_name in ("AUTO_BAN", "AUTO_DROP") else 5
    signature_id = _escape_cef_header(event.event_name)
    name = _escape_cef_header(f"XDP-L2-Guard {event.event_name} ({event.action_name})")
    ext_parts = [
        f"src={_escape_cef_ext(event.src_ip)}",
        f"dst={_escape_cef_ext(event.dst_ip)}",
        f"spt={event.src_port}",
        f"dpt={event.dst_port}",
        f"proto={_escape_cef_ext(event.protocol_name.upper())}",
        f"act={_escape_cef_ext(event.action_name)}",
        f"cn1={event.pps_estimate}",
        "cn1Label=PpsEstimate",
        "cs1=T1498",
        "cs1Label=MitreTechnique",
    ]
    return f"CEF:0|KTaraszkiewicz|XDP-L2-Guard|2.0|{signature_id}|{name}|{severity}|{' '.join(ext_parts)}"


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(
    total_dropped: int,
    source_stats: list[tuple[str, int]],
    active_rules: int,
    auto_mitigate_enabled: bool,
    pps_threshold: int,
) -> str:
    """Render XDP-L2-Guard metrics in Prometheus text exposition format (0.0.4)."""
    lines = [
        "# HELP xdp_guard_packets_dropped_total Total packets dropped by XDP-L2-Guard",
        "# TYPE xdp_guard_packets_dropped_total counter",
        f"xdp_guard_packets_dropped_total {int(total_dropped)}",
        "# HELP xdp_guard_active_rules Current number of active filtering rules in action_map",
        "# TYPE xdp_guard_active_rules gauge",
        f"xdp_guard_active_rules {int(active_rules)}",
        "# HELP xdp_guard_auto_mitigate_enabled Autonomous PPS flood mitigation status (1=enabled, 0=disabled)",
        "# TYPE xdp_guard_auto_mitigate_enabled gauge",
        f"xdp_guard_auto_mitigate_enabled {1 if auto_mitigate_enabled else 0}",
        "# HELP xdp_guard_pps_threshold Configured per-source PPS flood threshold",
        "# TYPE xdp_guard_pps_threshold gauge",
        f"xdp_guard_pps_threshold {int(pps_threshold)}",
        "# HELP xdp_guard_source_packets_total Observed packets per source IPv4 address",
        "# TYPE xdp_guard_source_packets_total counter",
    ]
    for src_ip, count in source_stats:
        escaped_ip = _escape_prom_label(src_ip)
        lines.append(f'xdp_guard_source_packets_total{{source_ip="{escaped_ip}"}} {int(count)}')
    return "\n".join(lines) + "\n"
