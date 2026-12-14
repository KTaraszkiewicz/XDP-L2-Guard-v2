from datetime import datetime, timezone

from control_plane.bpf_codec import ACTION_DROP, EVENT_AUTO_BAN, XdpEvent
from control_plane.ecs_exporter import event_to_cef, event_to_ecs, render_prometheus_metrics


def _sample_event() -> XdpEvent:
    return XdpEvent(
        timestamp_ns=987654321,
        src_ip="203.0.113.45",
        dst_ip="10.0.0.10",
        src_port=44112,
        dst_port=443,
        protocol=6,
        action=ACTION_DROP,
        event_type=EVENT_AUTO_BAN,
        tcp_flags=0x02,
        pps_estimate=2400,
    )


def test_event_to_ecs_schema_and_mitre_mapping() -> None:
    dt = datetime(2026, 12, 14, 18, 0, 0, tzinfo=timezone.utc)
    ecs = event_to_ecs(_sample_event(), observed_at=dt)

    assert ecs["@timestamp"] == "2026-12-14T18:00:00Z"
    assert ecs["ecs"]["version"] == "8.11.0"
    assert ecs["event"]["kind"] == "alert"
    assert ecs["event"]["action"] == "xdp_drop"
    assert ecs["source"] == {"ip": "203.0.113.45", "port": 44112}
    assert ecs["destination"] == {"ip": "10.0.0.10", "port": 443}
    assert ecs["network"]["transport"] == "tcp"
    assert ecs["threat"]["framework"] == "MITRE ATT&CK"
    assert ecs["threat"]["technique"]["id"] == "T1498"
    assert ecs["xdp"]["event_type"] == "AUTO_BAN"
    assert ecs["xdp"]["pps_estimate"] == 2400


def test_event_to_cef_format() -> None:
    cef = event_to_cef(_sample_event())
    assert cef.startswith("CEF:0|KTaraszkiewicz|XDP-L2-Guard|2.0|AUTO_BAN|")
    assert "src=203.0.113.45" in cef
    assert "dst=10.0.0.10" in cef
    assert "dpt=443" in cef
    assert "proto=TCP" in cef
    assert "act=DROP" in cef
    assert "cn1=2400" in cef
    assert "cs1=T1498" in cef


def test_render_prometheus_metrics() -> None:
    text = render_prometheus_metrics(
        total_dropped=1500,
        source_stats=[("192.168.1.50", 900), ("10.0.0.5", 600)],
        active_rules=3,
        auto_mitigate_enabled=True,
        pps_threshold=1000,
    )
    assert "# TYPE xdp_guard_packets_dropped_total counter" in text
    assert "xdp_guard_packets_dropped_total 1500" in text
    assert "xdp_guard_active_rules 3" in text
    assert "xdp_guard_auto_mitigate_enabled 1" in text
    assert "xdp_guard_pps_threshold 1000" in text
    assert 'xdp_guard_source_packets_total{source_ip="192.168.1.50"} 900' in text
    assert 'xdp_guard_source_packets_total{source_ip="10.0.0.5"} 600' in text
