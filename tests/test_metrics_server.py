import json
import threading
import urllib.request

from control_plane.bpf_codec import GuardConfig
from control_plane.metrics_server import MetricsSnapshot, create_metrics_server


def test_metrics_server_endpoints() -> None:
    def mock_provider() -> MetricsSnapshot:
        return MetricsSnapshot(
            total_dropped=321,
            source_stats=[("198.51.100.7", 450)],
            active_rules=2,
            guard_config=GuardConfig(
                auto_mitigate_enabled=True,
                pps_threshold=1200,
                ban_ttl_sec=60,
                syn_only=True,
            ),
        )

    server = create_metrics_server(host="127.0.0.1", port=0, provider=mock_provider)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "xdp_guard_packets_dropped_total 321" in body
            assert "xdp_guard_active_rules 2" in body
            assert "xdp_guard_auto_mitigate_enabled 1" in body
            assert "xdp_guard_pps_threshold 1200" in body
            assert 'xdp_guard_source_packets_total{source_ip="198.51.100.7"} 450' in body

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["active_rules"] == 2
            assert health["total_dropped"] == 321
            assert health["auto_mitigate_enabled"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
