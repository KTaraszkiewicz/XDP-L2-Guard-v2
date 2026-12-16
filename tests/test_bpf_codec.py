import json
import struct

from control_plane.bpf_codec import (
    ACTION_CFG_SIZE,
    ACTION_DROP,
    ACTION_NAT,
    ACTION_REDIRECT,
    EVENT_AUTO_BAN,
    GUARD_CFG_SIZE,
    XDP_EVENT_SIZE,
    GuardConfig,
    bytes_to_hex,
    int_to_ip,
    ip_to_hex,
    ip_to_int,
    pack_action_cfg,
    pack_guard_cfg,
    parse_action_map_dump,
    parse_guard_config_dump,
    parse_source_stats_dump,
    parse_total_dropped_dump,
    unpack_action_cfg,
    unpack_guard_cfg,
    unpack_xdp_event,
)


def test_abi_struct_sizes() -> None:
    assert ACTION_CFG_SIZE == 24
    assert GUARD_CFG_SIZE == 16
    assert XDP_EVENT_SIZE == 32


def test_ip_conversions() -> None:
    ip = "192.168.1.100"
    ip_int = ip_to_int(ip)
    assert int_to_ip(ip_int) == ip
    assert ip_to_hex(ip) == "c0 a8 01 64"


def test_action_cfg_roundtrip() -> None:
    raw = pack_action_cfg(target=ACTION_NAT, new_ip="10.0.0.200", ifindex=5, dropped_packets=42)
    target, new_ip, ifindex, dropped = unpack_action_cfg(raw)
    assert target == ACTION_NAT
    assert new_ip == "10.0.0.200"
    assert ifindex == 5
    assert dropped == 42


def test_guard_cfg_roundtrip() -> None:
    cfg = GuardConfig(auto_mitigate_enabled=True, pps_threshold=2500, ban_ttl_sec=120, syn_only=True)
    raw = pack_guard_cfg(cfg)
    decoded = unpack_guard_cfg(raw)
    assert decoded == cfg


def test_xdp_event_unpack() -> None:
    raw = struct.pack(
        "<QIIHHBBBBQ",
        123456789,
        ip_to_int("10.0.0.10"),
        ip_to_int("10.0.0.1"),
        51515,
        80,
        6,
        ACTION_DROP,
        EVENT_AUTO_BAN,
        0x02,
        1501,
    )
    ev = unpack_xdp_event(raw)
    assert ev.src_ip == "10.0.0.10"
    assert ev.dst_ip == "10.0.0.1"
    assert ev.src_port == 51515
    assert ev.dst_port == 80
    assert ev.protocol_name == "tcp"
    assert ev.action_name == "DROP"
    assert ev.event_name == "AUTO_BAN"
    assert ev.pps_estimate == 1501


def test_percpu_source_stats_btf_and_raw_hex() -> None:
    btf_dump = json.dumps(
        [
            {
                "key": ["0a", "00", "00", "02"],
                "values": [{"cpu": 0, "value": 100}, {"cpu": 1, "value": 250}],
            },
            {
                "key": ["0a", "00", "00", "03"],
                "values": [{"cpu": 0, "value": 500}, {"cpu": 1, "value": 100}],
            },
        ]
    )
    stats = parse_source_stats_dump(btf_dump)
    assert stats == [("10.0.0.3", 600), ("10.0.0.2", 350)]

    hex_8_1 = bytes_to_hex(struct.pack("<Q", 11)).split()
    hex_8_2 = bytes_to_hex(struct.pack("<Q", 29)).split()
    raw_dump = json.dumps([{"key": 0, "value": hex_8_1 + hex_8_2}])
    assert parse_total_dropped_dump(raw_dump) == 40


def test_parse_action_and_guard_dumps() -> None:
    packed = pack_action_cfg(ACTION_REDIRECT, new_ip="10.0.0.9", ifindex=3, dropped_packets=7)
    raw_val = bytes_to_hex(packed).split()
    action_dump = json.dumps([{"key": ["c0", "a8", "00", "05"], "value": raw_val}])
    rules = parse_action_map_dump(action_dump)
    assert len(rules) == 1
    assert rules[0].src_ip == "192.168.0.5"
    assert rules[0].action_name == "REDIRECT"
    assert rules[0].new_ip == "10.0.0.9"
    assert rules[0].ifindex == 3
    assert rules[0].dropped_packets == 7

    cfg_hex = bytes_to_hex(pack_guard_cfg(GuardConfig(True, 750, 90, False))).split()
    cfg = parse_guard_config_dump(json.dumps([{"key": ["00", "00", "00", "00"], "value": cfg_hex}]))
    assert cfg.auto_mitigate_enabled is True
    assert cfg.pps_threshold == 750
    assert cfg.ban_ttl_sec == 90
    assert cfg.syn_only is False


def test_bpftool_v7_multimap_total_dropped_and_src_stats_aggregation() -> None:
    u64_5 = [f"0x{b:02x}" for b in struct.pack("<Q", 5)]
    u64_9 = [f"0x{b:02x}" for b in struct.pack("<Q", 9)]
    u64_0 = [f"0x{b:02x}" for b in struct.pack("<Q", 0)]

    total_dump = json.dumps(
        [
            {
                "id": 63,
                "type": "percpu_array",
                "name": "total_dropped",
                "elements": [
                    {
                        "key": ["0x00", "0x00", "0x00", "0x00"],
                        "values": [{"cpu": 0, "value": u64_5}, {"cpu": 1, "value": u64_0}],
                        "formatted": {"key": 0, "values": [{"cpu": 0, "value": 5}]},
                    }
                ],
            },
            {
                "id": 70,
                "type": "percpu_array",
                "name": "total_dropped",
                "elements": [
                    {
                        "key": ["0x00", "0x00", "0x00", "0x00"],
                        "values": [{"cpu": 0, "value": u64_9}],
                    }
                ],
            },
        ]
    )
    assert parse_total_dropped_dump(total_dump) == 14

    src_dump = json.dumps(
        [
            {
                "id": 58,
                "name": "src_stats_map",
                "elements": [
                    {
                        "key": ["0x0a", "0x00", "0x00", "0x02"],
                        "values": [{"cpu": 0, "value": u64_5}, {"cpu": 1, "value": u64_9}],
                    }
                ],
            },
            {
                "id": 65,
                "name": "src_stats_map",
                "elements": [
                    {
                        "key": ["0x0a", "0x00", "0x00", "0x02"],
                        "values": [{"cpu": 0, "value": u64_5}],
                    },
                    {
                        "key": ["0x0a", "0x00", "0x00", "0x03"],
                        "values": [{"cpu": 0, "value": u64_9}],
                    },
                ],
            },
        ]
    )
    stats = parse_source_stats_dump(src_dump)
    assert stats == [("10.0.0.2", 19), ("10.0.0.3", 9)]


def test_bpftool_v7_multimap_action_and_guard_cfg() -> None:
    action_dump = json.dumps(
        [
            {
                "id": 61,
                "name": "action_map",
                "elements": [
                    {
                        "key": ["0x0a", "0x00", "0x00", "0x02"],
                        "formatted": {
                            "key": 33554442,
                            "value": {
                                "target": 1,
                                "new_ip": 0,
                                "ifindex": 0,
                                "dropped_packets": 12,
                            },
                        },
                    }
                ],
            },
            {"id": 68, "name": "action_map", "elements": []},
        ]
    )
    rules = parse_action_map_dump(action_dump)
    assert len(rules) == 1
    assert rules[0].src_ip == "10.0.0.2"
    assert rules[0].action_name == "DROP"
    assert rules[0].dropped_packets == 12

    guard_dump = json.dumps(
        [
            {
                "id": 59,
                "name": "guard_cfg_map",
                "elements": [
                    {
                        "key": ["0x00", "0x00", "0x00", "0x00"],
                        "formatted": {
                            "key": 0,
                            "value": {
                                "auto_mitigate_enabled": 0,
                                "pps_threshold": 0,
                                "ban_ttl_sec": 0,
                                "syn_only": 0,
                            },
                        },
                    }
                ],
            },
            {
                "id": 66,
                "name": "guard_cfg_map",
                "elements": [
                    {
                        "key": ["0x00", "0x00", "0x00", "0x00"],
                        "formatted": {
                            "key": 0,
                            "value": {
                                "auto_mitigate_enabled": 1,
                                "pps_threshold": 250,
                                "ban_ttl_sec": 30,
                                "syn_only": 1,
                            },
                        },
                    }
                ],
            },
        ]
    )
    cfg = parse_guard_config_dump(guard_dump)
    assert cfg == GuardConfig(
        auto_mitigate_enabled=True,
        pps_threshold=250,
        ban_ttl_sec=30,
        syn_only=True,
    )
