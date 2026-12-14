"""Binary ABI codecs and bpftool JSON parsers for XDP-L2-Guard v2."""

from __future__ import annotations

import json
import socket
import struct
from dataclasses import dataclass
from typing import Any

ACTION_PASS = 0
ACTION_DROP = 1
ACTION_TX = 2
ACTION_REDIRECT = 3
ACTION_NAT = 4

ACTION_NAMES: dict[int, str] = {
    ACTION_PASS: "PASS",
    ACTION_DROP: "DROP",
    ACTION_TX: "TX",
    ACTION_REDIRECT: "REDIRECT",
    ACTION_NAT: "NAT",
}

ACTION_VALUES: dict[str, int] = {name: code for code, name in ACTION_NAMES.items()}

EVENT_RULE_DROP = 1
EVENT_AUTO_BAN = 2
EVENT_AUTO_DROP = 3
EVENT_REDIRECT = 4

EVENT_NAMES: dict[int, str] = {
    EVENT_RULE_DROP: "RULE_DROP",
    EVENT_AUTO_BAN: "AUTO_BAN",
    EVENT_AUTO_DROP: "AUTO_DROP",
    EVENT_REDIRECT: "REDIRECT",
}

PROTOCOL_NAMES: dict[int, str] = {
    1: "icmp",
    6: "tcp",
    17: "udp",
}

# Exact ABI layouts matching src/data_plane/headers.h
ACTION_CFG_FMT = "<IIIIQ"   # 24 bytes
GUARD_CFG_FMT = "<IIII"     # 16 bytes
XDP_EVENT_FMT = "<QIIHHBBBBQ"  # 32 bytes

ACTION_CFG_SIZE = struct.calcsize(ACTION_CFG_FMT)
GUARD_CFG_SIZE = struct.calcsize(GUARD_CFG_FMT)
XDP_EVENT_SIZE = struct.calcsize(XDP_EVENT_FMT)


@dataclass(frozen=True)
class ActionRule:
    """Per-source filtering or forwarding entry in `action_map`."""

    src_ip: str
    target: int
    new_ip: str = "0.0.0.0"
    ifindex: int = 0
    dropped_packets: int = 0

    @property
    def action_name(self) -> str:
        return ACTION_NAMES.get(self.target, "UNKNOWN")


@dataclass(frozen=True)
class GuardConfig:
    """Autonomous flood mitigation settings stored in `guard_cfg_map`."""

    auto_mitigate_enabled: bool = False
    pps_threshold: int = 1000
    ban_ttl_sec: int = 60
    syn_only: bool = False


@dataclass(frozen=True)
class XdpEvent:
    """Security telemetry event emitted through `events_rb` ring buffer."""

    timestamp_ns: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    action: int
    event_type: int
    tcp_flags: int = 0
    pps_estimate: int = 0

    @property
    def protocol_name(self) -> str:
        return PROTOCOL_NAMES.get(self.protocol, str(self.protocol))

    @property
    def action_name(self) -> str:
        return ACTION_NAMES.get(self.action, "UNKNOWN")

    @property
    def event_name(self) -> str:
        return EVENT_NAMES.get(self.event_type, f"EVENT_{self.event_type}")


def ip_to_int(ip_addr: str) -> int:
    """Convert dotted IPv4 string to little-endian host `__u32` (matching kernel `__be32` storage)."""
    return struct.unpack("<I", socket.inet_aton(ip_addr))[0]


def int_to_ip(ip_int: int) -> str:
    """Convert little-endian stored IPv4 `__u32` back to dotted string."""
    try:
        return socket.inet_ntoa(struct.pack("<I", ip_int & 0xFFFFFFFF))
    except struct.error:
        return "Invalid IP"


def bytes_to_hex(raw: bytes) -> str:
    """Format raw bytes as space-separated hex tokens for `bpftool`."""
    return " ".join(f"{b:02x}" for b in raw)


def ip_to_hex(ip_addr: str) -> str:
    """Convert dotted IPv4 string into `bpftool` hex byte arguments."""
    return bytes_to_hex(socket.inet_aton(ip_addr))


def hex_list_to_bytes(items: list[str] | bytes | bytearray) -> bytes:
    """Convert `bpftool -j` hex byte list (e.g. ['0a', '00', ...]) into bytes."""
    if isinstance(items, (bytes, bytearray)):
        return bytes(items)
    return bytes(int(x, 16) for x in items)


def pack_action_cfg(
    target: int,
    new_ip: str = "0.0.0.0",
    ifindex: int = 0,
    dropped_packets: int = 0,
) -> bytes:
    """Pack `struct action_cfg` (24 bytes)."""
    new_ip_int = ip_to_int(new_ip) if new_ip and new_ip != "0.0.0.0" else 0
    return struct.pack(ACTION_CFG_FMT, target, new_ip_int, ifindex, 0, dropped_packets)


def unpack_action_cfg(raw: bytes) -> tuple[int, str, int, int]:
    """Unpack `struct action_cfg` into (target, new_ip, ifindex, dropped_packets)."""
    if len(raw) != ACTION_CFG_SIZE:
        raise ValueError(f"Expected {ACTION_CFG_SIZE} bytes for action_cfg, got {len(raw)}")
    target, new_ip_int, ifindex, _pad, dropped = struct.unpack(ACTION_CFG_FMT, raw)
    return target, int_to_ip(new_ip_int), ifindex, dropped


def pack_guard_cfg(cfg: GuardConfig) -> bytes:
    """Pack `struct guard_config` (16 bytes)."""
    return struct.pack(
        GUARD_CFG_FMT,
        1 if cfg.auto_mitigate_enabled else 0,
        cfg.pps_threshold,
        cfg.ban_ttl_sec,
        1 if cfg.syn_only else 0,
    )


def unpack_guard_cfg(raw: bytes) -> GuardConfig:
    """Unpack `struct guard_config` (16 bytes)."""
    if len(raw) != GUARD_CFG_SIZE:
        raise ValueError(f"Expected {GUARD_CFG_SIZE} bytes for guard_config, got {len(raw)}")
    enabled, pps, ttl, syn_only = struct.unpack(GUARD_CFG_FMT, raw)
    return GuardConfig(
        auto_mitigate_enabled=bool(enabled),
        pps_threshold=pps,
        ban_ttl_sec=ttl,
        syn_only=bool(syn_only),
    )


def unpack_xdp_event(raw: bytes) -> XdpEvent:
    """Unpack `struct xdp_event` (32 bytes) emitted via `events_rb`."""
    if len(raw) != XDP_EVENT_SIZE:
        raise ValueError(f"Expected {XDP_EVENT_SIZE} bytes for xdp_event, got {len(raw)}")
    ts_ns, src_ip_int, dst_ip_int, sport, dport, proto, action, ev_type, tcp_flags, pps = struct.unpack(
        XDP_EVENT_FMT, raw
    )
    return XdpEvent(
        timestamp_ns=ts_ns,
        src_ip=int_to_ip(src_ip_int),
        dst_ip=int_to_ip(dst_ip_int),
        src_port=sport,
        dst_port=dport,
        protocol=proto,
        action=action,
        event_type=ev_type,
        tcp_flags=tcp_flags,
        pps_estimate=pps,
    )


def _decode_ip_key(key_obj: Any) -> str:
    if isinstance(key_obj, int):
        return int_to_ip(key_obj)
    if isinstance(key_obj, list):
        raw = hex_list_to_bytes(key_obj)
        if len(raw) >= 4:
            return socket.inet_ntoa(raw[:4])
    if isinstance(key_obj, str):
        return key_obj
    return "0.0.0.0"


def parse_percpu_u64_sum(item: dict[str, Any]) -> int:
    """Sum a per-CPU `u64` entry from `bpftool -j` (supports BTF `values` and raw hex)."""
    if "values" in item and isinstance(item["values"], list):
        total = 0
        for cpu_entry in item["values"]:
            val = cpu_entry.get("value", 0) if isinstance(cpu_entry, dict) else cpu_entry
            if isinstance(val, list):
                total += struct.unpack("<Q", hex_list_to_bytes(val)[:8])[0]
            elif isinstance(val, int):
                total += val
        return total

    if "value" in item:
        val = item["value"]
        if isinstance(val, int):
            return val
        if isinstance(val, list):
            raw = hex_list_to_bytes(val)
            if len(raw) >= 8 and len(raw) % 8 == 0:
                return sum(
                    struct.unpack("<Q", raw[i : i + 8])[0] for i in range(0, len(raw), 8)
                )
    return 0


def parse_source_stats_dump(raw_json: str) -> list[tuple[str, int]]:
    """Parse `bpftool -j map dump name src_stats_map` into sorted (ip, count) pairs."""
    if not raw_json or not raw_json.strip():
        return []
    entries = json.loads(raw_json)
    stats: list[tuple[str, int]] = []
    for item in entries:
        ip_str = _decode_ip_key(item.get("key"))
        count = parse_percpu_u64_sum(item)
        stats.append((ip_str, count))
    stats.sort(key=lambda row: row[1], reverse=True)
    return stats


def parse_total_dropped_dump(raw_json: str) -> int:
    """Parse `bpftool -j map dump name total_dropped` (PERCPU_ARRAY) into an integer sum."""
    if not raw_json or not raw_json.strip():
        return 0
    entries = json.loads(raw_json)
    return sum(parse_percpu_u64_sum(item) for item in entries)


def parse_action_map_dump(raw_json: str) -> list[ActionRule]:
    """Parse `bpftool -j map dump name action_map` into `ActionRule` records."""
    if not raw_json or not raw_json.strip():
        return []
    entries = json.loads(raw_json)
    rules: list[ActionRule] = []
    for item in entries:
        src_ip = _decode_ip_key(item.get("key"))
        val = item.get("value")
        if isinstance(val, dict):
            rules.append(
                ActionRule(
                    src_ip=src_ip,
                    target=int(val.get("target", 0)),
                    new_ip=int_to_ip(int(val.get("new_ip", 0))),
                    ifindex=int(val.get("ifindex", 0)),
                    dropped_packets=int(val.get("dropped_packets", 0)),
                )
            )
        elif isinstance(val, list):
            target, new_ip, ifindex, dropped = unpack_action_cfg(hex_list_to_bytes(val))
            rules.append(
                ActionRule(
                    src_ip=src_ip,
                    target=target,
                    new_ip=new_ip,
                    ifindex=ifindex,
                    dropped_packets=dropped,
                )
            )
    return rules


def parse_guard_config_dump(raw_json: str) -> GuardConfig:
    """Parse `bpftool -j map dump name guard_cfg_map` into `GuardConfig`."""
    if not raw_json or not raw_json.strip():
        return GuardConfig()
    entries = json.loads(raw_json)
    if not entries:
        return GuardConfig()
    val = entries[0].get("value")
    if isinstance(val, dict):
        return GuardConfig(
            auto_mitigate_enabled=bool(val.get("auto_mitigate_enabled", 0)),
            pps_threshold=int(val.get("pps_threshold", 0)),
            ban_ttl_sec=int(val.get("ban_ttl_sec", 0)),
            syn_only=bool(val.get("syn_only", 0)),
        )
    if isinstance(val, list):
        return unpack_guard_cfg(hex_list_to_bytes(val))
    return GuardConfig()
