# XDP-L2-Guard v2 Architecture Overview

XDP-L2-Guard v2 separates lock-free packet inspection and mitigation in the Linux kernel (**Data Plane**) from policy orchestration, SOC event normalization, and Prometheus/Grafana observability in user space (**Control Plane**).

```mermaid
flowchart TB
    subgraph DP["Data Plane (Kernel Space — eBPF / XDP before sk_buff)"]
        NIC["NIC RX Ring (DMA)"] --> PARSE["L2/L3/L4 Parser (BOUNDS_CHECK)"]
        PARSE --> STATS["src_stats_map (LRU_PERCPU_HASH)"]
        PARSE --> AUTO{"Auto-Mitigation (guard_cfg_map + rate_limit_map)"}
        AUTO -- "PPS > threshold / Active Ban" --> DROP["XDP_DROP + total_dropped (PERCPU_ARRAY)"]
        AUTO -- "Below threshold" --> POL{"Policy Lookup (action_map)"}
        POL -- "DROP" --> DROP
        POL -- "TX (ICMP)" --> TX["XDP_TX (Fast Bounce)"]
        POL -- "REDIRECT" --> REDIR["XDP_REDIRECT (dev_map + DNAT)"]
        POL -- "PASS / NAT" --> STACK["Linux Network Stack (sk_buff)"]
        DROP --> RB["events_rb (BPF_MAP_TYPE_RINGBUF)"]
        REDIR --> RB
    end

    subgraph CP["Control Plane & SOC Observability (User Space)"]
        LOADER["loader.py (CO-RE AOT + iproute2)"] --> PARSE
        GUARD["guard.py CLI (-A/-D/-L, --auto-mitigate)"] --> POL
        GUARD --> AUTO
        STATS --> OBS["telemetry.py & metrics_server.py (PERCPU Aggregator)"]
        DROP --> OBS
        RB --> OBS
        OBS --> PROM["Prometheus /metrics + Grafana Dashboard"]
        OBS --> SIEM["SIEM Export (ECS 8.x JSON / Syslog CEF)"]
    end
```

---

## 1. Split-Plane Design

### Data Plane (`src/data_plane/filter.c`, `src/data_plane/headers.h`)
The kernel program attaches to the `xdp` hook (`xdpdrv` native mode by default, or `xdpgeneric` via `--generic`) inside the NIC driver's NAPI poll loop before `sk_buff` allocation. Production builds exclude `bpf_printk` (`XDP_DBG`) completely unless compiled with `DEBUG=1`.

**Packet processing pipeline (`xdp_drop_logic`):**
1. **Bounds-checked L2/L3 parsing:** Validates `struct ethhdr` and `struct iphdr` via `BOUNDS_CHECK`, passing non-IPv4 frames immediately (`XDP_PASS`).
2. **L4 metadata extraction (`extract_l4_meta`):** For standard `ihl == 5` IPv4 headers, safely parses TCP/UDP ports and TCP flags for telemetry and SYN-flood filtering.
3. **Lock-free per-CPU telemetry:** Increments `src_stats_map` (`BPF_MAP_TYPE_LRU_PERCPU_HASH`) without atomic locks and automatically evicts stale entries under spoofed-IP floods.
4. **Autonomous flood mitigation (`guard_cfg_map` + `rate_limit_map`):** When `auto_mitigate_enabled == 1`, tracks per-source 1-second sliding windows using `bpf_ktime_get_ns()`. Sources exceeding `pps_threshold` receive a temporary ban (`ban_ttl_sec`), emit `EVENT_AUTO_BAN` into `events_rb`, and are dropped (`XDP_DROP`).
5. **Explicit policy lookup (`action_map`):**
   - `ACTION_DROP` → increments per-CPU `total_dropped`, samples `EVENT_RULE_DROP`, returns `XDP_DROP`
   - `ACTION_TX` → bounces ICMP Echo Requests via `XDP_TX`
   - `ACTION_REDIRECT` → optional DNAT + `bpf_redirect_map(&dev_map, ...)` + `EVENT_REDIRECT`
   - `ACTION_NAT` → stateless destination IP rewrite + IPv4 checksum update
   - `ACTION_PASS` → passes packet to the Linux network stack

### Control Plane (`src/control_plane/`)
- **`bpf_codec.py`**: Shared binary ABI codecs (`action_cfg` 24B, `guard_config` 16B, `xdp_event` 32B) and per-CPU `bpftool -j` parsers supporting both BTF and raw hex formats.
- **`loader.py`**: Compiles `filter.c` (`make`, or `make DEBUG=1` with `--debug`), attaches to the NIC, and logs aggregated drops.
- **`guard.py`**: Manages `action_map`, `dev_map`, and autonomous flood settings in `guard_cfg_map` (`--auto-mitigate`, `--pps-threshold`, `--ban-ttl`, `--syn-only`, `--show-config`).
- **`telemetry.py`**: Aggregates per-CPU counters and outputs `table`, `json`, `ecs`, or `cef` formats.
- **`ecs_exporter.py` & `metrics_server.py`**: Normalizes events to Elastic Common Schema (ECS 8.x) / Syslog CEF and exposes Prometheus `/metrics` and `/healthz` HTTP endpoints.

---

## 2. eBPF Maps Layout

| Map Name | BPF Map Type | Key | Value | Max Entries | Purpose |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `action_map` | `BPF_MAP_TYPE_HASH` | `__u32` (IPv4 `saddr`) | `struct action_cfg` (24 B) | `10000` | Explicit per-source filtering/forwarding policies |
| `dev_map` | `BPF_MAP_TYPE_DEVMAP` | `__u32` (`ifindex`) | `__u32` (`ifindex`) | `256` | Fast-path `bpf_redirect_map` interface table |
| `total_dropped` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `__u32` (`0`) | `__u64` | `1` | Lock-free per-CPU dropped packet counter |
| `src_stats_map` | `BPF_MAP_TYPE_LRU_PERCPU_HASH` | `__u32` (IPv4 `saddr`) | `__u64` | `65536` | Lock-free per-CPU source traffic counter with LRU eviction |
| `guard_cfg_map` | `BPF_MAP_TYPE_ARRAY` | `__u32` (`0`) | `struct guard_config` (16 B) | `1` | Runtime config for autonomous PPS/SYN mitigation |
| `rate_limit_map` | `BPF_MAP_TYPE_LRU_HASH` | `__u32` (IPv4 `saddr`) | `struct rate_state` (24 B) | `65536` | Per-IP 1s window counter and active ban expiration timestamp |
| `events_rb` | `BPF_MAP_TYPE_RINGBUF` | — | `struct xdp_event` (32 B) | `256 KiB` | Kernel-to-userspace security alert ring buffer |

---

## 3. Defensive Security Alignment

| Framework | ID | Mapping |
| :--- | :--- | :--- |
| **MITRE ATT&CK** | `T1498` | Mitigates Network Denial of Service at driver ingress prior to kernel TCP/IP stack exhaustion |
| **MITRE ATT&CK Mitigation** | `M1037` | Filter Network Traffic via static `action_map` rules and autonomous `rate_limit_map` bans |
| **MITRE D3FEND** | `D3-NF` | Network Traffic Filtering at Layer 2 / Layer 3 / Layer 4 boundary |

---

## Further Reading

- [Documentation Index](README.md)
- [Developer Guide](development.md)
- [Comprehensive Engineering Manual (LaTeX)](technical_guide.tex)
