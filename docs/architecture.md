# XDP-L2-Guard Architecture Overview

XDP-L2-Guard separates high-speed packet processing in the Linux kernel (**Data Plane**) from dynamic policy orchestration and monitoring in user space (**Control Plane**).

![XDP-L2-Guard Layered Architecture](images/architecture-xdp-layers.svg)

---

## 1. Split-Plane Design

### Data Plane (`src/data_plane/filter.c`, `src/data_plane/headers.h`)
The kernel-space program attaches to the `xdp` hook (`xdpdrv` native mode by default, or `xdpgeneric` via `--generic`) inside the NIC driver's NAPI poll loop, executing before `sk_buff` allocation.

**Packet processing pipeline (`xdp_drop_logic`):**
1. **Bounds-checked L2 parsing:** Validates `struct ethhdr` using `BOUNDS_CHECK` and passes non-IPv4 frames (`eth->h_proto != ETH_P_IP`) immediately (`XDP_PASS`).
2. **Bounds-checked L3 parsing:** Validates `struct iphdr` and extracts `ip->saddr`.
3. **Per-source telemetry:** Increments the packet counter for `src_ip` inside `source_stats_map`.
4. **Policy lookup:** Queries `action_map` by `src_ip`:
   - No matching rule → `XDP_PASS`
   - `ACTION_DROP` → increments `total_dropped` and `cfg->dropped_packets`, returns `XDP_DROP`
   - `ACTION_TX` → for ICMP Echo Requests (`ICMP_ECHO`), converts to `ICMP_ECHOREPLY`, adjusts checksum, swaps MAC & IP addresses (`swap_mac`, `swap_ip`), and bounces via `XDP_TX`
   - `ACTION_REDIRECT` → optionally rewrites destination IP (`update_ip_checksum`) and forwards through `dev_map` via `bpf_redirect_map`
   - `ACTION_NAT` → statelessly rewrites destination IP + IPv4 checksum (`update_ip_checksum`) and passes to stack (`XDP_PASS`)

### Control Plane (`src/control_plane/`)
- **`loader.py`**: Compiles `filter.c` to CO-RE ELF (`make`), attaches the `xdp` section via `ip -force link set dev <iface> <mode> obj ...`, polls `action_map` for active drops, and detaches XDP on `SIGINT` / exit.
- **`guard.py`**: Provides an `iptables`-inspired CLI (`-A`, `-D`, `-L`, `-s`/`-d`, `-j`, `--to-destination`, `--oif`) updating `action_map` and `dev_map` via `bpftool`.
- **`telemetry.py`**: Queries `source_stats_map` via `bpftool -j map dump` to display live per-source packet counts.
- **`utils.py`**: Shared logging and IP conversion helpers.

---

## 2. eBPF Maps Layout

| Map Name | BPF Map Type | Key | Value | Max Entries | Purpose |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `action_map` | `BPF_MAP_TYPE_HASH` | `__u32` (IPv4 `saddr`) | `struct action_cfg` (`target`, `new_ip`, `ifindex`, `dropped_packets`) | `10000` | Stores per-source filtering/forwarding actions and drop counters |
| `dev_map` | `BPF_MAP_TYPE_DEVMAP` | `__u32` (`ifindex`) | `__u32` (`ifindex`) | `256` | Enables fast-path `bpf_redirect_map` across interfaces |
| `total_dropped` | `BPF_MAP_TYPE_ARRAY` | `__u32` (`0`) | `__u64` | `1` | Global dropped packet counter |
| `source_stats_map` | `BPF_MAP_TYPE_HASH` | `__u32` (IPv4 `saddr`) | `__u64` | `10000` | Tracks total observed packets per source IP |

---

## 3. Defensive Security Alignment

| Framework | ID | Mapping |
| :--- | :--- | :--- |
| **MITRE ATT&CK** | `T1498` | Mitigates Network Denial of Service at driver ingress prior to kernel TCP/IP stack exhaustion |
| **MITRE ATT&CK Mitigation** | `M1037` | Filter Network Traffic via dynamic `action_map` rules |
| **MITRE D3FEND** | `D3-NF` | Network Traffic Filtering at Layer 2 / Layer 3 boundary |

---

## Further Reading

- [Documentation Index](README.md)
- [Developer Guide](development.md)
- [Comprehensive Engineering Manual (LaTeX)](technical_guide.tex)
