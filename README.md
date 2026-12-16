# XDP-L2-Guard v2

[![CI](https://github.com/KTaraszkiewicz/XDP-L2-Guard-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/KTaraszkiewicz/XDP-L2-Guard-v2/actions/workflows/ci.yml)
[![Kernel Compatibility](https://img.shields.io/badge/Kernel-5.15%2B-blue.svg)](https://kernel.org)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%2022.04%20LTS-orange.svg)](https://ubuntu.com)
[![Technology](https://img.shields.io/badge/Technology-eBPF%20%2F%20XDP%20Native-blueviolet.svg)](https://ebpf.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Origin & Attribution:** Independent Blue Team / Network Defense evolution of [KTaraszkiewicz/XDP-L2-Guard](https://github.com/KTaraszkiewicz/XDP-L2-Guard), originally co-authored with Józef Sztabiński.

A high-performance Layer 2/Layer 3 packet filtering, autonomous DDoS mitigation, and kernel telemetry engine built on **eBPF** (extended Berkeley Packet Filter) and **XDP** (eXpress Data Path).

By inspecting and dropping or redirecting frames directly at the network interface driver level—before Linux `sk_buff` allocation—XDP-L2-Guard v2 delivers lock-free per-CPU counters, automated PPS/SYN flood mitigation, and SIEM/Prometheus-ready Blue Team telemetry.

## Features

- **Lock-Free Per-CPU Data Plane**: Uses `BPF_MAP_TYPE_PERCPU_ARRAY` and `BPF_MAP_TYPE_LRU_PERCPU_HASH` to eliminate atomic cache-line bouncing across cores and resist spoofed-IP map exhaustion.
- **Zero-Overhead Production Hot Path**: Kernel `bpf_printk` diagnostics are compiled out by default and gated behind `DEBUG=1`.
- **Autonomous PPS / SYN Flood Mitigation**: Configurable per-source sliding-window rate limiter (`--auto-mitigate on --pps-threshold 1000 --ban-ttl 60 --syn-only`) enforced directly in XDP with automatic TTL expiration.
- **Ring Buffer Event Stream (`events_rb`)**: Emits structured `xdp_event` alerts (`RULE_DROP`, `AUTO_BAN`, `AUTO_DROP`, `REDIRECT`) with L3/L4 ports and TCP flags.
- **SOC & Observability Integrations**: Exports **Prometheus `/metrics`** (`metrics_server.py`), **Elastic Common Schema (ECS 8.x)** JSON, **Syslog CEF**, and includes a ready-to-import [Grafana Dashboard](dashboards/grafana-xdp-guard.json).
- **Rich Action Set**: Supports `PASS`, `DROP`, `TX` (fast-path ICMP Echo bounce), `NAT` (stateless IPv4 destination rewrite), and `REDIRECT` (`BPF_MAP_TYPE_DEVMAP`).

## Installation

**Requirements:** Ubuntu 22.04 LTS (or newer) running Linux Kernel `5.15.0` or higher.

1. Clone the repository and navigate to the root directory.
2. Provision the execution environment (installs `clang`, `llvm`, `libbpf-dev`, etc.):

```bash
./scripts/setup_env.sh
```

> [!IMPORTANT]  
> If you are using native XDP hardware offload, hardware segmentation features like GRO and TSO must be suppressed to keep packet sizes within BPF page limits:
>
> ```bash
> sudo ethtool -K eth0 sg off tso off ufo off gro off gso off
> ```

## Quickstart

Start the core XDP loader and attach the data-plane to your network interface:

```bash
# Production build & attach (use --generic for VMs/veth, --debug to enable trace_pipe logs)
sudo python3 src/control_plane/loader.py --interface eth0
```

### Static Filtering Rules (`guard.py`)
```bash
# Drop traffic from a source IP
sudo python3 src/control_plane/guard.py -A -s 192.168.1.100 -j DROP

# List active rules
sudo python3 src/control_plane/guard.py -L

# Remove a rule
sudo python3 src/control_plane/guard.py -D -s 192.168.1.100
```

### Autonomous Flood Mitigation (`guard.py`)
```bash
# Enable per-IP SYN flood auto-ban above 1000 PPS for 60 seconds
sudo python3 src/control_plane/guard.py --auto-mitigate on --pps-threshold 1000 --ban-ttl 60 --syn-only

# Inspect current kernel mitigation configuration
sudo python3 src/control_plane/guard.py --show-config
```

### Real-Time Telemetry & SOC Exporters
```bash
# Live terminal dashboard (per-CPU aggregated)
sudo python3 src/control_plane/telemetry.py

# One-shot ECS 8.x JSON or Syslog CEF export
sudo python3 src/control_plane/telemetry.py --format ecs --once
sudo python3 src/control_plane/telemetry.py --format cef --once

# Start Prometheus /metrics & /healthz exporter on 0.0.0.0:9108
sudo python3 src/control_plane/metrics_server.py --host 0.0.0.0 --port 9108
```

#### One-Command Grafana & Prometheus Dashboards (Auto-Provisioned)
Launch Prometheus + Grafana with the [XDP-L2-Guard dashboard](dashboards/grafana-xdp-guard.json) pre-configured at `http://localhost:3000`:

```bash
# Linux with live eBPF metrics_server (host networking avoids UFW bridge blocks):
docker compose -f docker-compose.observability.yml -f docker-compose.linux.yml up -d

# Or standalone demo mode (no Linux/eBPF required, simulated flood telemetry):
docker compose -f docker-compose.observability.yml --profile demo up -d
```

![XDP-L2-Guard v2 Live Grafana Dashboard](docs/images/screenshot_grafana_v2.jpg)

*Live Linux kernel test (`Ubuntu 26.04 / Linux 7.0`): autonomous mitigation enabled with `pps_threshold = 5`, mitigating a 20 PPS flood from `10.0.0.2` (3,470 packets dropped directly at the XDP layer).*

## Advanced Actions

### Stateless NAT
```bash
sudo python3 src/control_plane/guard.py -A -d 10.0.0.50 -j NAT --to-destination 10.0.0.200
```

### Fast-Path Redirect
```bash
sudo python3 src/control_plane/guard.py -A -d 10.0.0.60 -j REDIRECT --oif eth1
```

## Testing and Demonstration

### Unit Tests (No Root Required)
Control-plane ABI codecs, ECS/CEF/Prometheus formatters, CLI flag handling, and the HTTP metrics endpoint can be verified locally with `pytest`:

```bash
python3 -m pytest -v
```

### Linux Network Namespace Lab
The repository includes a self-contained 3-node Linux network namespace environment (`ns1`, `ns2`, `ns3`) to safely test XDP filtering, forwarding, and telemetry. See the [Demonstration Environment Guide](scripts/example/README.md) for the full walkthrough.

<details>
<summary>Visual Demonstration (Namespace Testbed Screenshots)</summary>

**Rule Enforcement (`guard.py`)**  
![Guard CLI Rule Action](docs/images/screenshot_guard_action.png)

**Packet Drop Verification (`XDP_DROP`)**  
![Ping Dropped by XDP](docs/images/screenshot_ping_dropped.png)

**Fast-Path Redirect (`XDP_REDIRECT`)**  
![XDP Redirect Demonstration](docs/images/screenshot_redirect.png)

</details>

## Architecture

XDP-L2-Guard v2 employs a decoupled split-plane model. For full details, see the [Architecture Overview](docs/architecture.md), the [Developer Guide](docs/development.md), and the [Documentation Index](docs/README.md).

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

<details>
<summary>View repository structure</summary>

```text
XDP-L2-Guard-v2/
├── .github/workflows/ci.yml        # eBPF release/debug build check, ruff, pytest, shellcheck
├── dashboards/
│   └── grafana-xdp-guard.json      # Auto-provisioned Grafana telemetry dashboard
├── observability/
│   ├── prometheus.yml              # Prometheus scrape configuration
│   └── grafana/provisioning/       # Auto-provisioned datasource & dashboard provider
├── src/
│   ├── data_plane/                 # Kernel Space (filter.c, headers.h)
│   └── control_plane/              # User Space (loader, guard, telemetry, bpf_codec, ecs_exporter, metrics_server)
├── tests/                          # Unit tests for ABI codecs, CLI, ECS/CEF, Prometheus server
├── scripts/
│   ├── example/                    # 3-node namespace demonstration environment
│   ├── pktgen_flood/               # High-performance packet flooder for stress testing
│   └── setup_env.sh                # Dependency installation
├── docs/                           # Architecture, dev guide, diagrams, and LaTeX manual
├── docker-compose.observability.yml
├── docker-compose.linux.yml        # Host-network override for Linux hosts with UFW
├── .gitattributes                  # Linguist language classification
├── Makefile                        # CO-RE release & DEBUG=1 compilation targets
├── pyproject.toml                  # pytest and ruff configuration
└── LICENSE                         # MIT License
```

</details>

## Defensive Security Alignment

| Framework | Control / Technique | Coverage |
| :--- | :--- | :--- |
| **MITRE ATT&CK** | `T1498` — Network Denial of Service | Driver-level ingress filtering + autonomous PPS/SYN rate-limiting prevent kernel socket-buffer exhaustion |
| **MITRE ATT&CK Mitigation** | `M1037` — Filter Network Traffic | Dynamic `action_map` rules and TTL-based `rate_limit_map` bans |
| **MITRE D3FEND** | `D3-NF` — Network Traffic Filtering | Stateless L2/L3/L4 packet inspection, forwarding, and ECS/CEF alerting before `sk_buff` allocation |

## Authors & Origin

- **v2 Maintainer & Evolution:** Krzysztof Taraszkiewicz ([XDP-L2-Guard-v2](https://github.com/KTaraszkiewicz/XDP-L2-Guard-v2)) — independent continuation focused on Blue Team network defense, lock-free eBPF telemetry, autonomous mitigation, and SOC integrations.
- **Original Project Co-Authors:** Krzysztof Taraszkiewicz and Józef Sztabiński ([XDP-L2-Guard](https://github.com/KTaraszkiewicz/XDP-L2-Guard)), supervised by dr inż. Jerzy Demkowicz at Gdańsk University of Technology.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
