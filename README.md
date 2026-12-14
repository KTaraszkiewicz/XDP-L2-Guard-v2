# XDP-L2-Guard v2

[![Kernel Compatibility](https://img.shields.io/badge/Kernel-5.15%2B-blue.svg)](https://kernel.org)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%2022.04%20LTS-orange.svg)](https://ubuntu.com)
[![Technology](https://img.shields.io/badge/Technology-eBPF%20%2F%20XDP%20Native-blueviolet.svg)](https://ebpf.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Origin & Attribution:** Independent Blue Team / Network Defense evolution of [KTaraszkiewicz/XDP-L2-Guard](https://github.com/KTaraszkiewicz/XDP-L2-Guard), originally co-authored with Józef Sztabiński.

A high-performance Layer 2/Layer 3 packet filtering and DDoS mitigation engine built on **eBPF** (extended Berkeley Packet Filter) and **XDP** (eXpress Data Path).

By dropping or redirecting frames directly at the network interface driver level—completely bypassing Linux network stack `sk_buff` allocations—XDP-L2-Guard provides real-time volumetric mitigation and live kernel telemetry without exhausting host resources.

## Features

- **Microsecond Latency**: Acts directly on the NIC's DMA ring buffer before `sk_buff` allocation.
- **Low CPU Overhead**: Mitigates volumetric floods at the driver boundary rather than inside Netfilter (`iptables`).
- **Rich Action Set**: Supports `PASS`, `DROP`, `TX` (fast-path ICMP Echo bounce), `NAT` (stateless IPv4 destination rewrite), and `REDIRECT` (L2 forwarding via `BPF_MAP_TYPE_DEVMAP`).
- **Familiar CLI**: `guard.py` offers an `iptables`-like syntax (`-A`, `-D`, `-L`, `-j`) for managing BPF map rules dynamically.
- **CO-RE Architecture**: "Compile Once - Run Everywhere" AOT compilation targeting `bpf` via `clang` and `Makefile`.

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

Start the core XDP loader and attach the data-plane to your network interface. For demonstration, we'll use `eth0`:

```bash
# Start the XDP orchestrator (use --generic for testing environments like VMs/veth)
sudo python3 src/control_plane/loader.py --interface eth0
```

With the engine running, open another terminal and use `guard.py` to mitigate threats.

### Adding a rule (Drop IP)
```bash
sudo python3 src/control_plane/guard.py -A -d 192.168.1.100 -j DROP
```

### Checking statistics
```bash
sudo python3 src/control_plane/guard.py -L
```

### Real-time Telemetry Monitor
Launch the live eBPF map dashboard to track packet counts per source IP in real-time, extracted directly from `source_stats_map`:
```bash
sudo python3 src/control_plane/telemetry.py
```

### Removing a rule
```bash
sudo python3 src/control_plane/guard.py -D -d 192.168.1.100
```

## Advanced Actions

XDP-L2-Guard supports forwarding actions alongside standard filtering.

### Stateless NAT
Rewrite destination IP for incoming packets to a new address:
```bash
sudo python3 src/control_plane/guard.py -A -d 10.0.0.50 -j NAT --to-destination 10.0.0.200
```

### Fast-path Redirect
Push incoming traffic matching an IP immediately out of a different interface (e.g., `eth1`):
```bash
sudo python3 src/control_plane/guard.py -A -d 10.0.0.60 -j REDIRECT --oif eth1
```

## Testing and Demonstration

The repository includes a self-contained Linux network namespace environment to safely test XDP filtering, forwarding, and telemetry on a simulated 3-node network (`ns1`, `ns2`, `ns3`).

See the [Demonstration Environment Guide](scripts/example/README.md) for a complete 5-terminal walkthrough.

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

XDP-L2-Guard employs a decoupled split-plane model. For full details, see the [Architecture Overview](docs/architecture.md), the [Developer Guide](docs/development.md), and the [Documentation Index](docs/README.md).

![XDP-L2-Guard Layered Architecture](docs/images/architecture-xdp-layers.svg)

- **Data Plane (Kernel Space):** Boundary-checked C code (`src/data_plane/filter.c`) hooks into the NIC's NAPI driver loop and evaluates rules stored in `action_map` and `dev_map`.
- **Control Plane (User Space):** Python orchestration (`src/control_plane/`) compiles and binds the CO-RE eBPF object via `iproute2` and manages rules/telemetry through `bpftool`.

<details>
<summary>View repository structure</summary>

```text
xdp-l2-guard/
├── src/
│   ├── data_plane/         # Kernel Space (eBPF C code: filter.c, headers.h)
│   └── control_plane/      # User Space (loader.py, guard.py, telemetry.py, utils.py)
├── scripts/
│   ├── example/            # 3-node namespace demonstration environment
│   ├── pktgen_flood/       # High-performance packet flooder for stress testing
│   └── setup_env.sh        # Dependency installation
├── docs/                   # Architecture, dev guide, diagrams, and LaTeX manual
├── .gitattributes          # Linguist language classification
├── Makefile                # CO-RE compilation directives
└── LICENSE                 # MIT License
```

</details>

## Defensive Security Alignment

| Framework | Control / Technique | Coverage |
| :--- | :--- | :--- |
| **MITRE ATT&CK** | `T1498` — Network Denial of Service | Driver-level ingress filtering prevents kernel socket-buffer exhaustion |
| **MITRE ATT&CK Mitigation** | `M1037` — Filter Network Traffic | Dynamic per-source IP drop/redirect policies in eBPF `action_map` |
| **MITRE D3FEND** | `D3-NF` — Network Traffic Filtering | Stateless L2/L3 packet inspection and forwarding before `sk_buff` allocation |

## Authors & Origin

- **v2 Maintainer & Evolution:** Krzysztof Taraszkiewicz ([XDP-L2-Guard-v2](https://github.com/KTaraszkiewicz/XDP-L2-Guard-v2)) — independent continuation focused on Blue Team network defense, eBPF telemetry, and automated mitigation.
- **Original Project Co-Authors:** Krzysztof Taraszkiewicz and Józef Sztabiński ([XDP-L2-Guard](https://github.com/KTaraszkiewicz/XDP-L2-Guard)), supervised by dr inż. Jerzy Demkowicz at Gdańsk University of Technology.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
