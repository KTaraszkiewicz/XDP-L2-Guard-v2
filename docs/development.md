# XDP-L2-Guard v2 Developer Guide

This guide covers building the CO-RE eBPF data plane, running unit tests, testing in isolated Linux network namespaces, and inspecting live eBPF maps.

---

## 1. Environment & CO-RE Compilation

Requirements: Ubuntu 22.04+ (Linux Kernel `5.15+`), `clang`, `llvm`, `libbpf-dev`, `bpftool`, `iproute2`, and `python3`.

```bash
# Install dependencies
./scripts/setup_env.sh

# Production release build (bpf_printk disabled on hot path)
make

# Debug build (enables XDP_DBG / bpf_printk to trace_pipe)
make clean && make DEBUG=1

# Clean build artifacts
make clean
```

The [Makefile](../Makefile) compiles `src/data_plane/filter.c` with `clang -O2 -g -Wall -Wextra -target bpf -D__TARGET_ARCH_x86` using the host's multiarch include path (`gcc -print-multiarch`).

---

## 2. Unit Testing & Linting

All control-plane codecs, CLI handlers, ECS/CEF formatters, and the Prometheus HTTP exporter are tested without root privileges or kernel hooks:

```bash
python3 -m pytest -v
ruff check src/control_plane tests
```

GitHub Actions (`.github/workflows/ci.yml`) automatically verifies:
1. Release and `DEBUG=1` eBPF compilation with `clang -target bpf`, confirming `.maps`/`xdp` sections and asserting **zero `bpf_trace_printk` calls** in production builds.
2. `ruff` linting and `pytest` unit tests across `src/control_plane` and `tests/`.
3. `shellcheck` validation for all shell scripts.

---

## 3. Safe Testing in Network Namespaces

Avoid attaching experimental XDP rules directly to your primary management interface. Use the bundled 3-node virtual topology (`ns1`, `ns2`, `ns3` linked by veth pairs):

- Follow the full 5-terminal walkthrough in [Demonstration Environment Guide](../scripts/example/README.md).
- For volumetric stress tests inside the testbed, see [pktgen_flood.sh](../scripts/pktgen_flood/pktgen_flood.sh).

> [!NOTE]
> Virtual `veth` pairs inside VMs or containers typically require `--generic` (`xdpgeneric`) mode when attaching via `src/control_plane/loader.py --interface <iface> --generic`.

---

## 4. Live Diagnostics & Observability

```bash
# Verify XDP attachment on interface
ip link show dev eth0

# List loaded eBPF programs and maps
sudo bpftool prog show
sudo bpftool map list

# Dump per-CPU counters and auto-mitigation config
sudo bpftool -j map dump name total_dropped
sudo bpftool -j map dump name src_stats_map
sudo bpftool -j map dump name guard_cfg_map

# Start Prometheus exporter & one-command Grafana/Prometheus stack (http://localhost:3000)
sudo python3 src/control_plane/metrics_server.py --host 0.0.0.0 --port 9108
docker compose -f docker-compose.observability.yml -f docker-compose.linux.yml up -d

# Or run standalone demo telemetry without eBPF/root
docker compose -f docker-compose.observability.yml --profile demo up -d

# Stream kernel trace output (only active when built with DEBUG=1)
sudo cat /sys/kernel/debug/tracing/trace_pipe
```
