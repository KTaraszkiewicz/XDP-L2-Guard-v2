# XDP-L2-Guard Developer Guide

This guide covers building, running in isolated network namespaces, debugging eBPF/XDP programs, and the planned v2.0 engineering roadmap.

---

## 1. Environment & CO-RE Compilation

Requirements: Ubuntu 22.04+ (Linux Kernel `5.15+`), `clang`, `llvm`, `libbpf-dev`, `bpftool`, `iproute2`, and `python3`.

```bash
# Install dependencies
./scripts/setup_env.sh

# Compile src/data_plane/filter.c -> src/data_plane/filter.o
make

# Clean build artifacts
make clean
```

The [Makefile](../Makefile) compiles `src/data_plane/filter.c` with `clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86` using the host's multiarch include path (`gcc -print-multiarch`).

---

## 2. Safe Testing in Network Namespaces

Avoid attaching experimental XDP rules directly to your primary management interface. Use the bundled 3-node virtual topology (`ns1`, `ns2`, `ns3` linked by veth pairs):

- Follow the full 5-terminal walkthrough in [Demonstration Environment Guide](../scripts/example/README.md).
- For volumetric stress tests inside the testbed, see [pktgen_flood.sh](../scripts/pktgen_flood/pktgen_flood.sh).

> [!NOTE]
> Virtual `veth` pairs inside VMs or containers typically require `--generic` (`xdpgeneric`) mode when attaching via `src/control_plane/loader.py --interface <iface> --generic`.

---

## 3. Live Diagnostics & Inspection

```bash
# Verify XDP attachment on interface
ip link show dev eth0

# List loaded eBPF programs and maps
sudo bpftool prog show
sudo bpftool map list

# Dump current filtering rules and per-source counters
sudo bpftool -j map dump name action_map
sudo bpftool -j map dump name source_stats_map

# Stream kernel bpf_printk trace output (debug builds)
sudo cat /sys/kernel/debug/tracing/trace_pipe
```

---

## 4. Known Limitations & Planned v2.0 Upgrades

The current v1.x engine is a clean baseline for split-plane eBPF filtering. The following engineering improvements are planned for v2.0:

1. **Zero-overhead production hot path:** Gate `bpf_printk()` calls in `src/data_plane/filter.c` behind `#ifdef DEBUG_XDP` so `trace_pipe` locking never throttles line-rate PPS.
2. **Lock-free per-CPU counters:** Migrate `total_dropped` and `source_stats_map` to `BPF_MAP_TYPE_PERCPU_ARRAY` and `BPF_MAP_TYPE_PERCPU_HASH` to eliminate atomic `__sync_fetch_and_add` cache-line bouncing across cores.
3. **Event-driven telemetry:** Replace `bpftool` 1-second subprocess polling with a `BPF_MAP_TYPE_RINGBUF` consumer and export Prometheus `/metrics` + JSON (ECS) security events.
4. **Autonomous flood mitigation:** Add per-IP sliding-window / token-bucket PPS thresholds inside eBPF for automatic temporary `XDP_DROP` enforcement with TTL expiration.
5. **CI/CD verification:** Add GitHub Actions workflows compiling `filter.o` with `clang -target bpf` and running `pytest`, `ruff`, and `shellcheck`.
