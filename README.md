# Hyperion XDP

### Experimental XDP Enforcement & AF_XDP Queue-Lifecycle Research

\<p align="center">   \<img src="[https://img.shields.io/badge/Kernel-eBPF%20%2F%20XDP-orange?style=for-the-badge&logo=linux](https://img.shields.io/badge/Kernel-eBPF%20%2F%20XDP-orange?style=for-the-badge\&logo=linux)" />   \<img src="[https://img.shields.io/badge/Network-AF__XDP-blueviolet?style=for-the-badge](https://img.shields.io/badge/Network-AF__XDP-blueviolet?style=for-the-badge)" />   \<img src="[https://img.shields.io/badge/Telemetry-Prometheus-00b894?style=for-the-badge](https://img.shields.io/badge/Telemetry-Prometheus-00b894?style=for-the-badge)" />   \<img src="[https://img.shields.io/badge/Status-Research%20Prototype-yellow?style=for-the-badge](https://img.shields.io/badge/Status-Research%20Prototype-yellow?style=for-the-badge)" />   \<img src="[https://img.shields.io/badge/License-MIT-green?style=for-the-badge](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)" /> \</p>

Hyperion XDP is an experimental eBPF/XDP dataplane and AF_XDP userspace controller for studying early packet filtering, userspace packet inspection, telemetry, congestion handling, and network-queue lifecycle behavior.

The kernel-side program performs bounded Ethernet, IPv4, and TCP/UDP header parsing. It applies a source-IP blocklist, redirects selected destination ports through an XSKMAP, and emits telemetry for selected fast-path decisions.

A Go userspace controller manages BPF maps, configures AF_XDP sockets, evaluates simple packet-content rules, collects Prometheus metrics, and coordinates a heartbeat-based degradation mechanism.

The project also investigates a systems problem beyond ordinary packet filtering: the relationship between Linux-visible AF_XDP queue teardown and the underlying ownership and execution state of NIC queues.

> [!IMPORTANT]
> Hyperion is a research prototype, not a production firewall or a fully implemented DPI system. In particular, the current AF_XDP receive path does not reinject accepted packets or transmit them onward. The userspace content matcher records policy decisions, but the end-to-end forwarding and enforcement path is incomplete.

---

## Architectural Split: Fast Path vs. Slow Path

Hyperion separates packet classification in the kernel from additional packet inspection in userspace.

The separation keeps the XDP program relatively small while allowing userspace to perform operations that are unsuitable for the constrained eBPF execution environment.

```mermaid
graph TD
    classDef nicSpace fill:#1e1e1e,stroke:#00ADD8,stroke-width:2px,color:#fff
    classDef kernelSpace fill:#1e1e1e,stroke:#D22128,stroke-width:2px,color:#fff
    classDef userSpace fill:#1e1e1e,stroke:#3776AB,stroke-width:2px,color:#fff

    subgraph Physical ["Network Interface"]
        NIC(("RX Queue")) --> XDP["XDP Hook"]
    end

    subgraph Fast_Path ["Kernel XDP Fast Path"]
        XDP --> PARSE["Bounded Ethernet / IPv4 / TCP / UDP Parsing"]
        PARSE -->|Source IP Blocked| DROP["XDP_DROP"]
        PARSE -->|Configured Protocol / Port| REDIRECT["XDP_REDIRECT"]
        PARSE -->|Other Traffic / Fallback| PASS["XDP_PASS"]
    end

    subgraph Kernel_Maps ["eBPF Maps"]
        BL[("blocklist_map")]
        RM[("redirect_ports_map")]
        XM[("xsk_map")]
        WD[("watchdog_map")]
        TE[("telemetry_ringbuf")]
    end

    subgraph Slow_Path ["AF_XDP Userspace (Go)"]
        XSK["AF_XDP Socket / UMEM"]
        INSPECT["Packet Content Matcher"]
        POLICY[("policy.yaml")]
        METRICS["Prometheus Metrics"]
        RECYCLE["Descriptor Recycling"]
        XSK --> INSPECT
        POLICY --> INSPECT
        INSPECT --> METRICS
        INSPECT --> RECYCLE
    end

    XDP -.-> BL
    XDP -.-> RM
    XDP -.-> WD
    XDP -.-> TE
    REDIRECT -.-> XM
    XM --> XSK

    class NIC nicSpace
    class XDP,PARSE,DROP,REDIRECT,PASS kernelSpace
    class BL,RM,XM,WD,TE kernelSpace
    class XSK,INSPECT,POLICY,METRICS,RECYCLE userSpace
```

### FAST PATH (Kernel/XDP)

The XDP program performs bounded packet parsing and map-based policy lookups.

Implemented behavior:

- **Source-IP blocklisting:** Looks up IPv4 source addresses in a `BPF_MAP_TYPE_LRU_PERCPU_HASH` map and returns `XDP_DROP` for configured entries.
- **Protocol and destination-port matching:** Supports TCP and UDP header parsing and checks configured destination ports.
- **AF_XDP redirection:** Uses an XSKMAP and `bpf_redirect_map()` to redirect matching packets to a userspace AF_XDP socket.
- **Fail-open redirection fallback:** Missing or unavailable AF_XDP socket mappings fall back to `XDP_PASS`.
- **Watchdog heartbeat:** Checks a userspace heartbeat before redirecting packets.
- **Fast-path telemetry:** Emits selected drop and redirect-failure events through a BPF ring buffer.

The kernel program currently handles untagged Ethernet IPv4 traffic. Non-IPv4 traffic, unsupported protocols, and several malformed or truncated packet cases return `XDP_PASS`; they are not universally rejected.

The header checks are verifier-oriented bounds checks, not hardware-level packet validation.

### SLOW PATH (AF_XDP Userspace)

The Go controller uses `github.com/asavie/xdp` to create AF_XDP sockets and consume redirected frames.

Implemented behavior:

- Attempts AF_XDP zero-copy mode and falls back to copy mode when socket creation fails.
- Receives packet descriptors from AF_XDP.
- Evaluates configured content rules using Go string matching.
- Records inspection and drop-classification metrics.
- Returns received descriptors to the AF_XDP fill ring for reuse.
- Monitors congestion and updates watchdog heartbeat state.

The current matcher uses `strings.Contains()` against the received frame bytes. It does not implement regular expressions, DNS message parsing, TCP stream reassembly, or TLS inspection.

**Forwarding limitation:** The current receive loop does not implement an AF_XDP TX path or reinjection into the ordinary Linux network stack. Both matched and unmatched redirected frames are recycled. Consequently, a userspace `accept` classification does not currently guarantee delivery to the destination application, and a `drop` classification is not a complete, independently validated end-to-end enforcement mechanism.

---

## Zero-Copy Queue Lifecycle Orchestration

Hyperion also investigates AF_XDP queue lifecycle behavior, especially the relationship between userspace socket ownership and the lower-level network device state.

AF_XDP applications interact with several different state planes. Closing a socket or removing an XSKMAP entry is a userspace-visible operation; it should not automatically be treated as proof that all driver and hardware activity associated with a queue has converged.

The research model separates these planes:

1. **Traffic Steering Plane** (`ethtool -X` / RSS)
   - Controls which hardware RX queues receive incoming traffic.
2. **eBPF Redirect Plane** (`xsk_map`)
   - Controls whether matching packets are redirected into AF_XDP sockets.
3. **DMA Descriptor Ownership Plane**
   - Concerns UMEM registration and ownership of descriptors across AF_XDP rings and the driver.
4. **Firmware Execution Plane**
   - Represents device-specific processing and queue behavior that may not be fully represented by userspace socket state.

### Reported Experimental Findings

The original research notes describe fault-injection experiments on a Mellanox `mlx5` environment, including the following observations:

- Destroying AF_XDP UMEM ownership under load was reported to trigger persistent descriptor retry behavior, with counters such as `rx*_xsk_buff_alloc_err`.
- Removing queues from RSS steering and deleting XSKMAP redirects was reported not to terminate all observed device-side activity.
- Rebinding fresh UMEM to a queue in the observed retry state was reported to cause severe instability on the tested setup.
- An interface reset sequence (`ip link down/up`) was reported to restore operation.

These are **reported hardware-specific experimental observations**, not general guarantees about AF_XDP or Mellanox devices.

> [!IMPORTANT]
> The original research notes identify Mellanox ConnectX-4 Lx hardware, the `mlx5_core` driver, Linux 6.8, and AF_XDP zero-copy mode. The committed benchmark report currently documents a different reproducibility environment: a virtual `veth` interface, Generic XDP, and AF_XDP copy mode. The hardware observations should therefore be treated as historical research findings until their raw logs, configuration, and reproduction procedure are published alongside the repository.

A key research question is whether Linux-visible queue teardown completion always corresponds to driver- and device-level descriptor convergence.

The distinction matters when designing reliable queue rehabilitation, rebinding, and recovery procedures.

### Architectural Implications

The queue lifecycle experiments motivate several design concerns:

- deterministic queue fencing
- explicit RSS control
- watchdog-driven degradation semantics
- descriptor ownership tracking
- queue teardown sequencing
- monitoring of descriptor and queue convergence
- interface-wide recovery when queue-local recovery cannot be established safely

These are research directions and operational concerns, not claims that Hyperion already provides a complete hardware queue recovery runtime.

---

## Research Contributions

Hyperion is a platform for investigating the behavior of XDP and AF_XDP dataplanes under packet-processing and queue-lifecycle stress.

Its research areas include:

- Early IPv4 packet filtering using eBPF/XDP.
- Map-driven policy updates from a userspace controller.
- AF_XDP socket and UMEM descriptor lifecycle management.
- Heartbeat-based fail-open behavior under userspace stalls.
- Per-queue worker and CPU-affinity experiments.
- Prometheus instrumentation for packet decisions and queue pressure.
- Fault-injection experiments involving userspace termination and queue teardown.
- Verifier-budget tracking as the XDP program evolves.
- Comparison of virtual-interface behavior with physical-NIC execution.

The project is particularly relevant to systems engineering because it studies the boundary between kernel networking, userspace packet processing, driver behavior, and device resource ownership.

---

## Known Limitations

The current implementation has several important limitations.

### Packet Processing

- The XDP parser handles untagged Ethernet IPv4 traffic.
- It supports basic TCP and UDP header parsing.
- It does not implement IPv6 policy processing.
- It does not implement full IP fragment handling or protocol reassembly.
- It does not parse DNS messages or TLS records.
- Unsupported and malformed packet cases can fall back to `XDP_PASS`.

### AF_XDP Forwarding

- The userspace receive loop does not transmit accepted frames using an AF_XDP TX ring.
- It does not reinject accepted frames into the normal kernel networking path.
- The policy matcher records decisions, but complete slow-path forwarding and enforcement semantics are unfinished.
- AF_XDP zero-copy availability is driver-dependent; the controller can fall back to copy mode.

### Queue and Watchdog Behavior

- The Go controller exposes a configurable queue count.
- Queue-to-socket and queue-to-worker setup is implemented, with optional CPU affinity.
- The BPF watchdog map currently has only one entry, and the XDP program checks key `0`. This does not provide independent per-queue watchdog enforcement for a multi-queue configuration.
- Queue lifecycle signal handlers contain hardcoded queue-7 operations and are not a general queue-management API.
- The default controller configuration uses one queue. Multi-queue operation requires further integration and validation.

### Policy and Telemetry

- The slow-path matcher performs substring matching on raw frame bytes.
- A `dns_rules` entry is not a DNS parser; its text is simply searched for in the frame.
- SIGHUP reloads the YAML configuration and updates map entries, but the current map update routine does not remove entries that have disappeared from the new configuration.
- The Prometheus endpoint listens on `:2112` without authentication. Restrict access at the host or network boundary before running it on an untrusted network.

### Hardware and Compatibility

The committed benchmark report describes:

- Linux kernel `6.6.15-amd64`
- Virtualized x86_64 environment
- `veth` interface
- Generic XDP (SKB mode)
- AF_XDP copy mode
- One active queue

The repository does not establish general performance or lifecycle behavior across all physical NIC vendors and drivers.

The following require additional validation:

- Native XDP and AF_XDP zero-copy on multiple physical NICs.
- Intel `ice` and `ixgbe`.
- Broadcom NICs.
- Multi-NUMA queue migration.
- Shared-UMEM queue orchestration.
- Hardware-assisted queue reset behavior.
- Multi-queue watchdog correctness.
- End-to-end packet forwarding after userspace inspection.

---

## Performance Engineering (Benchmarking)

Hyperion includes a benchmark and testing framework built around Linux network namespaces, virtual Ethernet pairs, packet-generation scripts, and Prometheus metrics.

The namespace sandbox provides an isolated environment for testing XDP attachment and policy behavior without attaching the program to a production interface.

```bash
# 1. Create the isolated network namespace sandbox
sudo ./scripts/netns_sandbox.sh

# 2. Build the controller
make build

# 3. Attach Hyperion to the sandbox interface
sudo ./bin/hyperion_ctrl -iface veth0 -queues 1 -force-generic

# 4. Run the benchmark harness
sudo ./benchmarks/benchmark_suite.sh
```

The virtual-interface environment is useful for functional testing. It must not be treated as equivalent to native-driver XDP or hardware AF_XDP zero-copy performance.

### Benchmark Methodology

The benchmark scripts cover several areas:

- Throughput and saturation experiments.
- AF_XDP wakeup-latency collection.
- Queue-scaling experiments.
- CPU-utilization collection.
- Failure-mode injection.
- Verifier-budget regression checks.
- Long-duration controller testing.

### Interpreting the Existing Benchmark Report

The committed `benchmarks/REPORT.md`, generated on 2026-06-03, explicitly identifies Hyperion as a research and validation prototype.

It records the virtualized environment and separates measured observations from synthetic models.

The report includes:

- Verifier-complexity tracking.
- Userspace stall and termination experiments.
- A reported long-duration loopback test.
- Modeled queue-scaling behavior.
- Simulated saturation and latency-collapse expectations.

The report's modeled queue efficiency and simulated throughput thresholds are not physical-NIC performance measurements.

The repository also contains a verifier baseline file at `ci/verifier_baseline.json` and a budget-checking script at `ci/verify_budget.sh`. The baseline records:

| Metric               | Recorded Baseline |
| -------------------- | ----------------: |
| Instructions         |               136 |
| Stack depth          |          32 bytes |
| Verifier peak states |                11 |
| Helper calls         |                13 |

These are recorded CI baseline values, not a guarantee that every current compiler or kernel combination produces the same verifier output.

### Advanced Observability

Hyperion exposes a Prometheus `/metrics` endpoint on port `2112`.

The current controller defines metrics including:

| Metric                                 | Purpose                                                |
| -------------------------------------- | ------------------------------------------------------ |
| `hyperion_fastpath_drops_total`        | Per-CPU fast-path blocklist-drop counts                |
| `hyperion_slowpath_drops_total`        | Userspace policy drop classifications                  |
| `hyperion_slowpath_inspections_total`  | Frames evaluated by the userspace matcher              |
| `hyperion_redirect_failures_total`     | Redirect failures caused by unavailable AF_XDP sockets |
| `hyperion_afxdp_wakeup_latency_ms`     | AF_XDP polling wakeup-latency observations             |
| `hyperion_afxdp_rx_dropped_total`      | AF_XDP receive-drop statistics                         |
| `hyperion_hw_nic_drops_total`          | Selected NIC counters collected through `ethtool`      |
| `hyperion_watchdog_state`              | Userspace watchdog state                               |
| `hyperion_watchdog_degraded_total`     | Watchdog degradation observations                      |
| `hyperion_watchdog_recovery_total`     | Watchdog recovery transitions                          |
| `hyperion_watchdog_degraded_seconds`   | Time spent in the degraded state                       |
| `hyperion_watchdog_recovering_seconds` | Time spent in the recovery state                       |
| `hyperion_ring_occupancy`              | Descriptors currently checked out to userspace         |

The endpoint currently exposes controller metrics; it should not be interpreted as a complete flow-telemetry or packet-acceptance event system.

---

## Queue Lifecycle & Failure-Semantics Benchmarking

Hyperion's testing framework extends beyond throughput experiments into queue lifecycle and failure-behavior investigation.

The repository contains scripts for:

- Userspace process termination.
- `SIGSTOP` and `SIGCONT` stall experiments.
- XSKMAP and AF_XDP socket lifecycle experiments.
- Watchdog transition observation.
- Network namespace and veth-based traffic testing.
- Verifier-budget regression checks.
- Queue-scaling and wakeup-latency collection.

### Experimental Infrastructure

The documented research methodology uses isolated Linux environments and, for the hardware experiments described in the original research notes, CloudLab bare-metal systems with Mellanox `mlx5` NICs.

The instrumentation used or described in the repository includes:

- `/proc/interrupts`
- `/proc/net/softnet_stat`
- `ethtool -S`
- `bpftool`
- `turbostat`
- Prometheus queue metrics
- AF_XDP descriptor-pressure counters

The benchmark scripts and reports should be read together. A script's existence does not establish that every experiment was executed successfully or that its output is a reproducible result.

### Failure Injection Methodology

The repository provides experimental scripts for studying dataplane behavior under stress, including:

- AF_XDP userspace termination.
- Userspace `SIGSTOP` stalls.
- Rapid userspace stop/resume cycles.
- XDP attachment and detachment.
- Network namespace and veth traffic generation.
- AF_XDP redirect diagnostics.
- Saturation and descriptor-pressure experiments.

The objective is to understand what happens when packet-processing ownership changes or userspace stops making progress, rather than merely maximizing packets per second.

> [!NOTE]
> Some existing local and integration test scripts still refer to older CLI flags such as `-telemetry`, `-logfile`, and `-sig`. Those options are not part of the current controller's command-line interface. The test suite and documentation need to be brought back into alignment before their pass summaries can be treated as current validation.

---

## Failure-Mode Documentation

Hyperion uses an availability-oriented design for packets selected for AF_XDP redirection. When the userspace path becomes unavailable or its heartbeat becomes stale, the kernel can fall back to `XDP_PASS`.

The existing implementation and its limitations are summarized below.

| Failure Scenario                     | Current Behavior                                                                                            | Important Qualification                                                                               |
| :----------------------------------- | :---------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------- |
| **AF_XDP socket unavailable**        | Missing XSKMAP entry returns `XDP_PASS` through the redirect fallback.                                      | Redirected traffic can bypass userspace inspection.                                                   |
| **Userspace heartbeat stale**        | The XDP program returns `XDP_PASS` for traffic that would otherwise be redirected.                          | The current kernel-side check uses watchdog key `0`.                                                  |
| **Userspace congestion**             | The Go watchdog can stop updating the heartbeat when descriptor occupancy exceeds its configured threshold. | The kernel then falls back to `XDP_PASS` for the redirect path.                                       |
| **Blocklisted source IP**            | The kernel blocklist check occurs before port redirection and watchdog handling.                            | Configured source-IP drops continue to apply during redirect-path degradation.                        |
| **AF_XDP receive-ring pressure**     | AF_XDP receive statistics are collected by the controller.                                                  | Packet loss can occur under receive-ring exhaustion; complete recovery semantics are not established. |
| **Telemetry ring-buffer exhaustion** | A failed ring-buffer reservation skips the telemetry event.                                                 | The telemetry loss does not change the packet verdict in the event-emission helper.                   |
| **Blocklist map pressure**           | The LRU per-CPU map can evict entries.                                                                      | Eviction can remove an older blocklist entry; it is not a guarantee of permanent enforcement.         |

The current design prioritizes forwarding continuity for redirect-path failures. It does not implement a configurable fail-closed policy for every failure mode.

The fail-open path should also be understood in context: `XDP_PASS` returns packets to the normal Linux networking path, but that is different from proving that a frame previously redirected to AF_XDP has been reinjected correctly.

---

## Verifier Statistics & Discipline

The XDP program is deliberately structured around bounded packet parsing and map lookups.

The implementation uses:

- `bpf_map_lookup_elem`
- `bpf_ringbuf_reserve`
- `bpf_ringbuf_submit`
- `bpf_ktime_get_ns`
- Optional XDP metadata functions for hardware-provided receive information
- `bpf_redirect_map`

The project includes a verifier-budget script that compares the current program against a recorded baseline.

The baseline file records 136 instructions, 32 bytes of stack depth, 11 peak states, and 13 helper calls as its reference values. The separate benchmark report contains other verifier-complexity observations; the documentation should not treat a single instruction count or verifier-state count as universal across kernel and compiler combinations.

The eBPF implementation uses bounded header access and avoids implementing the userspace content-matching logic inside the kernel program.

The distinction between the kernel's bounded packet classification and the Go userspace matcher is intentional: the current XDP program does not perform deep payload parsing.

---

## Getting Started

### Prerequisites

- Linux kernel with XDP and AF_XDP support.
- Go 1.24 or later.
- Clang / LLVM.
- `make`.
- libbpf development headers.
- Linux BPF headers and tooling.
- Root privileges or appropriate capabilities for BPF loading and network-interface attachment.

Additional tools used by particular workflows:

- `bpftool` and `jq` for verifier-budget checks.
- `xdp-tools` for the optional multiprogram mode.
- `ethtool` for NIC statistics and hardware queue experiments.
- `iproute2` for network namespaces and interface setup.
- `iperf3` for traffic-generation experiments.

Hardware metadata support is dependent on kernel and network-driver support. AF_XDP zero-copy mode is also dependent on the selected driver and interface.

### Building

```bash
make build
```

The Makefile generates the eBPF Go artifacts using `bpf2go` and compiles the Go controller.

The controller is generated at:

```text
bin/hyperion_ctrl
```

To remove generated build artifacts:

```bash
make clean
```

### Running

Inspect the available controller options:

```bash
./bin/hyperion_ctrl -h
```

The current controller supports:

| Flag             | Purpose                                           |
| ---------------- | ------------------------------------------------- |
| `-iface`         | Network interface to attach XDP to                |
| `-config`        | YAML policy configuration file                    |
| `-cpu`           | Starting CPU ID for optional worker affinity      |
| `-queues`        | Number of RX queues / AF_XDP sockets to configure |
| `-hw-metadata`   | Attempt the hardware-metadata XDP program         |
| `-force-generic` | Request Generic XDP attachment                    |
| `-multiprog`     | Use the optional `xdp-loader` multiprogram path   |

For a suitable test interface:

```bash
sudo ./bin/hyperion_ctrl \
  -iface <interface> \
  -config policy.yaml \
  -queues 1
```

For Generic XDP functional testing:

```bash
sudo ./bin/hyperion_ctrl \
  -iface veth0 \
  -config policy.yaml \
  -queues 1 \
  -force-generic
```

Generic XDP and virtual interfaces are useful for functional experimentation, but they do not demonstrate native-driver zero-copy performance.

### Policy Configuration (`policy.yaml`)

The current policy structure supports IPv4 source-IP drops, protocol/destination-port redirection, and simple userspace substring rules.

```yaml
fast_path:
  drop_ips:
    - "198.51.100.42"
    - "203.0.113.7"

  redirect_ports:
    - protocol: 17
      port: 53
    - protocol: 6
      port: 80

slow_path:
  dns_rules:
    - match: "evil.com"
      action: "drop"
    - match: "malware.net"
      action: "drop"

  payload_signatures:
    - match: "GET /etc/passwd"
      action: "drop"
```

Protocol values:

- `6` — TCP
- `17` — UDP

The example IP addresses are documentation-reserved addresses and should be replaced with appropriate lab values when testing.

The names `dns_rules` and `payload_signatures` describe policy categories. The present implementation performs literal substring searches; it does not decode DNS messages or perform protocol-aware inspection.

---

## Repository Structure

```text
hyperion-xdp/
├── src/
│   ├── kern/
│   │   ├── hyperion_core.c
│   │   ├── hyperion_core_core.c
│   │   └── vmlinux.h
│   │
│   └── user/
│       ├── main.go
│       ├── config.go
│       ├── ipc.go
│       ├── bpf_bpfel.go
│       └── bpf_bpfeb.go
│
├── scripts/
│   ├── netns_sandbox.sh
│   ├── attack_replay.sh
│   └── test_attack.sh
│
├── benchmarks/
│   ├── benchmark_suite.sh
│   ├── BENCHMARKS.md
│   ├── REPORT.md
│   ├── failure_modes.sh
│   ├── queue_scaling.sh
│   ├── saturation_curve.sh
│   ├── wakeup_latency_dist.sh
│   └── results/
│
├── tests/
│   ├── chaos_suite.sh
│   ├── matrix_suite.sh
│   ├── veth_suite.sh
│   └── flood.go
│
├── ci/
│   ├── kernel_matrix.md
│   ├── verifier_baseline.json
│   └── verify_budget.sh
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── COMPATIBILITY.md
│   ├── INVARIANTS.md
│   ├── MITRE_MAPPING.md
│   ├── PRODUCTION_SCALING.md
│   ├── TELEMETRY.md
│   ├── TESTING.md
│   └── TEST_REPORT.md
│
├── assets/
├── policy.yaml
├── LICENSE
├── Makefile
├── go.mod
└── README.md
```

The repository also contains generated BPF bindings and a checked-in userspace binary artifact. The generated bindings are rebuilt by the Makefile; the source of truth for the kernel and controller implementations is under `src/kern/` and `src/user/`.

---

## License

Hyperion XDP is distributed under the **MIT License**.

See [LICENSE](LICENSE) for the full license text.

---

\<p align="center">
&#x20; \<b>Hyperion XDP\</b>\<br>
&#x20; \<em>Exploring the boundary between eBPF dataplanes, userspace packet processing, and NIC queue lifecycle.\</em>
\</p>
