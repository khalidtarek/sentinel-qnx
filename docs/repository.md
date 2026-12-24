# Repository walkthrough

Folders are split by **whose work it is**, so each part can be judged for what it is. The full list of what QNX
provides, what comes from open source and what we wrote is in [provenance.md](provenance.md).

| Folder | Scope | Look here for |
|---|---|---|
| [`original/`](../original/README.md) | **Written for this project.** Applications, configuration, workflows, simulators, tests | the added value |
| [`ports/`](../ports/README.md) | **Open-source software we build for QNX** from upstream sources | llama.cpp on QNX |
| [`qnx-reuse/`](../qnx-reuse/README.md) | **QNX utilities and existing QNX projects**, used or adapted, with each adaptation listed | Pi image on the BSP, reference VM, OpenSSL targets, security policy |
| [`examples/`](../examples/gpu/) | **Small programs written to show how to use the board**: OpenCL and Vulkan on the V3D graphics chip | [gpu.md](gpu.md) |
| `third_party/` | Code copied in unchanged (cJSON, MIT) | |
| `docs/` | Documentation (`docs/images/`: the architecture diagram as SVG and PNG, and the dashboard screenshots) | |

The top `CMakeLists.txt` and `cmake/` (the two QNX toolchain files) build everything from the repository root.

## original/

| Path | Contents |
|---|---|
| `apps/sentineld` … | one folder per program: a pure core library (host-testable) and a thin daemon |
| `apps/common`, `apps/crypto` | logging, state files, and the single interface to the cryptography |
| `apps/dashboard` | the read-only web dashboard |
| `apps/tools` | laptop tools: keys, update signing, telemetry receiver, the Q-day simulator |
| `config/` | rules, gate catalog, firewall, watched files, pinned model hashes |
| `workflows/` | build, deploy, start on the vehicle, end-to-end tests, drills, rehearsal, evaluation, the repeated Pi runs and their report |
| `sim/` | ECU and attacker simulators (run on the laptop) |
| `tests/` | host unit tests |
| `bench/` | the fixed evaluation cases; the evaluation scripts write their records here |

The programs, by the job they do:

| Job | Programs |
|---|---|
| Detect | `sentinel/` (bus), `pfban/` (logins), `integrity/` (files), `collector/` (processes, ports, connections), `detect/` (queue, log shapes, anomalies) |
| Decide and act | `gate/` (the only path from a suggestion to an action), `actd/` (the three responses that need root, asked for by the gate) |
| Explain | `advisor/`, `modeld/` |
| Protect keys and links | `hsmd/`, `crypto/`, `otad/`, `uplink/` |
| Contain and supervise | `memwatch/` (`sandbox-run`, `memwatchd`), the supervisor in `workflows/start-vehicle.sh` |
| Show | `dashboard/` |

All paths in this table are under `original/apps/`. One page per program: [components.md](components.md).

## Workflows

| Workflow | Command, from the repository root | Guide |
|---|---|---|
| Build and test on the laptop | `cmake -B build && cmake --build build -j && ctest --test-dir build` | [reproduce.md](reproduce.md) |
| OpenSSL for host and QNX | `qnx-reuse/openssl/build-host-openssl.sh`, `build-qnx-openssl-wsl.sh <arch>` | [reproduce.md](reproduce.md) |
| llama.cpp for QNX | `ports/llama.cpp/build.sh <arch>` (`VULKAN=1` for the GPU variant, which is slower) | [llama-cpp-on-qnx.md](llama-cpp-on-qnx.md), [gpu.md](gpu.md) |
| GPU examples (OpenCL, Vulkan) | `examples/gpu/build.sh` | [gpu.md](gpu.md) |
| Cross-build and deploy | `original/workflows/build-qnx.sh <arch>`, `deploy.sh <arch> <target>` | [user-manual.md](user-manual.md) |
| The virtual machine | `qnx-reuse/vm/` (kernel image, packages, check, start) | [setup-qemu.md](setup-qemu.md) |
| Raspberry Pi 5 images | `qnx-reuse/pi-image/` | [pi-image.md](pi-image.md), [setup-pi5.md](setup-pi5.md) |
| Run the vehicle | `start-vehicle.sh start` on the target | [user-manual.md](user-manual.md) |
| Repeated runs on the Pi, and their report | `original/workflows/pi_campaign.sh <folder>`, `pi_campaign_report.py <folder>` | [pi-results.md](pi-results.md) |
| Accuracy, latency and power on the board | `pi_kpi.sh`, `pi_load_detect.py`, `pi_trace.py` | [kpis.md](kpis.md) |
| Verify every objective | see the table | [objectives.md](objectives.md) |

## Reading order for a first look

1. [objectives.md](objectives.md): what the system is meant to do, and how each claim is checked.
2. [architecture.md](architecture.md): the picture, trust boundaries, privileges, failure behaviour.
3. [demo-walkthrough.md](demo-walkthrough.md): 18 use cases, each with what it proves.
4. [scenarios.md](scenarios.md): run them yourself on QEMU or the Pi.
5. [kpis.md](kpis.md) and [security.md](security.md): figures, and what protects the system.
6. [provenance.md](provenance.md): what is ours.

Current Pi results: [pi-results.md](pi-results.md).
