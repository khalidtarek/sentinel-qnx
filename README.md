# Sentinel-QNX

A QNX SDP 8.0 vehicle computer for Raspberry Pi 5, built against two attackers: **AI-driven attacks today** and **quantum computers tomorrow**. Built for the QNX Global Hackathon 2026.

- **Deterministic detection.** A SOME/IP intrusion detector (`sentineld`) with firewall bans (`pfband`). No model takes part in detection.
- **A local AI that can only ask.** On-vehicle language models triage, correlate and explain events. Their answers are checked against a schema and against the evidence; every action goes through a gate (`gated`) with a fixed catalog, protected targets, response tiers, approval, freeze and a signed audit chain.
- **A software HSM** at `/dev/hsm`, a QNX resource manager with one custom ability per key.
- **Hybrid post-quantum updates and telemetry:** Ed25519 + ML-DSA-65 and X25519 + ML-KEM-768.
- **Containment and resilience:** unprivileged AI with no spawn and a hard memory cap, memory watchdog, supervisor, signed file-integrity baseline, A/B update rollback, off-box heartbeat.

![Sentinel-QNX system architecture](docs/images/architecture.svg)

*The whole system on the Raspberry Pi 5: every service has its own user and QNX security type; the AI (purple) can only ask the gate (orange). Details: [docs/architecture.md](docs/architecture.md).*

## The dashboard

The read-only dashboard after the end-to-end tests, the rehearsal and a scan on the Pi (real screenshots, taken with `original/workflows/dash_screenshots.js`). Click an image to enlarge it; all seven tabs are in [docs/user-manual.md](docs/user-manual.md#7-the-dashboard).

| Bus / IDS: verdicts, signals, incidents | AI pipeline: models, events, who did what, model jobs |
|---|---|
| [![Bus and IDS tab](docs/images/dashboard-overview.png)](docs/images/dashboard-overview.png) | [![AI pipeline tab](docs/images/dashboard-ai-pipeline.png)](docs/images/dashboard-ai-pipeline.png) |

The vehicle bus is simulated (SOME/IP over UDP, no CAN hardware). **"Q-day" is a simulation:** a laptop tool is handed the classical half of a key, which is what a quantum computer would recover.

## Repository, by whose work it is

| Folder | Scope |
|---|---|
| [`original/`](original/README.md) | **written for this project**: applications, configuration, workflows, attack simulators, tests |
| [`ports/`](ports/README.md) | open-source software we build for QNX (llama.cpp) |
| [`qnx-reuse/`](qnx-reuse/README.md) | QNX utilities and existing QNX projects we use or adapt, with each adaptation |
| [`examples/`](examples/README.md) | small programs for using the Pi's graphics chip from other applications |
| `third_party/`, `docs/` | code copied unchanged; documentation |

Walkthrough: **[docs/repository.md](docs/repository.md)**. Objectives, targets and how to verify each one: **[docs/objectives.md](docs/objectives.md)**.

## What is QNX's and what is ours

QNX provides the operating system and its mechanisms (resource managers, abilities, `pf`, `slog2`, filesystem encryption). QNX SDP 8.0 also ships OpenSSL 3.5 with ML-KEM and ML-DSA; we link official OpenSSL 3.5.10, built with the [qnx-ports](https://github.com/qnx-ports/openssl) QNX build targets, statically so each binary is self-contained. llama.cpp is built from upstream; [others](https://github.com/xtang2010/llama.cpp-qnx) had ported it to QNX before us. What this project adds is the security software on top and the way the parts fit together. Full account, including where QNX already offers something similar: **[docs/provenance.md](docs/provenance.md)**.

## About this repository's history

The public repository on GitHub is a one-commit snapshot. Commit hashes and tags named in the documents (for example `final-2026-12-15`, the build of 12-15, or `verified-2026-12-22`) belong to the development history, which the snapshot does not carry.

## Documentation

| Document | Content |
|---|---|
| **[docs/objectives.md](docs/objectives.md)**, [docs/repository.md](docs/repository.md) | **system view, targets and results, how to check each; the repository by scope** |
| **[docs/reproduce.md](docs/reproduce.md)** | **start here to rebuild and retest: requirements, builds, models, then [QEMU](docs/setup-qemu.md), [Pi 5](docs/setup-pi5.md) and [every scenario](docs/scenarios.md)** |
| **[docs/kpis.md](docs/kpis.md)**, **[docs/security.md](docs/security.md)** | design results apart from hardware figures; what protects the system and what does not |
| [docs/provenance.md](docs/provenance.md) | QNX features, existing ports, upstream builds, our code, prior-art search |
| [docs/architecture.md](docs/architecture.md) | components, data flow, trust boundaries, privileges, failure behaviour |
| [docs/components.md](docs/components.md) | every program and utility |
| [docs/ai-models.md](docs/ai-models.md) | the AI's role, each model's objective, the 18 jobs, Raspberry Pi limits |
| [docs/user-manual.md](docs/user-manual.md) | build, deploy, run, operate, troubleshoot |
| [docs/demo-walkthrough.md](docs/demo-walkthrough.md) | each use case with its objective, steps, expected result and proof |
| [docs/image-details.md](docs/image-details.md), [docs/pi-image.md](docs/pi-image.md), [docs/troubleshooting.md](docs/troubleshooting.md) | the Pi and QEMU images and bring-up |
| [docs/gpu.md](docs/gpu.md) | the Pi's graphics chip: what is kept in the image, OpenCL and Vulkan examples, limits, why the models do not use it |
| [docs/findings.md](docs/findings.md) | what building this on QNX taught us: policy, users, storage, models |
| [docs/environment.md](docs/environment.md) | the exact versions of each environment and where QEMU differs from the Pi |

## Quick start

```bash
PREFIX=$HOME/openssl-3.5 qnx-reuse/openssl/build-host-openssl.sh   # once; CMake finds it there or in /opt
cmake -B build && cmake --build build -j && ctest --test-dir build --output-on-failure

source ~/qnx800/qnxsdp-env.sh && unset NAME        # unset NAME: WSL only
qnx-reuse/openssl/build-qnx-openssl-wsl.sh aarch64le         # once (and x86_64 for QEMU)
original/workflows/build-qnx.sh aarch64le                     # Raspberry Pi 5 (x86_64 for QEMU)
original/workflows/deploy.sh aarch64le root@10.0.0.2
ssh root@10.0.0.2 /mydata/sentinel/scripts/start-vehicle.sh start
```

Dashboard: `http://<vehicle>:8088`, or `https://` with a login after `start-vehicle.sh dashauth` and `SQ_DASH_TLS=1` ([docs/security.md](docs/security.md)). Details, QEMU and the AI models: [docs/user-manual.md](docs/user-manual.md).

## What has been verified (2026-12-14 to 12-24)

| Where | Result |
|---|---|
| Linux host | 20 test suites pass (`ctest`); end-to-end scenarios pass (`original/workflows/e2e-host.sh`) |
| **Raspberry Pi 5**, QNX 8.0 | every vehicle service as its own user. On 2026-12-24, on the published code: on-target checks 24 of 24, end to end 14 of 14, encryption at rest 9 of 9, failure drills 20 of 22 rows with none failed (D15 and D16 need a Wi-Fi link that was down; they last passed together on 12-21), rehearsal 14 of 14 with one model and 14 of 14 with the model pipeline running, two-model AI pipeline 22 of 22, scan and fuzz test 8 of 8, dashboard login and TLS 14 of 14, the gate's root helper 8 of 8. On 2026-12-22: failed-login ban 6 of 6 with a separate Raspberry Pi 3 as the attacker, the HTTPS dashboard in a real browser. On the 12-15 build: network cable pulled for 2.5 minutes, power cut and cold boot (both repeated successfully on 12-21) |
| QNX 8.0 x86_64 under QEMU | end to end 15 of 15 (12-24, on the third run of the day; [docs/reproduce.md](docs/reproduce.md) says which rows are timing-sensitive). Not repeated since 12-13/14: failure and detection drills D1 to D18, demo rehearsal 17 of 17, encryption 9 of 9, and of the model pipeline (three models configured), the six checks that use the models together (the laptop has no memory for the rest; the two-model line-up has not run there) |
| Models | two default models, Gemma E2B and E4B; containment action 96 % correct on 50 scripted incidents on the Pi; one answer 24 s for E2B (target 15 s: not met) |
| Security policy | one QNX security type per service, enforced on the Pi: [docs/security.md](docs/security.md) |
| Not available | `pathtrust` on the images used |

No KPI in this repository is a Raspberry Pi figure unless it says so. Laptop and QEMU numbers compare models and check the pipeline: [docs/benchmarks.md](docs/benchmarks.md).

## Known limits

- The memory watchdog counts private memory only (the models are loaded into it; a file a process maps shared would not be counted) and watches one process per name: of the model pipeline's three `llama-server` processes only one is measured against its cap (on the Pi it was the small embedding server), and under low memory they are shed one at a time. The AI processes also have hard `RLIMIT_AS` caps from `sandbox-run` (advisor 512 MB; a model server 4 GB when alone, 8 GB by default in the pipeline). `sentineld` and `hsmd` have none, so the watchdog's 64 MB is their only cap.
- The software HSM is not tamper resistant. Keys, event state and audit log are encrypted at rest only when the operator unlocks an encrypted volume (verified on QEMU and the Pi); file names are not encrypted.
- Every vehicle service has its own user; only two small helpers run as root (`actd`: the gate's three root-only responses, about 110 lines; `logfeed`: QNX's `slog2info`) plus the start script. The security policy limits abilities and is in force only once the vehicle has started. The dashboard has no login unless `SQ_DASH_TLS=1`.
- The detector runs on core 0 at a higher priority. The boot image has a CPU cluster that keeps the models on cores 1 to 3; on QNX's reference image it is priority only.
- The Pi 5 has no AI accelerator: model answers take seconds to minutes. Its graphics chip can run the models under QNX, but about 100 times slower than the CPU ([docs/gpu.md](docs/gpu.md)). Detection and blocking do not wait for them.
- QNX's reference image starts a debug agent and a VNC server; `start-vehicle.sh` stops them, so they are exposed until it runs. The image's mDNS daemon, also stopped there, has been seen to come back while the vehicle runs (what restarts it is not confirmed); `pf` keeps its port closed and the collector reports it as an unexpected listener.
- The seven-day baseline and fourteen-day dry run are implemented as mechanisms and exercised with short windows.
- No real cloud provider has been used; the cloud path has only run against a local stand-in.

This is a prototype, not a compliance claim: it was not assessed against UNECE R155/R156 or ISO/SAE 21434, though the design addresses attacks on vehicle communication, software update integrity, key protection, logging and least privilege.

## Keys and models

`deploy.sh` creates the laptop-held keys in `keys/`, which git ignores; only public keys go to the vehicle. Model files are not in the repository. Two models are loaded by default, Gemma 4 E2B and E4B (Apache 2.0); Qwen3-4B, Foundation-sec-8B (Cisco's terms) and Llama 3.2 (Llama 3.2 Community Licence, "Built with Llama") were also measured.

## Licence

MIT, see [LICENSE](LICENSE). Other software and the models: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
