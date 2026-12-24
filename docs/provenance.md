# What is QNX's, what is open source, and what we wrote

Every other document links here for this question. Each part of Sentinel-QNX is in exactly one group below. Facts about other projects were checked on 2026-12-13.

## In one paragraph

QNX supplies the operating system and its security mechanisms. The post-quantum algorithms come from OpenSSL, the language model runtime from llama.cpp, and JSON handling from cJSON. **What this project adds is the software that joins them into a vehicle security computer**: the detection rules, the per-key software HSM, the hybrid update and telemetry protocols, the gate that stands between an AI and any action, the containment and supervision around it, and the tests that show each piece on QNX. We did not port OpenSSL, we are not the first to build llama.cpp for QNX, and we did not invent SOME/IP intrusion detection, hybrid post-quantum signatures or software HSMs.

## 1. QNX SDP 8.0 features, used as they are

| Feature | What we use it for |
|---|---|
| Resource manager framework (`resmgr`, `iofunc`, `devctl`) | `/dev/hsm` follows the documented resource-manager pattern |
| Custom abilities (`procmgr_ability_*`, `iofunc_client_info_able`) | one ability per key; spawn and fork denied to the AI |
| `ThreadCtl` runmask, `SCHED_RR`, `setrlimit` | core and priority placement, memory caps |
| io-sock `pf` / `pfctl` | the firewall that carries the bans |
| `slog2` (`slog2info`) | the system log that `pfband` and `detectd` follow (`pfband` through `logfeed`, because a program sees only its own user's log buffers) |
| `secpol` types and abilities, `sandbox-run`'s switch to a type | a type for every service (`setuid`, `mem_phys`, `signal`, `network/admin` and the rest) |
| Graphics: `drm-rpi5`, `screen`, Mesa V3DV (Vulkan 1.3) and rusticl (OpenCL 3.0) on the V3D chip, `libvulkan`, `libOpenCL`, `libEGL` | kept in the image for other programs; our examples in `examples/gpu/` use them ([gpu.md](gpu.md)) |
| QNX6 filesystem encryption (`fsencrypt`, `libfscrypto`), `devb-loopback`, `mkqnx6fs` | the encrypted volume for keys and the audit log |
| `secpol`, `pathtrust` | tried and reported with their limits (see [findings.md](findings.md)) |
| `mbox-bcm` (Raspberry Pi BSP) | temperature and throttle flags |

## 2. Existing QNX port, adapted

| Component | Source | Our part |
|---|---|---|
| OpenSSL build targets for QNX | [qnx-ports/openssl](https://github.com/qnx-ports/openssl), branch `qnx-openssl-3.5.4`: its `qnx`, `qnx-aarch64` and `qnx-x86_64` targets, copied unchanged into `qnx-reuse/openssl/50-qnx.conf` | applied to the newer official OpenSSL **3.5.10** sources, pinned by commit; a build script (static `libcrypto` only); the build refuses any other version |

**QNX also ships this now.** The SDP we build with contains the package `com.qnx.qnx800.target.security.crypto.openssl3.5`: OpenSSL **3.5.7** as `libcrypto35` and `openssl35`, including ML-KEM-768, ML-DSA-65 and X25519MLKEM768. So post-quantum algorithms on QNX are not something this project brings. We keep a static 3.5.10 build because each binary is then self-contained and the QNX reference image does not include `libcrypto35`. Moving to the QNX library is the right next step for a product.

## 3. Upstream open source that we built for QNX

| Component | Source | Our part | Prior work by others |
|---|---|---|---|
| llama.cpp (`llama-server`) | [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp) | CMake toolchain files, build flags, a one-line `PATH_MAX` patch | [xtang2010/llama.cpp-qnx](https://github.com/xtang2010/llama.cpp-qnx) (community port for QNX 8.0 with a larger patch, including memory reporting); [qnx-ports/build-files#290](https://github.com/qnx-ports/build-files/pull/290), a proposed official port (open); [qnx-ports](https://github.com/qnx-ports) also holds `llama.cpp` and `ggml` forks |

Model files are downloaded separately and are not part of the repository; their licences are in [models.md](models.md).

## 4. Written for this project

About 7,700 lines of C (plus 900 of C tests) and about 6,700 lines of Python, shell and dashboard code. The work started on 2026-12-11 from a starter prepared for this entry.

| Program | What it is |
|---|---|
| `sentineld` | SOME/IP allow-list intrusion detector with its own strict header parser |
| `pfband` | log follower and ban manager on top of `pf` |
| `gated`, `gatectl`, `actd` | action gateway: fixed catalog, response tiers, approval, freeze, signed audit chain; and the small root helper that does its three root-only responses |
| `hsmd`, `hsmctl` | software HSM as a QNX resource manager |
| `sandbox-run`, `memwatchd` | containment launcher and memory watchdog |
| `intcheck` | signed file-integrity baseline |
| `collectord` | health, listeners, processes and accounts |
| `detectd` | event queue, log templates (Drain-style) and an isolation forest, in C |
| `otad` | A/B updater that requires both signature halves |
| `uplinkd` | hybrid-encrypted telemetry with an off-box heartbeat |
| `advisor`, `modeld` | the AI jobs with schema and evidence checks, their triggers, the background second look, and the model manager that runs two models side by side on one board (or three, swapping, if asked) |
| `dashd` and the dashboard, `sq-dashtool` | read-only view; optional HTTPS and login (PBKDF2 login, session cookie, certificate tool) |
| laptop tools | `ota-sign`, `sq-keygen`, `uplink-recv`, `qday-sim`, `pqc-inventory` |
| `examples/gpu/` | OpenCL and Vulkan examples for the V3D chip |
| scripts and simulators | ECU and attacker simulators, deploy, supervisor, VM tests, evaluation, the fixed-case model comparison |

## 5. Third-party code and methods inside the repository

- `third_party/cjson`: cJSON 1.7.19 by Dave Gamble and contributors, MIT licence, unmodified.
- `original/workflows/llm-bench.py`: the measurement protocol is adapted from [wici-ai/inferssd](https://github.com/wici-ai/inferssd) (Apache-2.0).
- Methods taken from the literature and re-implemented: Drain log templates, Isolation Forest, the MITRE ATT&CK and ATLAS identifiers.

## 6. Where QNX already offers something similar

| QNX already has | We built | Why, and what QNX's does better |
|---|---|---|
| High Availability Manager (`ham`), `slm` | a supervisor in `start-vehicle.sh` | it reports restarts and restart storms as incidents. `ham` is the production choice |
| Trusted Disk (`qtdfs`, `qtdctl`) | `intcheck` | `intcheck` watches chosen files on writable storage and signs its baseline with a hybrid signature. Trusted Disk verifies a whole filesystem block by block and is stronger for system partitions |
| PKCS#11 library, `qcrypto`, TPM2 tools | `hsmd` | the Pi 5 has no HSM or TPM fitted. `hsmd` shows per-key abilities. It is software, not tamper resistant, and not PKCS#11 |
| OpenSSL 3.5.7 (`libcrypto35`) | static OpenSSL 3.5.10 | see section 2 |
| `pf` | `pfband` | `pf` is the enforcement; `pfband` decides what to ban and when to lift it |
| `vsomeip` (in qnx-ports) | a minimal SOME/IP parser | a detector needs a small, strict parser, not a full middleware. Real ECUs would use `vsomeip` |
| `onnxruntime`, `tensorflow`, `pytorch` ports | llama.cpp for language models; the anomaly detector in C | the detector must run without a model runtime |
| `qconn` on the reference image | we stop it | it is an unauthenticated debug agent |

## 7. Linux security tools and our QNX equivalents

These replace a role, not the product. None of them is a port, and each is much smaller than the original.

| On Linux | Here |
|---|---|
| Suricata | `sentineld` (SOME/IP only) |
| fail2ban | `pfband` |
| AIDE | `intcheck` |
| osquery | `collectord` |
| earlyoom, cgroups | `memwatchd`, `sandbox-run` |
| auditd | the signed audit chain in `gated` (gate decisions only) |

## 8. What we searched for, and the limits of that

Searched on 2026-12-13: the [qnx-ports](https://github.com/qnx-ports) organisation (266 repositories, by name and description), [gitlab.com/qnx/projects](https://gitlab.com/qnx/projects) (52 projects), and web searches for a SOME/IP intrusion detector on QNX, post-quantum cryptography on QNX, hybrid-signed vehicle updates, a software HSM for QNX, and Linux security tool ports to QNX.

- Found: the llama.cpp work listed above; `openssl`, `vsomeip`, `strongswan` and others in qnx-ports; academic work on SOME/IP intrusion detection and on post-quantum vehicle updates.
- Not found: a public QNX project that combines detection, a gated local AI, a software HSM and hybrid post-quantum updates and telemetry.

This was a search of public sources on one day. It cannot show that no such project exists, so we do not call the project unique.
