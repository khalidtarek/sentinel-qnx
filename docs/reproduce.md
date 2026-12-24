# Reproduce the whole project

Start here. These four documents take a new machine to the same scenarios and checks:

| Step | Document |
|---|---|
| 1. What you need, source, host build, QNX builds, models | this page |
| 2a. QEMU environment (no hardware needed) | [setup-qemu.md](setup-qemu.md) |
| 2b. Raspberry Pi 5 environment | [setup-pi5.md](setup-pi5.md) |
| 3. Every scenario, by hand and automated, on both | [scenarios.md](scenarios.md) |

Commands assume the repository is in `~/qnx_demo` and the QNX SDP in `~/qnx800`. Both are only conventions.

## 1. What was used

| Item | Used here | Notes |
|---|---|---|
| Host | Windows 11 laptop, WSL2 with Ubuntu 26.04, 16 GB RAM | a native Linux host should work; it has not been tried |
| QNX | SDP 8.0 through QNX Software Center (Linux) | needs a QNX account and licence (QNX offers a free non-commercial one) |
| QEMU | 10.2 with KVM | |
| Python | 3.14 (host); standard library only | no packages to install |
| CMake, Ninja, GCC | CMake 4.2 | |
| Disk | about 100 GB free for images, builds and models | the QEMU disk is 51 GB logical, about 3 GB real |
| RAM | 16 GB: the event pipeline uses an 8 GB virtual machine | 8 GB is enough without models |

Host packages:

```bash
sudo apt update
sudo apt install build-essential cmake ninja-build git curl perl file python3 openssh-client netcat-openbsd socat \
                 qemu-system-x86 qemu-utils qemu-block-extra mtools fdisk
```

WSL only, in `%UserProfile%\.wslconfig`, then `wsl --shutdown`:

```
[wsl2]
nestedVirtualization=true
memory=15GB
processors=10
```

### QNX Software Center packages

| Package | For |
|---|---|
| QNX SDP 8.0 (base, both `aarch64le` and `x86_64` targets) | every build |
| `com.qnx.qnx800.quickstart.qemu` | the QEMU image |
| `com.qnx.qnx800.quickstart.rpi5` | the Pi 5 card image |
| `com.qnx.qnx800.bsp.hw.raspberrypi_bcm2712_rpi5` | the Pi images (their kernel image is rebuilt from it; `get-firmware.sh` fetches the pinned firmware) |

## 2. Source and host build

```bash
git clone <this repository> ~/qnx_demo && cd ~/qnx_demo
PREFIX=$HOME/openssl-3.5 qnx-reuse/openssl/build-host-openssl.sh      # once, about 10 minutes, no sudo
cmake -B build && cmake --build build -j
ctest --test-dir build --output-on-failure                  # expected: 100% tests passed out of 20
original/workflows/e2e-host.sh                                         # end-to-end on Linux, no QNX involved
```

The host build also makes the laptop tools the scenarios use: `uplink-recv`, `qday-sim`, `ota-sign`, `sq-keygen`.

## 3. QNX builds

```bash
source ~/qnx800/qnxsdp-env.sh
unset NAME                               # WSL only: it exports NAME=<host>, which breaks QNX makefiles
qcc -V                                   # must list gcc_ntox86_64 and gcc_ntoaarch64le
qnx-reuse/openssl/build-qnx-openssl-wsl.sh x86_64        # once: static libcrypto and libssl (version in qnx-reuse/openssl/VERSION; libssl is for the dashboard's TLS) into ~/qnx_tmp/qnx-src; the SDP is not touched
qnx-reuse/openssl/build-qnx-openssl-wsl.sh aarch64le     # once (official sources pinned by commit, plus the qnx-ports QNX build targets in qnx-reuse/openssl/50-qnx.conf)
original/workflows/build-qnx.sh x86_64              # QEMU     -> build-qnx-x86_64
original/workflows/build-qnx.sh aarch64le           # Pi 5     -> build-qnx-aarch64le
ports/llama.cpp/build.sh x86_64          # llama-server, pinned commit 2fff9e6; also: aarch64le
```

`build-qnx.sh` must finish with no warnings. These steps were checked on 2026-12-13 from an empty folder and a fresh clone. (`SQ_QNX_SRC` changes where OpenSSL is built.) llama.cpp is only needed for the scenarios with a model.

## 4. Models

Models are not in the repository. One script downloads them from their publishers and refuses any file whose SHA-256 differs from the pinned one (`original/config/models.sha256`):

```bash
original/workflows/get-models.sh demo        # Gemma 4 E2B: the rehearsed demo
original/workflows/get-models.sh vm          # adds the embedder and the stand-in analyst for the VM pipeline
original/workflows/get-models.sh pipeline    # the Pi's roles: E2B, embedder, E4B (and Foundation-sec, for the optional line-up)
original/workflows/get-models.sh bench       # everything that was compared
```

Files go to `~/models`. Sources and licences: [models.md](models.md), [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). Every scenario except "explain" and the pipeline runs without any model.

## 5. Keys

Nothing secret is in the repository. Scripts create what they need:

| Key | Made by | Where |
|---|---|---|
| OTA vendor signing key, backend KEM key (laptop) | `original/workflows/deploy.sh`, first run | `keys/` (ignored by git); only the public halves go to the vehicle |
| Vehicle, integrity, evidence keys | `hsmd` on the vehicle | never leave it |
| SSH key for the VM | you, see [setup-qemu.md](setup-qemu.md) | `~/.ssh/sq_vm_ed25519` (or set `SQ_VM_KEY`) |
| SSH key for the Pi | the card image script | `keys/pi_ed25519` |

## 6. What a complete retest looks like

| Check | Command | Expected |
|---|---|---|
| Unit and image-script tests | `ctest --test-dir build` | 20 of 20 |
| End to end | `original/workflows/e2e_vm.py` | 15 of 15 on QEMU with the second network card; 14 of 14 on the Pi |
| Failure and detection drills | `original/workflows/drills_vm.py` (`--pi` on the board) | 22 of 22 rows (D1 to D18), QEMU and Pi |
| Demo rehearsal | `original/workflows/rehearse_vm.py --suite` | 17 of 17 on QEMU; 14 of 14 on the Pi |
| AI pipeline | `original/workflows/pipeline_vm.py --pi` (Pi) or `--real` (11 GB VM) | 22 of 22 on the Pi with `--duo`, the default two models; on an 11 GB VM the six model checks passed with three models configured before the laptop ran out of memory |
| Encryption at rest | `original/workflows/enc_test.sh` | all pass |
| Dashboard login and TLS | `original/workflows/dash_tls_test.sh [bin dir] [www dir]` (host: `build`; vehicle: `/mydata/sentinel/bin /mydata/sentinel/www`) | 14 of 14 on the host and on the Pi |
| The gate's root helper | `original/workflows/actd_test.sh [bin dir]` (host: `build`; vehicle: `/mydata/sentinel/bin`) | 8 of 8 on the host and on the Pi |
| The dashboard in a real browser | `node original/workflows/dash_browser_check.js https://<vehicle>:8088/ operator <password file> out.png` (Windows, Edge, node 22+) | page and live data shown |
| Dashboard screenshots (all seven tabs) | `node original/workflows/dash_screenshots.js http://10.0.0.2:8088/ docs/images` (Windows, Edge, node 22+) | seven PNG files (set `SQ_REDACT` to hide a Wi-Fi name or user names) |
| The failed-login ban from a non-operator address | `original/workflows/pi_login_ban_test.sh <board Wi-Fi address> [--wait]` | 7 of 7 on the Pi (from the laptop's Wi-Fi card); 6 of 6 with a Raspberry Pi 3 as the attacker (`--wait`) |
| Scan and fuzz test | `python3 original/workflows/pi_scan.py` (vehicle running) | 8 of 8 on the Pi |
| Long timing trace | `SQ_TRACE_SECONDS=60 [SQ_TRACE_PERIOD_MS=4] python3 original/workflows/pi_trace.py <label>` | see [kpis.md](kpis.md) |
| Model evaluation | `original/workflows/eval_bundles.py` | figures in [kpis.md](kpis.md) |

On a freshly booted VM the first run of a check can fail once (frames bunch during first-time memory use): run it again before reading anything into it. On 12-24 the memory-escape row (E6) failed this way twice and the failed-login row (E5) once on a repeated run; the third run passed 15 of 15. The clock-jump drill (D8) once dropped 10 of 800 normal frames and then passed three times running; the cause is not established. Loading a model while the host disk is busy took 19 minutes instead of 3.

What has been run on which platform: [objectives.md](objectives.md) and [pi-results.md](pi-results.md).
