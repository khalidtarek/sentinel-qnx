# User manual

Commands run in WSL2 Ubuntu from the repository root unless a line says "on the vehicle". `$S` is `/mydata/sentinel`.

## 1. What you need

- QNX SDP 8.0 (here in `~/qnx800`), CMake, Python 3, and for host tests OpenSSL 3.5.
- A target: the QNX quickstart QEMU image, or a Raspberry Pi 5.
- Optional model files (not in the repository), see [ai-models.md](ai-models.md).

## 2. Build

```bash
PREFIX=$HOME/openssl-3.5 qnx-reuse/openssl/build-host-openssl.sh   # once, for the laptop tools and tests (no sudo)
cmake -B build && cmake --build build -j && ctest --test-dir build --output-on-failure

source ~/qnx800/qnxsdp-env.sh
unset NAME                                    # WSL only
qnx-reuse/openssl/build-qnx-openssl-wsl.sh x86_64       # once
qnx-reuse/openssl/build-qnx-openssl-wsl.sh aarch64le    # once
original/workflows/build-qnx.sh x86_64                   # QEMU
original/workflows/build-qnx.sh aarch64le                # Raspberry Pi 5
ports/llama.cpp/build.sh x86_64               # llama-server; also aarch64le
```

## 3. Start a target

**QEMU** (first login and unpacking: [setup-qemu.md](setup-qemu.md)):

```bash
SQ_VM_NIC2=1 SQ_VM_RAM=8G qnx-reuse/vm/run-qemu.sh <image output dir> --ref
```

**Raspberry Pi 5:** write the card image as described in [pi-image.md](pi-image.md), connect the network (vehicle `10.0.0.2`, laptop `10.0.0.10`).

## 4. Deploy and first start

```bash
HOST_BUILD=$PWD/build original/workflows/deploy.sh aarch64le root@10.0.0.2
HOST_BUILD=$PWD/build original/workflows/deploy.sh x86_64 root@localhost -p 2222 -i <ssh key>   # QEMU; repeat after every VM boot
```

On the vehicle:

```bash
$S/scripts/start-vehicle.sh start
$S/scripts/start-vehicle.sh rebaseline        # after every authorised deploy: sign the new file baseline
$S/scripts/start-vehicle.sh status
$S/scripts/target-check.sh                    # table of on-target checks
```

The dashboard is at `http://<vehicle>:8088` (QEMU: `http://localhost:8088`).

QEMU delivers all traffic from `10.0.2.2`, which the default rules do not allow; see Variables in [scenarios.md](scenarios.md).

### With a language model

Single model: add `SQ_LLM_MODEL=<dir>/gemma-4-E2B_q4_0-it.gguf SQ_LLM_MEM=8192` to the start command. `SQ_NO_LLM=1` gives fixed-form text.

Event pipeline with model roles: `SQ_PIPELINE=1 SQ_MODELS_DIR=<dir>`. Put the model files and the embedder in that directory; their hashes must be listed in `etc/models.sha256`.

### Encrypted volume

Before the first start, so that no key is ever written in the clear:

```bash
printf '%s\n' "$PASSPHRASE" | ssh root@10.0.0.2 $S/scripts/start-vehicle.sh unlock
ssh root@10.0.0.2 $S/scripts/start-vehicle.sh start
ssh root@10.0.0.2 $S/scripts/start-vehicle.sh lock       # stops the services and locks
```

What is encrypted: the HSM keys, the event state (incidents, queue, notifications) and the audit log, on a 128 MB QNX6 volume in `secure.img` (`SQ_SECURE_MB` for another size). The volume key is derived from the passphrase with PBKDF2-SHA-512 and a random salt kept in `secure.salt`. File names are not encrypted.

- After a reboot the volume is locked, and `start` refuses to run until `unlock`, so nothing is written in the clear by mistake.
- Run `rebaseline` after the first unlock: a new volume means new keys, and an older baseline signature will not verify.
- The passphrase is not stored on the vehicle. Lose it and the keys and the audit log are gone.
- Keys created before encryption was switched on were written in the clear once and are not wiped from the disk: create new ones.

## 5. Settings

| Variable | Meaning | Default |
|---|---|---|
| `SQ_ROOT` | install directory | `/mydata/sentinel` |
| `SQ_LAPTOP`, `SQ_UPLINK` | operator laptop and telemetry receiver | `10.0.0.10`, `:7443` |
| `SQ_RULES`, `SQ_PF_CONF` | other rules or firewall file | `etc/` |
| `SQ_NO_LLM`, `SQ_LLM_MODEL`, `SQ_LLM_MEM` | single-model path | Gemma E2B, 4096 MB |
| `SQ_PIPELINE`, `SQ_MODELS_DIR` | event pipeline and model directory | off, `/mydata/models` |
| `SQ_WATCHER`, `SQ_ANALYST`, `SQ_SPECIALIST`, `SQ_EMBED` | model file per role | see [ai-models.md](ai-models.md) |
| `SQ_PAIR` | with the pipeline: unset = watcher + analyst, both loaded (default); `1` = watcher + specialist; `0` = all three, swapping | unset |
| `SQ_IDLE_UNLOAD_S`, `SQ_SWAP_GAP_S`, `SQ_MIN_FREE_MB`, `SQ_PIPELINE_S` | model manager and pipeline timing | 600, 300, 1500, 30 |
| `SQ_QUIET_HOURS` | hours (vehicle local time) in which a login is unusual | `0-5` |
| `SQ_ALLOWED_PEERS` | further addresses the vehicle may connect to (the operator laptop and telemetry receiver are included) | empty |
| `SQ_DASH_TLS` | `1`: the dashboard over HTTPS with a login; make the certificate and the password once with `start-vehicle.sh dashauth` (password on stdin), then `rebaseline`. Without the files the dashboard does not start | `0` |
| `SQ_DASH_USER`, `SQ_DASH_IP` | the dashboard's user name, and the address in its certificate | `operator`, `10.0.0.2` |
| `SQ_SENTINEL_UID`, `SQ_DETECT_UID`, `SQ_HSM_UID`, `SQ_GATE_UID`, `SQ_PFBAND_UID`, `SQ_INTCHECK_UID`, `SQ_MEMWATCH_UID`, `SQ_COLLECTOR_UID`, `SQ_OTA_UID`, `SQ_MODELD_UID` | the user of each service; `0` puts that service back to root (for finding out whether a problem comes from the change of user). `actd` and `logfeed` always run as root | 1104, 1105, 1112, 1113, 1111, 1102, 1106, 1108, 1107, 1109 |
| `SQ_DASH_LISTEN` | address the dashboard listens on; `127.0.0.1:8088` to reach it only through ssh | `0.0.0.0:8088` |
| `SQ_AUDIT_S` | pause between two rounds of the background work (the analyst's); `0` switches it off | 120 |
| `SQ_BASELINE_KEEP` | `1` keeps the anomaly samples across restarts, for a learning period of hours or days (up to 720 samples); checked on the Pi with `original/workflows/pi_keep_check.sh` | `0` |
| `SQ_DIGEST_S`, `SQ_POSTURE_S`, `SQ_AUTOJOBS` | digest and posture periods; `SQ_AUTOJOBS=0` stops scheduled jobs | 86400, 604800, 1 |
| `SQ_ADVISORIES` | advisory text supplied by the operator | `etc/advisories.txt` |
| `SQ_KEEP_DEBUG`, `SQ_DRY_PF` | keep the debug agent running; do not touch `pf` | off |

## 6. Daily operation (on the vehicle, as root)

```bash
$S/scripts/secctl.sh status                  # detector, models, last pipeline pass, gate
$S/scripts/secctl.sh events                  # the newest queued events
$S/scripts/secctl.sh jobs                    # what the models answered, and what was rejected
$S/scripts/secctl.sh ask "What should I look at first?"
$S/scripts/secctl.sh job digest
$S/scripts/secctl.sh list                    # requests waiting for you
$S/scripts/secctl.sh approve 3               # or: reject 3
$S/scripts/secctl.sh freeze                  # stop all automatic action
$S/scripts/secctl.sh enable-tier1            # leave dry run after you have reviewed it
$S/scripts/secctl.sh audit                   # verify the audit chain and its signature
```

**Start in dry run.** Tier 1 logs what it would do. Read those entries for some days before `enable-tier1`. Approved tier 2 actions can be undone by hand: a quarantined file is in `run/quarantine/`, a removed SSH key has a `.revoked.bak`, a ban expires by itself.

## 7. The dashboard

| Tab | Shows |
|---|---|
| Bus / IDS | accepted and dropped frames, incidents |
| pf bans | active bans and time left |
| Memory | watched processes and their caps |
| OTA A/B | slots, last bundle, history |
| HSM keys | keys, abilities, the quantum inventory |
| Advisor | the last explanation, its request and the gate's answer |
| AI pipeline | models, events, notifications, pending approvals, model jobs |

The panels at the top show health, the containment wall (every refusal) and the telemetry channel. The dashboard cannot change anything.

### What each tab looks like

Screenshots of the real dashboard on the Pi after the tests (2026-12-24: end to end, rehearsal with the model pipeline and the scan test; two models loaded; the pf bans picture is from 12-22, after failed logins from another machine). The health score of 85 is the image's mDNS daemon, which had come back (what restarted it is not confirmed) and is reported as an unexpected listener. The top panels are on every tab: **Health** (score and counts), the **Containment wall** (every refusal by the OS or the gate, here the AI-hijack demonstration) and **Crypto** (the telemetry link: the legacy run shows what a quantum computer could read, the hybrid run what it cannot).

| Tab | Picture | What it shows |
|---|---|---|
| Bus / IDS | [![Bus / IDS](images/dashboard-overview.png)](images/dashboard-overview.png) | verdict counters by reason (accepted, dropped, replay, timing, unsafe context), the signals with their last values, and the incidents with their MITRE ATT&CK for ICS technique |
| pf bans | [![pf bans](images/dashboard-pf-bans.png)](images/dashboard-pf-bans.png) | the addresses in the firewall's ban table, why, and the time left (here the failed-login ban of the scan) |
| Memory | [![Memory](images/dashboard-memory.png)](images/dashboard-memory.png) | the watched processes and their caps (one process per name: here `llama-server` is the small embedding server) |
| OTA A/B | [![OTA A/B](images/dashboard-ota.png)](images/dashboard-ota.png) | the two slots, the last bundle, and the history (a forged update rejected, a bad one rolled back) |
| HSM keys | [![HSM keys](images/dashboard-hsm-keys.png)](images/dashboard-hsm-keys.png) | the vault's keys, the ability each needs, how many operations and denials, and the post-quantum inventory |
| Advisor | [![Advisor](images/dashboard-advisor.png)](images/dashboard-advisor.png) | the model's explanation of the last incidents (local model, no cloud), its request and the gate's answer, and the diagnostic frames that try to inject instructions (data, not instructions) |
| AI pipeline | [![AI pipeline](images/dashboard-ai-pipeline.png)](images/dashboard-ai-pipeline.png) | the models and their state, the detector's numbered events, who did what from the models to the gate, approvals waiting for a person, and the checked model jobs |

The pictures are regenerated with `node original/workflows/dash_screenshots.js http://10.0.0.2:8088/ docs/images` (Windows, Edge, node 22+; with a user and a password file it answers the HTTPS login). With `SQ_REDACT="homewifi=HOME-WIFI,someuser=operator"` set, the script replaces those words (a Wi-Fi name, user names) in the page before each picture. For these pictures the laptop's own address was the ECU (the rules file was changed for that run), so frames from "10.0.0.10" are the simulated ECU and the attacker's frames, and the ban is a real failed-login ban of the laptop's Wi-Fi address.

### Opening it, and how it is protected

Open `http://10.0.0.2:8088` in a browser on the operator laptop (Pi, direct cable) or `http://localhost:8088` (VM). It is
there whenever the vehicle is started; the page refreshes by itself.

| Protection | What it means |
|---|---|
| Read-only | the server (`dashd`) accepts only GET and HEAD and contains no code that writes. Approving or freezing is done with `gatectl` on the vehicle, never from the page |
| Operator only | `pf` passes port 8088 from the operator laptop's address and drops it from everyone else |
| No privileges | runs as its own user (1103); it can read the state files and nothing more. Like every other service it has its own user ([architecture.md](architecture.md) section 4) |
| Hostile text is shown as text | log lines and frame contents are written with `textContent`, never as HTML; a `Content-Security-Policy` allows only the page's own files |
| Narrow file access | only plain lower-case names are accepted, so a request cannot leave the web or state folder |

**By default there is no login and no encryption.** Anyone who can send traffic *as the operator's address* sees it, and anyone on
the same wire can read it. That is acceptable on a direct cable. Two ways to do better:

* **HTTPS and a password.** Once: `printf '%s\n' "<password>" | $S/scripts/start-vehicle.sh dashauth` (makes a self-signed certificate
  for `SQ_DASH_IP`, and a salted hash of the password for `SQ_DASH_USER`), then `start-vehicle.sh rebaseline`, then start with
  `SQ_DASH_TLS=1`. Open `https://10.0.0.2:8088/`: the browser warns about the certificate (compare its fingerprint with
  `openssl x509 -in /mydata/sentinel/etc/dash.crt -noout -fingerprint -sha256`), then asks for the user and password; a session
  cookie keeps the login for 8 hours. The connection is TLS 1.3 with the hybrid post-quantum key exchange. Without the certificate and the
  password the dashboard refuses to start. Checked with `curl`, `openssl s_client` and a real Edge (`original/workflows/dash_browser_check.js`).
* **An ssh tunnel**, which encrypts and authenticates with your key:

```bash
# on the vehicle: start with SQ_DASH_LISTEN=127.0.0.1:8088
ssh -i keys/pi_ed25519 -N -L 8088:127.0.0.1:8088 root@<vehicle>      # then open http://localhost:8088
```

## 7a. Logging in (Raspberry Pi)

| From | ssh accepts |
|---|---|
| the direct cable (`10.0.0.x` to `10.0.0.2`) | a key, or a password for the ordinary accounts |
| anywhere else (Wi-Fi) | a key only |
| `root`, from anywhere | a key only |

Change the default passwords (`passwd` on the console) before anyone else can reach the cable.

## 8. When something is wrong

| Symptom | Look at | Usual cause |
|---|---|---|
| dashboard empty | `start-vehicle.sh status` | services not started; on QEMU the deploy is lost after a reboot |
| all frames dropped | incidents | the sender's address is not in the rules |
| bans do not block | `run/pf.log` | `pf` not enabled |
| "model hash mismatch" or "not in the pinned manifest" | `etc/models.sha256` | wrong or unlisted file: regenerate with `original/workflows/models-manifest.sh` |
| "analyst not loaded: needs N MB" | `run/modeld.log` | not enough free memory |
| no jobs appear | `run/pipeline.log`, `run/llama-watcher.log` | pipeline off, or the model is still loading |
| `gated` stays down | `run/gated.log` | invalid `gate-catalog.json` (intentional); or the folder `run/gate` is not owned by user 1113 (start-vehicle.sh sets it) |
| a service refuses to start as its user ("Operation not permitted") | its log, `run/secpol.log`, `SQ_<NAME>_UID=0` to compare | a rule missing in `config/secpol.policy`: an ability only counts when it is in the same statement as `nonroot` |
| unlock fails | message | wrong passphrase, or services already running |
| integrity alarm after a deploy | | run `rebaseline` |

## 9. Stop

`$S/scripts/start-vehicle.sh stop` (or `lock` with the encrypted volume).
