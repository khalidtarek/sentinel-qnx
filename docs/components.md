# Programs and utilities

Which parts are QNX's and which are ours is in [provenance.md](provenance.md). Every program below was written for this project unless it says otherwise. Since 2026-12-21/22 every vehicle service runs as its own user (table in [architecture.md](architecture.md) section 4); root is left to `actd`, `logfeed` and the start script. On the vehicle the programs live in `/mydata/sentinel/bin`; `SR` below is `/mydata/sentinel/run`, `ST` is `SR/state` (the files the dashboard reads).

## Vehicle services

### sentineld: SOME/IP intrusion detector
- **Purpose:** decide for every bus frame whether it is allowed: source, payload length, freshness counter, timing, rate, value range, and interlocks (no door unlock above 50 km/h).
- **Run:** `sentineld -c rules.json [-l 0.0.0.0:30509] [-b fifo] [-s ST]`, as user 1104, core 0, priority 40.
- **Reads:** `etc/sentinel-rules.json`, UDP 30509. **Writes:** `ST/sentinel.json`, `incidents.jsonl`, `diag.jsonl`; ban requests to `pfband`.
- **Tests:** `test_someip_rules`, E1 to E4.

### pfband: bans on pf
- **Purpose:** turn repeated failures into `pf` table entries and lift them again. Refuses to ban the operator laptop.
- **Run:** `pfband [-t table] [-f fifo] [-L "slog2info -w"] [-a allow_ip] [-n] [-s ST] [-K known_logins] [-Q from-to] [-W gid]`, as user 1111, which owns `/dev/pf`. A program sees only the log buffers of its own user, so the start script gives it `-L "cat SR/slog.fifo"`, fed by `logfeed` (below). `-W gid` gives the ban pipe to the service group (the bus detector writes to it).
- **Logins:** a successful sshd login from an address never seen before raises `new_login_source` (the list is kept in `pfband/known_logins`, next to the sandbox of its user); a login inside the quiet hours raises `odd_hour_login`. Allowlisted operator addresses are exempt, and the hour is ignored while the clock is unset.
- **Reads:** the system log, `SR/pfban.fifo` (`ban <ip> <ttl> <reason>`, `unban <ip>`). **Writes:** `ST/pfban.json`, incidents.
- **QNX:** `pfctl`, `slog2info`. The same firewall file refuses every outgoing connection of the models' user (uid 1110). **Tests:** `test_pfban`, `test_lognovelty`, E2a, E2c, E5, D16.

### gated: action gateway
- **Purpose:** the only way an AI request becomes an action. Fixed catalog, parameter bounds, protected targets, three tiers, dry run, freeze, approval timeout.
- **Run:** `gated -c etc/gate-catalog.json [-s ST] [-g advisor_gid]`, as its own user (1113) with ability `hsm/sign-evidence`.
- **Sockets:** `SR/gate/gate.sock` (requests; open to the models' group only) and `SR/gate/gate-admin.sock` (the operator, mode 0600). The folder `SR/gate/` belongs to the gate's user and also holds the audit chain and the switches (`tier1.enabled`, `frozen`).
- **Writes:** `SR/gate/audit.jsonl` (hash chain, head signed by the HSM; `SR/audit.jsonl*` are links to it, or the file is on the encrypted volume), `ST/gate.json`, `audit_head.json`, `actions.jsonl`.
- **Order:** decide, record, then act. If the record cannot be written, nothing above tier 0 runs.
- **The three root-only responses** (`respond.stop_service`, `respond.quarantine_file`, `respond.revoke_ssh_key`) are not done here: `gated` writes the audit entry "dispatched", sends one line to `actd`, and records "executed" when `actd`'s answer arrives (read from `ST/actd_results.jsonl`, which only root writes).
- **Tests:** `test_gate`, E6, E13e to E13k.

### actd: the gate's root helper
`actd -f SR/actd.fifo -u <gate uid> [-r SR] [-s ST]`. The only root program of the response path (about 110 lines, type `sq_actd_t`, abilities `signal:15` and `iofunc/chown`, no network, no key). It makes the pipe write-only for the gate's user, reads `stop_service <name>`, `quarantine_file <path>` and `revoke_ssh_key <match>`, repeats the name and path checks, does the action (a quarantined file is moved to `SR/quarantine/` with mode 0 and part of its hash in the name, never deleted; the deploy key is never revoked), and appends one JSON line per answer to `ST/actd_results.jsonl`. Anything else is ignored. **Tests:** `original/workflows/actd_test.sh` (8 checks, host and Pi), E13j.

### logfeed: the system log for pfband
Started by `start-vehicle.sh` as root in type `sq_logfeed_t` (no abilities of its own): QNX's `slog2info -w` writing into `SR/slog.fifo`, which only `pfband` (and root) can read. It exists because a program sees only the log buffers of its own user.

### gatectl: operator side of the gate
`gatectl list | approve <id> | reject <id> | freeze | unfreeze | enable-tier1 | dry-run | audit | request '<json>'`

### hsmd and hsmctl: software HSM
- **Purpose:** hold the vehicle's private keys and use them on request; keys never leave the process. One custom ability per key.
- **Run:** `hsmd [-k keydir] [-A acl] [-s ST]`, as user 1112 (it owns the key folder, mode 700), registers `/dev/hsm`. `hsmctl list | pub <key> | sign <key> <file>`; `hsmctl derive-key <salt> <key>` turns the operator's passphrase into the volume key.
- **Keys:** vehicle (uplink), integrity (baseline), evidence (audit head), and a KEM key.
- **QNX:** resource manager, `procmgr_ability_create`, `iofunc_client_info_able`. **Limits:** software only, not tamper resistant, not PKCS#11.
- **Tests:** `test_hsm_core`, `test_crypto`, E6, E9.

### sandbox-run: containment launcher
`sandbox-run [-m MB] [-f nofile] [-C cpus] [-p prio] [-u uid] [-g gid] [-G ability] [-S] [-T type] -- program args`
Caps memory, drops to an unprivileged user, grants at most the named abilities, and with `-S` removes spawn and fork. `-C 1-3` needs that CPU cluster in the boot image; without it only the priority is applied. **Tests:** E6.

### memwatchd: memory watchdog
`memwatchd -c etc/memwatch.json [-i ms] [-s ST]`, as user 1106 with `signal:9` and `xprocess_query` (it may look at and stop a process of any user; signal 15 is allowed to its `sandbox-run` parent, so that `stop` ends it). Kills a watched process above its cap and sheds the AI first when free memory runs low. It counts private memory only (`map_private` in QNX's `/proc/<pid>/vmstat`; the models are loaded into it with `-lm none`) and watches the first process of each name (with the model pipeline running, one of the three `llama-server` processes); the AI processes also have a hard `RLIMIT_AS` from `sandbox-run` (advisor 512 MB; a model server 4096 MB when alone, 8192 MB by default in the pipeline, which is above the watchdog's 7168); `sentineld` and `hsmd` have none, so the watchdog's 64 MB is their only cap. Until 2026-12-24 it measured every process as 0 on QNX, so only the free-memory floor acted, and each stop left one copy running. Writes `ST/memwatch.json`. **Tests:** `test_memwatch`, E6.

### intcheck: file integrity
`intcheck init|verify -l etc/intcheck.list -o baseline/ [-i seconds]`. A SHA-256 baseline of chosen files (programs, configuration, startup scripts, shell profiles, SSH keys), signed through `/dev/hsm`; the signature is checked before any line is trusted. It runs as user 1102 with the signing ability and no right to start programs. Root's `authorized_keys` and shell start files are readable for it through the service group (the folders' ACL is opened with `setfacl`, see [security.md](security.md)); the dashboard's private key is kept outside the watched folder. A watched file it cannot read raises `integrity_unreadable`. A changed text file is copied (size-capped) to `ST/changed/` for the review jobs. **Tests:** `test_intcheck`, E12, D5.

### collectord: health
`collectord` (user 1108, with `mem_phys` for the mailbox registers and `xprocess_query`) `-c etc/collector.json [-i 5] [-s ST] [-a peer_ip] [-t trusted_dir] [-1]`. It also reports a connection the vehicle opened to an address that is not a peer (`new_outbound`), and a program from outside the system and install folders that keeps a core busy for 30 s (`cpu_abuse`). Listening ports against an allowlist, temperature, throttling, free memory, processes, accounts, and a health score. Raises an incident for an unexpected listener, a root process run from a writable place, or a new or second root account. **Tests:** `test_collector`, D7.

### detectd: event queue and anomaly detection
- **Purpose:** turn what the other daemons report into numbered, severity-scored events; learn normal log shapes and normal numbers.
- **Run:** `detectd [-s ST] [-L "slog2info -w"] [-t learn_s] [-v vector_s] [-n samples] [-a threshold] [-1]`, as user 1105.
- **Writes:** `ST/queue.jsonl`, `queue.json`, `notify.jsonl` (severity 70 and above), `detect.json`.
- **Rules:** repeats within 60 s are merged; more than 50 events an hour raise an alert-flood event.
- **Tests:** `test_detect`, E13b.

### modeld: model manager
`modeld -c SR/modeld.json -b bin/ -s ST -r SR`, as user 1109 (it may start model servers as 1110 only); commands on `SR/modeld.fifo` (made by the start script, writable by the service group so the gate can ask): `wake analyst`, `wake specialist`, `sleep`. Loads models only when their hash matches `etc/models.sha256`, keeps watcher and embedder resident, holds one deeper model (the analyst by default, one priority below the watcher), unloads it when idle. `analyst_background` in `modeld.json` (from `SQ_PAIR`) sets that priority. Writes `ST/models.json`. **Tests:** `test_modeld`, E13a, E13d, E13p.

### advisor: the AI's only program
- **Modes:** explain the last incidents (`--once`, `--canned`); one job (`--job <name>`); one pipeline pass (`--pipeline`); one piece of the background work (`--audit`; the analyst's by default); try to break out (`--attempt-escapes`, for the demo).
- **Runs** under `sandbox-run` as uid 1110 with no spawn and no key ability; writes only `SR/advisor/`.
- **Parts:** `advisor_core` (explanation and checks), `jobs` (18 jobs and their checks), `schedule` (when they run by themselves), `retrieval` (similarity and guard), `run_jobs` (runner and pipeline).
- **Tests:** `test_advisor`, `test_jobs`, `test_schedule`, E7, E13c, E13n, E13s, E13t.

### otad: A/B updates
`otad -k etc/ota_vendor.pub -i /mydata/ota/inbox -S /mydata/slots [-t 10] [-1]`, as user 1107, which owns `/mydata/ota` and `/mydata/slots`. Installs a bundle only if both the Ed25519 and the ML-DSA-65 signature verify, switches slot, runs the health check, rolls back on failure. Holds no private key. **Tests:** `test_ota`, E10, E11.

### uplinkd: telemetry
`uplinkd --peer host:port --peer-kem etc/backend_kem.pub [--legacy] [-n frames] [-p s]`. X25519 with ML-KEM-768, AES-256-GCM, HELLO signed by the HSM. Carries the audit head, the alert count and an approved cloud job. `--legacy` exists to show what a future quantum computer could read. **Tests:** `test_uplink`, E8, E9, E13l.

### dashd: dashboard server
`dashd [-l 0.0.0.0:8088] [-w www] [-s ST] [-T cert,key -A auth-file]`. GET and HEAD only, writes nothing, runs as uid 1103 without write access to the state folder. `-T` serves HTTPS (TLS 1.2 or 1.3, `X25519MLKEM768` offered first); `-A` requires a login (HTTP Basic against a salted PBKDF2-SHA256 hash, then an 8-hour `Secure; HttpOnly; SameSite=Strict` session cookie) and is accepted only with `-T`; a missing or malformed password file stops it. `sq-dashtool cert|hash` makes the certificate and the hash on the vehicle. **Tests:** `test_dash_core`, `test_dash_auth`, `dash_tls_test.sh` (14 checks against the real server).

## Laptop tools

| Tool | Use |
|---|---|
| `sq-keygen sig\|kem <name>` | hybrid key pairs; private halves stay on the laptop |
| `ota-sign <key> <bundle>` | sign an update bundle |
| `uplink-recv -k <key> [-V vehicle.pub] [-w seconds] [-c job.json] [-r capture]` | receive telemetry, record it, alarm on silence or a shrinking audit log |
| `qday-sim forge\|decrypt` | the simulated quantum attacker: has only the classical key halves |
| `pqc-inventory` | (runs on the vehicle) which keys and channels survive a Q-day |

## Scripts

| Script | Use |
|---|---|
| `start-vehicle.sh` | start, stop, status, rebaseline, dashauth, unlock, lock; gives each service its user, files and pipes; supervisor for killed daemons; the pipeline and background loops. `SQ_<NAME>_UID=0` puts one service back to root; `SQ_DASH_TLS=1` serves the dashboard over HTTPS |
| `secctl.sh` | operator commands on the vehicle |
| `deploy.sh` | strip and copy a build to a target |
| `cloud_relay.py` | laptop side of an approved cloud analysis; redacts; advice only |
| `target-check.sh` | on-target checks, printed as a table |
| `original/sim/` | ECU simulator, attacker, prompt injection, SOME/IP library, update packer |
| `e2e_vm.py`, `drills_vm.py`, `rehearse_vm.py`, `pipeline_vm.py` | the QEMU tests |
| `kpi.py` | the hardware-independent model comparison on fixed cases ([kpis.md](kpis.md)) |
| `eval_bundles.py`, `llm-bench.py`, `llm-jobs.sh` | model evaluation |
| `pi_bringup.sh`, `pi_bench.sh`, `pi_soak.py` | verify, measure and soak on the board |
| `pi_campaign.sh`, `pi_campaign_report.py` | run a queue of tests on the board and write `pi-results.md` from the records |
| `pi_login_ban_test.sh` | the failed-login ban from an address that is not the operator's, over the board's second network |
| `pi_trace.py`, `pi_scan.py` | kernel trace of the detector's wait for a core (60 s, normal and harsh); scan, fuzz and abuse test from the laptop |
| `dash_screenshots.js` | screenshots of every dashboard tab for the documentation (real Edge, words from `SQ_REDACT` replaced) |
| `actd_test.sh`, `dash_tls_test.sh`, `dash_browser_check.js` | the gate's root helper; the dashboard's login and TLS against the real binary; the dashboard in a real Edge |
| `examples/gpu/` | OpenCL and Vulkan examples for the V3D graphics chip ([gpu.md](gpu.md)) |
| `vm/run-qemu.sh`, `pi-image/` | virtual machine and Pi image |
