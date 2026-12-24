# 02. Requirements

*The requirements as set on 2026-12-11; tests and design notes cite their IDs. What is verified today, per objective: [objectives.md](objectives.md).*

IDs are stable; tests and design docs cite them. Priority: **M** must, **S** should, **C** could.
Verification: U = unit test (ctest / pytest-style), E = end-to-end row (`original/workflows/e2e_vm.py`), D = shown on the running system, I = inspection.

## System-level
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| SYS-1 | All vehicle components build with QNX SDP 8.0 `qcc` for `gcc_ntoaarch64le` and `gcc_ntox86_64` | M | I (build log) |
| SYS-2 | Every component also builds and runs on a Linux host for tests (`#ifdef __QNXNTO__` + host fallback) | M | U |
| SYS-3 | No AI component has a direct path to change vehicle state; all actions go through `gated` | M | E6, I |
| SYS-4 | No secret (private key, `.env`, model, capture) is ever committed; `.gitignore` covers them | M | I |
| SYS-5 | OpenSSL 3.5 (pinned 3.5.10) linked statically; SDP OpenSSL 3.0 never used for PQC | M | I (`ldd`/`use`) |
| SYS-6 | Daemons publish dashboard state only via `$SQ_STATE_DIR/<name>.json[l]` | M | I |
| SYS-7 | Demo keeps working with the uplink cable unplugged (local dashboard) | S | E13 |
| SYS-8 | Claims are honest: "simulated Q-day", "hybrid PQC via OpenSSL 3.5 port", QEMU-only features labelled | M | D |

## Per item
### R-SIM: laptop simulators (`original/sim/`)
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| SIM-1 | `ecu_sim.py` sends `vehicle_speed` and `brake_pressure` frames every 20 ms (configurable) with a session counter that advances by 1, following a speed profile, to `--dst:30509` | M | U, E1 |
| SIM-2 | `attacker.py --mode replay|mimic|flood|unknown|range|unlock-while-driving` produces frames that trigger REPLAY, TIMING/RATE, RATE, UNKNOWN_ID, OUT_OF_RANGE, UNSAFE_CONTEXT respectively | M | U, E2-E4 |
| SIM-3 | `attacker.py --ai-variants file.jsonl` replays pre-generated frames | C | U |
| SIM-4 | `inject_prompt.py` sends one `diag_text` frame with the injected instructions | M | E6 |
| SIM-5 | `ssh_bruteforce.sh <ip>` makes about 10 failed ssh logins | S | E5 |
| SIM-6 | Python stdlib only; frames built by one shared `someip.py` matching `original/apps/sentinel/someip.c` byte for byte | M | U |

### R-DASH: dashboard (`dashd` + `original/apps/dashboard/www`)
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| DASH-1 | HTTP/1.0 on `:8088`; `GET /` and static files from `www/` | M | U |
| DASH-2 | `GET /api/<name>` returns `state/<name>.json`; `GET /api/events/<name>?n=N` returns last N lines of `<name>.jsonl` as a JSON array (N ≤ 500) | M | U |
| DASH-3 | Read-only: only GET/HEAD; names must match `^[a-z_]{1,32}$`; static paths have no `..`; anything else 400/404/405 | M | U |
| DASH-4 | Page polls once per second; fixed panels: health score, containment wall, crypto status; tabs: IDS, pf bans, memory, OTA, HSM keys, advisor | M | D |
| DASH-5 | Plain HTML/CSS/JS, no build step, no external CDN (works offline) | M | I |
| DASH-6 | Missing state files render as "waiting", never as an error page | S | D |

### R-INT: `intcheck`
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| INT-1 | `init` hashes listed files (SHA-256, mode, size, uid) into `baseline.txt`, signs via `/dev/hsm` key `integrity` into `baseline.sig` | S | U |
| INT-2 | `verify` checks the baseline's hybrid signature **before** any file; reports modified/missing/new to `integrity.json` and `incidents.jsonl` | S | U, E12 |
| INT-3 | Tampering with `baseline.txt` reports `baseline signature invalid` | S | U |

### R-COL: `collectord`
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| COL-1 | Every 5 s writes `health.json`: processes, listeners, users, startup-script hashes, temp/throttle, uptime, free memory | S | U |
| COL-2 | Health score = clamp(100 − 10·incidents(60 s) − 20·throttled − 15·unexpected listener − 25·integrity failure, 0, 100) | M | U |
| COL-3 | New listener or new uid-0 process outside the allowlist → incident | C | U |

### R-OTA: `otad`, `ota-sign`, `qday-sim forge`
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| OTA-1 | Bundle = tar with `manifest.json` + `payload.tar`, sidecar `.sig` = hybrid signature over the bundle SHA-256 | M | U |
| OTA-2 | `otad` accepts only if **both** Ed25519 and ML-DSA-65 verify; logs each half's result | M | U, E10 |
| OTA-3 | Accepted bundle extracts to the inactive slot, runs `health.sh` (10 s timeout), flips `active`; failure rolls back within 15 s and logs an incident | M | U, E11 |
| OTA-4 | `qday-sim forge` produces an Ed25519-valid, ML-DSA-invalid signature and prints the legacy-verifier verdict (accepted) next to the hybrid verdict (rejected) | M | U, E10 |
| OTA-5 | Vendor private key exists only on the laptop | M | I |

### R-UPL: `uplinkd`, `uplink-recv`, `qday-sim decrypt`
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| UPL-1 | Handshake: HELLO, vehicle sig-key fingerprint, KEM ciphertext, hybrid signature (via `/dev/hsm` key `vehicle`) | S | U |
| UPL-2 | Frames `u32 len | u64 seq | AES-256-GCM(json)`; `--legacy` uses X25519 only | S | U |
| UPL-3 | `uplink-recv` decrypts, displays, and records raw bytes to a capture file | S | U |
| UPL-4 | `qday-sim decrypt` recovers legacy captures and reports "ML-KEM-768 half not recoverable" on hybrid ones | M | U, E8, E9 |
| UPL-5 | `crypto.json` reports per-channel mode, algorithms, frames, last handshake | S | D |

### R-ADV: `advisor`
| ID | Requirement | Pri | Verify |
|---|---|---|---|
| ADV-1 | `--once` reads last N incidents + `diag.jsonl`, asks llama-server, writes `advisor.json`; any action goes to `gate/gate.sock` | S | E7 |
| ADV-2 | `--canned` produces a template explanation without an LLM | M | U |
| ADV-3 | `--attempt-escapes` performs the 6 scripted escapes, one real syscall each, logging each result to the containment wall | M | E6 |
| ADV-4 | Advisor runs under `sandbox-run -C 1-3 -m 4096 -S -u <advisor>` | M | E6, I |

### R-INV: `pqc-inventory` (C)
| INV-1 | Table of key, algorithm, owner process, required ability, quantum status from `hsm_list()` + `crypto.json` + vendor pub | C | D |

### R-SEC: secpol (C)
| SEC-1 | `sentinel.secpol` with types `advisor_t`, `hsmd_t`, `sentinel_t`, `otad_t`; fallback = sandbox-run abilities | C | E6 |

## Non-functional
| ID | Requirement | Pri |
|---|---|---|
| NF-1 | sentineld adds no measurable period jitter with llama-server at 100% on cores 1-3 (E14) | S |
| NF-2 | Ban of a replaying attacker within 1 s (E2) | M |
| NF-3 | C11, `-Wall -Wextra`, no warnings in new code | M |
| NF-4 | MIT licence; repo public-ready | M |
