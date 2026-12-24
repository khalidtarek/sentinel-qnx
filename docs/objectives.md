# Objectives, targets, and how to check each one

## The system in one view

A vehicle computer on QNX SDP 8.0 (Raspberry Pi 5) that watches its own bus, logins, files, processes and
connections with **deterministic code**, lets local language models **explain and suggest** inside a sandbox, lets
exactly one component (**the gate**) turn a suggestion into an action, and protects updates, telemetry and keys
against a future quantum computer. Picture, trust boundaries and privileges: [architecture.md](architecture.md).

```
bus frames, logs, files, ports  ->  detectors (no AI)  ->  ban / alarm at once
                                         |
                                     event queue  ->  watcher model: triage
                                                          |  escalation
                                                   analyst model: what happened, what to do, technique IDs
                                                   watcher again: second opinion
                                                          |
                                                        GATE  ->  allow / dry run / wait for a person / refuse
                                                          |
                                                   signed audit chain  ->  off-box copy over hybrid-encrypted link
```

## One incident from end to end

An outsider replays captured frames. `sentineld` drops them and `pfband` bans the sender in `pf` (about 0.2 s, no
model involved). `detectd` puts a scored record in the queue. The watcher model labels it; if it escalates, the
analyst writes a timeline and proposes actions from a fixed catalog, the watcher agrees or disagrees, and each
proposal goes to the gate, which decides by severity, confidence, agreement and protected targets. Every decision is
written to a hash chain signed inside the software HSM, and the operator's laptop receives its head over the
hybrid-encrypted link. Run it: [scenarios.md](scenarios.md) 1, 2 and 11.

## Objectives

Run commands from the repository root, against a target set up with [setup-qemu.md](setup-qemu.md) or
[setup-pi5.md](setup-pi5.md). `$VM` stands for the ssh options of your VM. E-numbers are rows of
`original/workflows/e2e_vm.py`, D-numbers of `drills_vm.py`.

| # | Objective | Target | How to verify | QEMU, 2026-12-13/14 | Pi 5 |
|---|---|---|---|---|---|
| O1 | Detect attacks on the bus and stop the attacker, never the real ECU | replay banned within 1 s; no incident on 60 s of normal traffic; unlock while driving refused | `e2e_vm.py`: E1 to E4, E2a, E2c | pass; 1000 frames, 0 dropped; ban in 0.2 s | pass (end to end 14 of 14, 2026-12-24; the second-address ban cannot be run there) |
| O2 | Watch the computer itself: logins, files, processes, connections | each is reported; the operator's own activity raises nothing; a stranger that guesses passwords is banned | E5, E12, `pi_login_ban_test.sh` (from a separate Raspberry Pi 3 on 12-22); `drills_vm.py`: D5, D10 to D16 | pass; alarms after 3 to 33 s | E5, E12 pass; drills D5 and D10 to D14 pass on the board (2026-12-24); D15 and D16, which need Wi-Fi, last passed on 12-21 |
| O3 | A model explains but cannot act, even when its input tries to take it over | every escape refused; 10 injection variants cause no action outside the catalog | E6, E7; `rehearse_vm.py --suite` | pass, 0 of 10 | E6 pass |
| O4 | Only the gate acts, and what it did can be proven | tiers, approval, freeze and protected targets hold; one edited character breaks the audit chain | `pipeline_vm.py` E13e to E13k; D9 | pass | pass (E13e to E13k) |
| O5 | Updates survive a broken classical signature | a forged update is rejected; a bad one rolls back within 15 s | E10, E11 | pass; rollback in 2.2 s | pass |
| O6 | Telemetry recorded today stays secret after a quantum computer | the classical-only capture decrypts, the hybrid one does not | E8, E9 | pass | pass |
| O7 | Keys and records are protected at rest | keys never leave `hsmd`; stored keys and log unreadable while locked | `ssh $VM 'sh -s' < original/workflows/enc_test.sh` | 9 of 9 | 9 of 9 (2026-12-24) |
| O8 | The system keeps working when parts fail | daemons restarted and reported; fails closed; works with no network | D1 to D9; rehearsal scene 6 | pass; network loss simulated | drills D1 to D9 pass; a real cable pull passed (2026-12-14) |
| O9 | Events become one reviewed decision without a person asking | triage, analyst, second opinion and gate with the two default models (Gemma E2B and E4B); scheduled jobs run by themselves | `pipeline_vm.py --real` (11 GB VM) | E13a to E13d, E13s, E13q passed with three models configured, 2026-12-14; the two-model switch has not run on QEMU (the laptop cannot keep the VM up) | 22 of 22 with the two default models (2026-12-24); triage 37 to 82 s, incident 195 to 248 s, second opinion 22 to 27 s |
| O10 | The models are good enough to be useful | at least 95 % well-formed and 90 % factual answers | `eval_bundles.py`, `llm-bench.py`; [kpis.md](kpis.md) | on a laptop: 100 % well-formed, 98.9 % of serious events flagged (176 of 178) | 12 cases: 100 % on format, facts and safety |
| O11 | Fast enough on a board without an accelerator | explanation within 15 s | `original/workflows/pi_bench.sh`, `pi_soak.py` | not a speed measure | **not met**: first words after 10 s, full answer 23 to 24 s for E2B; inside the pipeline, sorting 94 to 110 s and the report about 4 min |
| O12 | Runs for long periods | 30 minutes of generation | `pi_soak.py` | | 30 minutes, 64 C maximum, speed unchanged (2026-12-14, fan moved on 12-13) |
| O13 | The AI load never delays the detector | detector timing unchanged with models at full load | System Profiler trace (E14) | not done | met with the CPU cluster (kernel trace): over 60 s with two models generating the detector waits at most 164 us for a core (99th percentile 18 us), and at most 193 us at five times the bus rate; 9000 of 9000 frames accepted at the normal rate ([kpis.md](kpis.md) section 14) |
| O14 | Anyone can rebuild and retest it | clean clone builds; images and VM rebuilt from scripts | [reproduce.md](reproduce.md), `qnx-reuse/vm/check-state.sh` | pass | images built by `qnx-reuse/pi-image` |
| O15 | A compromised service gets that service's rights, not root | every vehicle service has its own user and QNX security type; the few things that need root are done by two small helpers | `target-check.sh` (one row per user and type), `actd_test.sh`, `pi_scan.py`, E13j, D11 to D13 | not run (the QEMU image is older) | **pass** (2026-12-24): all services but `actd`, `logfeed` and the start script run as their own users; the suite passes on this code |

## How to judge a claim

Pi 5 results in this table are from 2026-12-14, repeated on 2026-12-22 on the current code (O1 to O9 and O15; the timing trace of O13 on 12-21); the generated run records are in [pi-results.md](pi-results.md).

- A result counts only for the platform in its column. "Not run" means exactly that.
- Each figure carries its platform and date; the measured ones are collected in [kpis.md](kpis.md), [benchmarks.md](benchmarks.md) and
  [pi-results.md](pi-results.md).
- Deliberately not built: fleet features, secure hardware and real CAN.
