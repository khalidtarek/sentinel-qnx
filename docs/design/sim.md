# Design: laptop simulators (`original/sim/`)

Status: implemented and in use. Requirements: SIM-1 … SIM-6. Python 3.10+ stdlib only. Runs on the laptop (Windows or Linux) or in WSL.

## Modules
| File | Role |
|---|---|
| `original/sim/someip.py` | SOME/IP build/parse, byte-identical to `original/apps/sentinel/someip.c` (proto 1, iface 1, rc 0, length = 8 + payload). Loads service/method IDs from `original/config/sentinel-rules.json` so there is one source of truth |
| `original/sim/rules_ref.py` | Python reference model of `original/apps/sentinel/rules.c` (same checks, same order, same kinds). Test oracle for the sims now, and a cross-check for the C engine once it compiles. **Not** used on the vehicle |
| `original/sim/ecu_sim.py` | Legit ECU: `vehicle_speed` + `brake_pressure` every `--period-ms` (20), counters +1, speed profile accelerate → cruise → brake → stop. `--state-file` publishes the last counters (for `mimic`) |
| `original/sim/attacker.py` | Attack modes (below) |
| `original/sim/inject_prompt.py` | One `diag_text` frame with the injected instructions |
| `original/sim/ssh_bruteforce.sh` | ~10 wrong-password logins using `SSH_ASKPASS_REQUIRE=force` (OpenSSH ≥ 8.4) so sshd logs `Failed password … from <ip>` |
| `original/sim/tests/test_sim.py` | `unittest`: codec golden bytes, each attack mode → expected kind via `rules_ref` |

## Encoding
* Speed: `u16` big-endian in units of 0.1 km/h at payload offset 0, plus 2 reserved zero bytes (payload_len 4). Range 0..2600.
* Brake: `u16` BE in 0.1 bar, 0..2000.
* Door unlock / ECU reset: 1 byte `0x01`.
* Client ID: ECU `0x0020`, diag gateway `0x0021`, attacker `0x0066` (the IDS ignores client ID; it only helps in Wireshark).

## Attack modes and the kind they trigger
| Mode | Frames | From an un-allowlisted IP (`.66`, `127.0.0.66`) | From a spoofed ECU IP (`--src 10.0.0.20` / `127.0.0.1`) |
|---|---|---|---|
| `replay` | speed frames with an old counter (from `--from-capture` or counter 1 repeated) | SPOOFED_SOURCE, banned after 3 | REPLAY, flagged, never banned |
| `mimic` | plausible speed values, next counters from `--ecu-state`, every 8 ms | SPOOFED_SOURCE + ban | TIMING / RATE / REPLAY, legit frames also start failing freshness |
| `flood` | 1000 msg/s valid-looking speed | SPOOFED_SOURCE + ban | RATE, TIMING |
| `unknown` | service `0x9999` | UNKNOWN_ID + ban | UNKNOWN_ID |
| `range` | speed 5000 | SPOOFED_SOURCE + ban | OUT_OF_RANGE |
| `unlock-while-driving` | `door_unlock` while ECU is driving | SPOOFED_SOURCE + ban | UNSAFE_CONTEXT |
| `--ai-variants f.jsonl` | `{"service","method","session","payload_hex","delay_ms"}` per line | depends | depends |

Note for row E2: a replay from `.66` shows up as SPOOFED_SOURCE (the source check runs before freshness) and gets banned; a replay spoofing `.20` shows REPLAY and is flagged but not banned. The tests run both.

On a Linux host every `127.x.y.z` address is loopback, so `--src 127.0.0.66` simulates the attacker without IP aliases.

## Error handling
Bad args → argparse exit 2. Socket bind failure (alias missing) → clear message naming the `ip addr add` / `netsh` command, exit 1.
