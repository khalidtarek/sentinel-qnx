# Architecture

The components one by one: [components.md](components.md). What is QNX's and what is ours: [provenance.md](provenance.md). The AI: [ai-models.md](ai-models.md).

![Sentinel-QNX system architecture](images/architecture.svg)

*Overall view (also as [PNG](images/architecture.png)). Green: deterministic detection. Purple: the local AI. Orange: action through the gate. Red: keys and post-quantum crypto. Yellow: the only root programs besides the start script.*

## 1. The idea

Two attackers are assumed: AI-driven attacks today and a quantum computer later. Three rules shape the design:

1. **Deterministic code enforces.** No model decides whether a frame passes or an address is blocked.
2. **The AI is untrusted.** It reads events and can only ask a gate.
3. **Every signature and key exchange is hybrid**, so it holds if either the classical or the post-quantum algorithm holds.

## 2. Picture

```
          SOME/IP over UDP                                  operator laptop
   ECUs ───────────────▶ sentineld ──ban──▶ pfband ──▶ pf   ┌──────────────┐
   attacker                 │                 ▲             │ browser      │◀── dashd (read only)
                            ▼                 │             │ uplink-recv  │◀── uplinkd (hybrid KEM)
   system log ─────▶ incidents, containment ◀─┼── intcheck, collectord, otad, memwatchd
                            │                 │             │ ota-sign     │──▶ OTA inbox
                            ▼                 │             └──────────────┘
                         detectd ──▶ event queue ◀──────── audit_concern ────────┐
                                       │                                         │
   modeld ──▶ model servers ◀── advisor (sandboxed)          advisor --audit (sandboxed, background)
       watcher E2B: triage, second opinion                       analyst E4B, when idle: second look, queued jobs
       analyst E4B: incident, actions, techniques
                                       │
                                       ▼
                                     gated ──▶ actions: block (via pfband), wake a model
                                       ├──▶ actd (root, tiny): stop a service, quarantine a file, revoke an ssh key
                                       └──▶ audit chain, head signed by ──▶ hsmd (/dev/hsm)
```

## 3. Trust boundaries

| Boundary | Untrusted side | What protects the other side |
|---|---|---|
| Vehicle bus to detector | any frame | strict parser; allow-list rules; no allocation from frame contents |
| Outside text to model | log lines, names, payload text | redaction, delimiting, embedding guard |
| Model to system | every answer and request | schema and evidence checks, `gated` catalog, protected targets, tiers |
| AI process to system | the process itself | unprivileged uid, no spawn or fork, memory cap, no key ability, own output directory |
| Services to keys | any process | keys stay in `hsmd`; one custom ability per key |
| Services to root | a compromised daemon | every service has its own user and type; the three actions that need root go through `actd`, whose pipe only the gate's user can write |
| Vehicle to network | the network | default-deny `pf` ([security.md](security.md)); hybrid KEM and AEAD for telemetry; two signatures for updates |
| Vehicle records to tampering | a later editor | hash-chained audit, signed head, copy of length and head sent off the vehicle |

## 4. Processes and privileges

| Process | User | Ability beyond the default (all in its own security type) | Placement |
|---|---|---|---|
| `sentineld` | 1104 (group 1100) | `network/reuseport` | core 0, priority 40 |
| `detectd` | 1105 | | |
| `uplinkd` | 1101 | `hsm/sign-uplink` | |
| `dashd` | 1103 | no write access to the state folder | |
| `hsmd` (the vault) | 1112 | owns the key folder (mode 700); the callers' `hsm/*` abilities are checked per request | |
| `gated` (the gate) | 1113 | `hsm/sign-evidence`; owns `run/gate/` (sockets, audit chain) | |
| `pfband` | 1111 | `network/admin` (drives `pf`); owns `/dev/pf` | |
| `intcheck` | 1102 | `hsm/sign-integrity`; reads root's `authorized_keys` and shell start files through group 1100 | |
| `memwatchd` | 1106 | `signal:9`, `xprocess_query` (watches and stops processes of any user); `signal:15` for its `sandbox-run` parent | |
| `collectord` | 1108 | `mem_phys` (the mailbox registers), `xprocess_query` | |
| `otad` | 1107 | owns `/mydata/ota` and `/mydata/slots` | |
| `modeld` | 1109 | may start servers as 1110 only | |
| `llama-server`, `advisor` (pipeline and background) | 1110 | spawn and fork removed; no outgoing connections; the only unprivileged user that may talk to the gate | cores 1 to 3 where the cluster exists, low priority, the specialist lowest |
| **`actd`** | **root** | `signal:15`; no network, no key | does the gate's three root-only responses: stop a service, quarantine a file, revoke an ssh key (about 150 lines) |
| **`logfeed`** | **root** | none (QNX's own `slog2info -w`) | feeds the system log to `pfband` through a pipe only `pfband` can read: a program sees only the log buffers of its own user |

The service users are in the 11xx range because the image's login accounts occupy 1001 to 1006. Since 2026-12-21 every vehicle
service has its own user and the shared service group 1100 (design: [decisions.md](decisions.md) S18, S22, S23). `SQ_<NAME>_UID=0`
(for example `SQ_PFBAND_UID=0`) puts one service back to root. What still runs as root: `actd` and `logfeed` above; the start
script and the supervisor (`start-vehicle.sh`: loads `pf`, prepares owners and pipes, restarts a service that died); and the
`sandbox-run` launchers, which stay as small root parents while a service started with `-S` (no spawn) runs below them.

## 5. Files

Under `/mydata/sentinel`: `bin/`, `etc/` (rules, catalog, lists, public keys, model manifest; with the dashboard login also `dash.crt` and `dash.auth`), `lib/`, `scripts/`, `www/`, `hsm/` (private keys until a volume is used; owned by user 1112, mode 700), `baseline/` (signed file hashes; owned by 1102), `pfband/` (the known-login list), `dash/` (the dashboard's private key, when it has one), `run/`.

Under `run/`: `state/` (what the daemons publish, each snapshot owned by the service that writes it; the dashboard reads it), `advisor/` (the only place the AI user can write), `gate/` (the gate's sockets, its audit chain `audit.jsonl` with the signed head, its switches; owned by user 1113), the pipes (`pfban.fifo`, `modeld.fifo`, `actd.fifo`, `slog.fifo`), `quarantine/` (root only), service logs and pid files.

With `start-vehicle.sh unlock`, a QNX6 volume held in `secure.img` is mounted on `vault/`; its encrypted directory `vault/enc/` holds the HSM keys, the event state (`run/state` links to it) and the audit log. The passphrase is typed by the operator at start and is not stored on the vehicle. While locked, the services refuse to start.

## 6. The event pipeline

1. Daemons report incidents and containment events as JSON lines.
2. `detectd` merges repeats, assigns an ID and a severity, matches a log template, scores the numbers, and notifies immediately from severity 70.
3. The pipeline pass takes new events, withholds instruction-like text, merges alerts that mean the same, retrieves matching knowledge and past incidents, and runs triage on the watcher.
4. If triage escalates, it asks `gated` to wake the analyst; `modeld` loads it if it is not already loaded.
5. The watcher gives a second opinion on the analyst's hypothesis. The proposed actions, with severity, confidence and that verdict, go to `gated`, which decides by tier. The analyst then maps the techniques.
6. In its own loop the background service runs the analyst, one priority below the watcher and never while an incident is being decided: queued jobs, or a second look at what triage dismissed, which can only raise an `audit_concern` event.
7. The operator sees queue, jobs, pending approvals and notifications on the dashboard, and acts with `secctl.sh`.

Jobs with their triggers: [ai-models.md](ai-models.md). The pipeline is switched on with `SQ_PIPELINE=1`; without it the single-explanation path runs.

## 7. Failure behaviour

| What fails | What happens |
|---|---|
| no model, or the model server dies | canned explanation; detection unaffected |
| a supervised daemon dies | restarted and reported; a restart storm raises an alarm and stops retrying |
| gate catalog unreadable | `gated` stays down: nothing is executed |
| audit log cannot be written | nothing above tier 0 is executed |
| model file differs from its pinned hash | not loaded, reported |
| the board is hot (80 C, until 70 C) | reported; models loaded from then use one thread less |
| vehicle goes silent | the laptop receiver raises an alarm |
| OTA health check fails | rolled back to the previous slot |

## 8. Where it is designed for and where it has run

Designed for a Raspberry Pi 5 on QNX SDP 8.0. Exercised on QNX 8.0 x86_64 under QEMU, on the Pi 5 itself (on-target checks, end to end, encryption, drills, rehearsals, model speed, the full pipeline, a scan) and, for the portable logic, on Linux. Results per platform: [objectives.md](objectives.md).
