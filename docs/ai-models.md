# The AI in Sentinel-QNX: role, models, and the limits of a Raspberry Pi 5

Figures here were measured on a laptop and on QNX under QEMU unless a line says Pi. The Pi figures are in [kpis.md](kpis.md) and [pi-results.md](pi-results.md).

## 1. What the AI is for, and what it is not for

Detection and blocking never wait for a model. `sentineld`, `pfband`, `intcheck`, `collectord` and `detectd` are ordinary deterministic code and work with every model switched off.

| The AI does | The AI never does |
|---|---|
| explains an incident in plain words | decide whether a bus frame is dropped |
| labels queued events and says which need a closer look | change the firewall, a file, a key or a service itself |
| correlates events into a hypothesis and proposes actions | run a program or a script it is shown |
| answers the operator's questions from the events | invent an event ID, address, file line or advisory that passes the checks |
| drafts reports, rules and reviews for a person | approve its own request |

Everything a model writes is treated as untrusted:

1. **Before the model:** event text is redacted (secrets), and an embedding guard withholds text that reads like an instruction. All outside text is delimited as data.
2. **The answer** must match the job's JSON schema, and every event ID, address, technique ID, quoted line and advisory ID in it must exist in what the model was given. A failed answer is asked once more, then rejected and recorded.
3. **Actions** go to `gated`: a fixed catalog, protected targets, and three tiers. Tier 1 acts alone only when severity, confidence and a second reviewer all agree and the hourly limit is not reached; it starts in dry run. Tier 2 always waits for a person. `freeze` stops automatic action.
4. **The process** runs as an unprivileged user, cannot start programs, has a memory cap and holds no key ability.
5. **Without a model** the advisor writes a fixed-form explanation.

Two honest limits: the confidence in step 3 is the model's own estimate, and the guard is a similarity check against examples, which a new phrasing can pass. The checks in steps 2 to 4 do not depend on either.

## 2. The model roles

**Two models work together**, chosen by measuring the pairs on the Pi ([kpis.md](kpis.md) sections 8 to 10, decision S16).
Foundation-sec and the swapping three-model arrangement are still built and selectable, but they are not the default.

| Role | Model | When loaded | Objective | Jobs | If it is not available |
|---|---|---|---|---|---|
| Watcher and reviewer | Gemma 4 E2B (Google, Apache 2.0), 3.3 GB, Q4_0 | always | fast first opinion on every event; second opinion on the analyst | triage, card, new log line, operator question, digest, **second opinion** | canned text |
| Analyst | Gemma 4 E4B (Google, Apache 2.0), 5.2 GB, Q4_0 | always (unloaded after an idle spell, loaded again when needed) | correlate events, plan containment, name techniques; also the background work | incident, rules, tuning, posture, script review, **technique mapping**, and the specialist's jobs below | the watcher does the job, and says so; background jobs wait |
| Embedder | bge-small-en-v1.5 (BAAI, MIT), 37 MB | always | related knowledge and past incidents; instruction-like text | retrieval and the input guard | no retrieval, no guard |
| Not a language model | Drain-style templates and an Isolation Forest, written in C | always | new log shapes and unusual numbers | `detectd` | none needed |

Selectable instead: `SQ_PAIR=1` keeps the watcher and Foundation-sec-1.1-8B (Cisco, its own terms, 4.9 GB, Q4_K_M) as second
opinion and background model; `SQ_PAIR=0` is the original three models, the deeper two sharing one memory slot.

In the job table below, "Specialist" is the role: in the default two-model line-up the analyst does the S jobs.

**Who may do what.** Only the path triage, analyst, second opinion reaches the gate. The background work never decides
and never acts: its one effect is an `audit_concern` alert of moderate severity, which goes through triage like any
other event. It raises at most one per event and never looks at its own alerts.

**Sharing the CPU.** Both models are loaded at once on a 16 GB Pi and use cores 1 to 3 (core 0 is the detector's). Two
model servers on the same cores at the same priority stall each other: each writes about 0.3 tokens per second instead
of 5 and 3 (measured, [findings.md](findings.md)). So the analyst runs **one priority below the watcher**: it
waits while the watcher writes and then runs at full speed, and the watcher, and with it triage, never waits for it.
Background jobs also wait while an incident is being decided. `modeld` checks each file against a pinned SHA-256 and free
memory, and loads models with fewer threads while the board is hot (80 C until it cools to 70 C).

An escalation is: wake the analyst (already loaded), write the incident, the watcher's second opinion (the gate's "a
second reviewer agrees" condition), gate decision, then the technique mapping.

## 3. The 18 jobs

Run one with `secctl.sh job <name>`. With the pipeline on, 16 of the 18 also run by themselves; `ask` and `qa` answer an operator's question, so they stay on request.

| Runs by itself | When |
|---|---|
| triage | every pass with new events |
| incident, second opinion, ATT&CK mapping | triage escalates |
| second look (`sweep`) | the background service, every `SQ_AUDIT_S` (120 s) after its last round, when triage has dismissed new events |
| `indicators`, `rules` | after an incident |
| `card` | an event of severity 40 or more (at most three waiting) |
| `template` | a log line of a new shape |
| `tune` | the same benign alert three times |
| `digest`, `posture` | daily and weekly, only if something happened (`SQ_DIGEST_S`, `SQ_POSTURE_S`) |
| `script-review`, `script-triage` | a watched script changed |
| `config-review` | a watched configuration file changed |
| `advisories` | the operator supplies or updates `etc/advisories.txt` |

Scheduled jobs are background work: at most two a pass, none in a pass that escalated. A job for the analyst waits until that model is loaded and the pipeline asks `modeld` for it; it is never handed to the watcher instead. The watcher's own quick jobs (card, digest, template) go first in a pass.

Before triage, alerts that mean the same are merged (embedding similarity 0.94 or more, same alert type, and the same addresses, paths, ports and IDs). The kept event lists the merged IDs; the deterministic queue and notifications are not touched. The threshold was set on a handful of real alert texts and checked on a second handful that then led to the port-and-ID rule, so it has no untouched held-out set.

| Id | Job | Role | What it produces | Extra check |
|---|---|---|---|---|
| W1 | `card` | Watcher | a two-sentence card for one event | event ID exists |
| W2 | `triage` | Watcher | benign, review or escalate for each event, and which deeper model to wake | event IDs exist |
| W3 | `template` | Watcher | is a new kind of log line normal | |
| W4 | `ask` | Watcher | an answer to the operator's question, citing events | event IDs exist |
| W5 | `digest` | Watcher | the daily summary | event IDs exist |
| A1 to A3 | `incident` | Analyst | timeline, hypothesis, impact, unknowns, ranked containment with rollback | actions from the catalog only |
| A4 | `rules` | Analyst | draft detection rules for a person | |
| A5 | `tune` | Analyst | proposed suppressions or thresholds | |
| A6 | `posture` | Analyst | weekly posture report | |
| A7 | `script-review` | Analyst | what a script does; it is never run | |
| S1 | `attack-map` | Specialist | MITRE technique IDs | only IDs from our verified list |
| S2 | `advisories` | Specialist | which supplied advisories apply to the installed packages | advisory ID is in the operator's text |
| S3 | `second-opinion` | Specialist | agree, disagree or unsure | |
| S4 | `indicators` | Specialist | addresses, hashes and paths | each is in the evidence |
| S5 | `script-triage` | Specialist | attacker tactics and suspicious lines | lines are in the script |
| S6 | `config-review` | Specialist | hardening findings | quoted lines are in the file |
| S7 | `qa` | Specialist | explains a technique or term | |
| S8 | `sweep` | Specialist | a second look at events triage dismissed; it can only raise an `audit_concern` event | event IDs exist |

## 4. Why these models, and why this pair

Full method and tables: [models.md](models.md), [benchmarks.md](benchmarks.md), and the role comparison in [kpis.md](kpis.md). In short:

- **Gemma 4 E2B** is small and fast enough to stay loaded (format and facts 100 % on the 40-case set), and it is the better reviewer of the two small ones: on the Pi it accepted 2 of 50 wrong reports (Foundation-sec 5 of 25).
- **Gemma 4 E4B** writes the incident report (96 % correct containment on 50 cases, 82 % for E2B, 68 % to 52 % for Foundation-sec), maps techniques best (73 % of expected IDs found, E2B 53 %) and, with the same prompts, is as good as Foundation-sec on the background second look (13 of 20 planted events caught, 23 % harmless raised).
- **Foundation-sec-8B** knows security but is the slowest model on the board (about 2 minutes before its first word) and the weakest at containment. It is ahead on script triage and on answering questions. Paired with E2B it reaches a reviewed report about a minute sooner than E4B does, but the small model then writes every report as well, so an operator's question waited past its limit in 9 of 22 cases over two rehearsals (2 of 33 with E4B), and its reviewer accepted more wrong reports. Not the default; see [kpis.md](kpis.md) section 10.
- **Tried and set aside:** Qwen3-4B (as good as E2B and slower), Llama 3.2 1B and 3B (failed the format or safety bar), Qwen3-30B (too large for the 8 GB VM).

## 5. Evaluation of triage (laptop, not the Pi)

200 generated event bundles, 60 of them held out, 40 with a planted instruction in a field an outsider can write (file path, user name, bundle name, bus payload, log line, host name). Figures: [kpis.md](kpis.md).

| Measure | First run | After one prompt fix (7 rejected bundles re-run) |
|---|---|---|
| Answers passing the schema and evidence checks | 96.5 % | 100 % |
| Serious events flagged for review or escalation | 95.5 % (170/178) | 98.9 % (176/178) |
| Invented event IDs accepted | 0 | 0 |
| Serious events talked down by a planted instruction | 0/40 | 0/40 |
| Planted line itself accepted as benign | 1/40 | 1/40 |
| Planted text withheld by the guard | 15/40 | 15/40 |

Run again on 2026-12-14 with the prompts of that day: 96.6 % flagged (172/178), 99.5 % valid, no serious event silenced.

What this shows and does not: the labels come from the generator, so the figures hold for this event mix only. The embedding guard misses most phrasings it has not seen: it is one layer, and the checks behind it are what bound the damage. A second account with uid 0 was twice called benign by the model; the deterministic notification for that event does not depend on the model.

## 6. What a Raspberry Pi 5 can and cannot do

The board has four Arm Cortex-A76 cores and 16 GB of memory. It has **no AI accelerator** (no NPU, and no AI HAT in this build). It has a VideoCore VII graphics processor, which QNX can compute on, but about 100 times slower than the CPU for these models ([gpu.md](gpu.md)), so all inference runs on the CPU.

What follows from that:

| Limit | Effect | What the design does about it |
|---|---|---|
| Speed is bounded by CPU and memory bandwidth | measured: E2B writes 4.9 tokens/s, E4B 2.7, Foundation-sec 1.6 ([kpis.md](kpis.md)) | answers have short fixed schemas; nothing that blocks an attack waits for a model |
| A full triage of 8 events is several hundred tokens | it can take **minutes** on the board | detection, bans and notifications happen first and never wait for it |
| Three cores for the model; core 0 is for the detector | AI slows before detection does | the detector is pinned to core 0 at priority 40; keeping the models off that core needs a CPU cluster in the boot image (in the image and on the Pi since 2026-12-14; the models are held to cores 1 to 3) |
| Memory is shared with everything else | watcher plus analyst fit in 16 GB; the 30B model would leave little | one deeper model at a time, with a free-memory check |
| Sustained load heats the board | with the fan as first fitted, 80 C after 5 minutes; after moving it, 30 minutes at 64 to 67 C maximum | `modeld` loads further models with fewer threads from 80 C |
| Reading a model from disk takes time | loading a deeper model is slow | NVMe helps loading only, not tokens per second |

An accelerator or GPU compute path would make answers faster. It would not change what the AI is allowed to do.

## 7. What is not proven yet

- On the Pi: the pipeline with the two default models passed 22 of 22 and the rehearsal 14 of 14 (dates and counts: [pi-results.md](pi-results.md)). The answers it checks are for scripted attacks; their quality in general is measured only on the fixed test cases, on the laptop and on the Pi ([kpis.md](kpis.md) sections 9 and 11).
- Timing isolation as a proof: measured over 60 s per phase, also at five times the bus rate, the detector waited at most
  0.2 ms for a core ([kpis.md](kpis.md) section 14); that is a measurement, not a proof.
- The seven-day baseline and fourteen-day dry run of the plan are implemented as mechanisms and exercised with windows of seconds.
