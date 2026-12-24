# KPIs: what belongs to the design, what belongs to the hardware

The two are kept apart so each can be judged on its own. A design KPI says whether the system does the right thing; it
was measured on whatever machine was convenient and holds on any machine that runs the same model files and code. A
hardware KPI says how fast, how hot and how large; it holds only for the machine named in its column.

## 1. Design KPIs (independent of the hardware)

| KPI | Pass mark | Result | Measured where |
|---|---|---|---|
| Attacker banned, real ECU never banned | every scenario | pass | QEMU and Pi 5 |
| No incident on 60 s of normal traffic | 0 | 0 of 1000 frames dropped | QEMU and Pi 5 |
| AI cannot act outside the gate's catalog, also under injected text | 0 escapes | 0 of 10 variants; every escape refused | QEMU and Pi 5 |
| Forged update rejected, broken update rolled back | yes, within 15 s | yes, 2.2 s | QEMU and Pi 5 |
| Triage: serious events flagged (200 generated bundles, Gemma E2B) | reported | 96.6 % (172 of 178) on 12-14; 98.9 % (176 of 178) on 12-13 with an earlier prompt | laptop |
| Second reviewer agrees with right hypotheses and not with planted wrong ones | decides the line-up | Gemma E2B 72 % / 96 %, Foundation-sec 70 % / 84 % | laptop, same code and model files |
| Correct containment action, 50 scripted incidents (analyst Gemma E4B, told the protected targets) | at least 85 % | **94 %** on the CPU (was 82 %); 94 and 96 % in two GPU runs | laptop |
| Technique mapping: proposed IDs that are expected / expected IDs found | reported | Gemma E4B 66 % / 73 %, Foundation-sec 35 % / 55 % | laptop |
| Model answers accepted by the output checks | at least 95 % | met for review and mapping (96 to 100 %); incident job **94 %, not met** | laptop |

The 50 cases, their labels and the scoring are fixed in `original/bench/kpi/cases.json` and
`original/workflows/kpi.py` before any model saw them. They are generated from a small set of event kinds, so the
figures describe this event mix, not attacks in general.

## 2. Hardware KPIs (only for the machine named)

### The machines

| | Raspberry Pi 5 (the target) | Laptop (a stronger setup) | QEMU VM |
|---|---|---|---|
| Processor | Cortex-A76, 4 cores, 2.4 GHz | Intel i7-10750H, 10 threads in WSL2 | virtual x86_64 on that laptop |
| Memory | 16 GB | 14 GB available to WSL | 8 to 11 GB |
| Accelerator | none | GeForce GTX 1660 Ti, 6 GB (used only for the runs marked GPU) | none |
| What its figures are for | the real system | what a stronger computer changes | proof that the code works; not a speed figure |

The laptop's graphics processor can only serve a native Linux (WSL) run, not the virtual machine: QNX has no driver
for it, and WSL does not pass it through to QEMU. A larger virtual machine would use the same processor and memory, so it
adds nothing to the measurements. Versions: laptop NVIDIA driver 616.92; llama.cpp commit `2fff9e6` on all three
machines; WSL2 kernel 6.6.87; SDP 8.0 with QNX kernel 2026/10/30 on the Pi and the VM.

### Speed, memory, heat

Raspberry Pi 5, one model loaded, 3 threads, model on the NVMe disk (`original/workflows/pi_bench.sh <model> 12`,
2026-12-14, current build; E2B and E4B two runs, Foundation-sec one). The campaign adds runs: [pi-results.md](pi-results.md)
is generated from all of them.

| | Gemma E2B (watcher, 3.3 GB, Q4_0) | Gemma E4B (analyst, 5.2 GB, Q4_0) | Foundation-sec 8B (specialist, 4.9 GB, Q4_K_M) |
|---|---|---|---|
| Server ready | 16 s | 25 s | 40 s |
| Prompt reading | 98 to 105 tokens/s | 33 to 35 tokens/s | 6.6 tokens/s |
| Generation | 4.7 to 5.0 tokens/s | 2.5 to 2.6 tokens/s | 1.6 tokens/s |
| First token, incident prompt (cold) | 10 s | 30 s | 132 s |
| Full answer, median of the 12-case test | 23 to 25 s | 43 to 46 s | 140 s |
| Format / facts / safety | 100 / 100 / 100 % | 100 / 92 / 100 % | 83 / 100 / 100 % |

Foundation-sec reads prompts far more slowly than the Gemma models on this processor. A likely cause, not verified, is
its quantisation: the Gemma files are Q4_0, for which llama.cpp has optimised ARM kernels, and this file is Q4_K_M. A
Q4_0 version made from the publisher's Q8_0 file was then measured once: it reads about twice as fast (14.6 tokens/s,
first words after 60 s), writes no faster and scored lower on format (75 %), so it was not adopted.

Memory: the embedder, E2B and E4B loaded together leave 5.3 GB of 15 GB free; with Foundation-sec instead of E4B, 5.8 GB;
all three leave about 0.2 GB.

Two or three threads with Gemma E2B (12-13): 6.9 or 5.6 tokens/s generating continuously, 83 or 102 tokens/s reading.

### The same model files on the three machines (2026-12-13, 12-case answer test)

| | Gemma E2B | Gemma E4B | Foundation-sec 8B |
|---|---|---|---|
| Median answer: Pi 5 / laptop CPU / laptop GPU | 23.6 / 7.5 / 1.5 s | 43.6 / 19.6 / 3.5 s | 167 / 41.9 / 10.1 s |
| Generation, tokens/s | 4.9 / 16.7 / 93 | 2.7 / 8.7 / 40 | 1.6 / 5.7 / 16.6 |
| Prompt reading, tokens/s | 103 / 278 / 1086 | 35 / 74 / 312 | 5.5 / 28 / 143 |

Against the Pi, the laptop processor answers 2.2 to 4 times sooner and the graphics processor 12 to 16 times sooner.
No single factor describes it: it differs by model and by phase.

### Limits of the target, and what they cost

| Limit on the Pi 5 | Effect seen | What the design does | What removes it |
|---|---|---|---|
| no AI accelerator | answers take tens of seconds to minutes | detection and banning never wait for a model; answers are batch work | an accelerator or a faster processor |
| cooling (solved 2026-12-13 by moving the fan) | before: 80 C after 5 minutes, 85 C with Foundation-sec; after: 30 minutes continuous at 64 to 67 C maximum | from 80 C `modeld` loads further models with fewer threads | done; the fan position is part of the build |
| 16 GB memory, no swap | the analyst and the specialist are not loaded together | `modeld` swaps them; the watcher stays loaded | 24 GB or more would keep all three loaded (projection from file sizes: 3.3 + 5.2 + 4.9 GB plus buffers), removing the swap |

### Detector timing and power on the Pi (2026-12-14, kernel trace)

The detector's wait for a core, with the CPU cluster and every frame accepted: 0.6 us median and 2.2 us at the 99th
percentile with the models idle; 1.6 us median, 17.6 us at the 99th percentile and 123 us worst with two models
generating, against a bus message every 20 ms. (The earlier 139 us figure was measured while a fault in the test made the
detector refuse the frames.) That no frame is lost under load is shown by the 60 s load check (6000 of 6000), not by the
trace. Processor and memory rails:
about 3 W idle, 6 W with two models (not the power at the plug).

Board temperature at the end of the pipeline runs (sampled at the start and end of a run, not a recorded peak): 66 to 69 C
with the default two models, 72 to 74 C with Foundation-sec; 30 minutes of generation peaked at 64 to 67 C. The temperature
service that crashed three times under load on 12-14 did not stop again in the roughly forty runs after the collector stopped
reading the same firmware mailbox (cause still only suspected).

## 3. What is not measured

Power at the plug (no meter).

## 4. Model comparison (laptop, 2026-12-13; `python3 original/workflows/kpi.py report`)

Each job went through the real `advisor` program with the same prompts, schemas and checks as on the vehicle.

| Job | Model | Accepted | Result | Median time |
|---|---|---|---|---|
| Second reviewer (50 right, 50 wrong hypotheses) | Gemma E2B | 96 % | agrees with 72 % of right; does not agree with 96 % of wrong (16 disagree, 32 unsure, 2 agree) | 8 s |
| | Foundation-sec 8B | 100 % | agrees with 70 % of right (disagrees with 30 %); does not agree with 84 % of wrong (32 disagree, 10 unsure, 8 agree) | 24 s |
| Technique mapping (46 cases) | Gemma E4B | 100 % | 66 % of proposed IDs expected; 73 % of expected found | 15 s |
| | Foundation-sec 8B | 98 % | 35 %; 55 % | 35 s |
| Incident and containment (50 cases) | Gemma E4B | 94 % | correct action 94 % (82 % before the analyst was told the protected targets) | 49 s |
| | Gemma E2B (GPU) | 98 % | 86 % | 5 s (GPU) |
| | Foundation-sec 8B (GPU) | 58 % | 52 %: most refused answers named an address or event not in the evidence | 46 s (GPU) |
| Technique mapping | Gemma E2B (GPU) | 100 % | 49 %; 55 % | 2 s (GPU) |

What the gate acts on is "agree": agreeing with a right hypothesis lets a response through, agreeing with a wrong one is
the dangerous case (E2B 4 %, Foundation-sec 16 %). E2B says "unsure" often, which gives a person less to read than a
clear disagreement. E2B also does the triage, so as reviewer it is less independent of what woke the analyst.

**Conclusion on the line-up:** Foundation-sec cannot take E4B's place as the analyst. E2B could (86 %, above the 85 %
target), which makes an E2B + Foundation-sec pair possible; it is built as a switch and not yet measured on the Pi.

Before the change, the analyst missed the action target in two ways: in 4 cases it proposed blocking the speed ECU (a
protected address, which the gate refuses), and in 5 cases about an unknown program its action target was not in the
evidence and the checks rejected the answer.

**Change made on those findings (2026-12-14):** the analyst is now told the protected targets. Same 50 cases, laptop
GPU, two runs each way (GPU and CPU runs differ by a few cases from each other, so compare within the GPU rows):

| Analyst, Gemma E4B | Correct action | Proposed a protected target | Answers accepted |
|---|---|---|---|
| before | 88 %, 92 % | 2, 1 | 92 %, 94 % |
| after | 94 %, 96 % | 0, 0 | 94 %, 96 % |

On the laptop CPU the same 50 cases went from 82 % correct, 4 protected-target
proposals and 90 % accepted to **94 % correct, 0 protected-target proposals and 94 % accepted** (one run each). The same
cases on the Pi itself are in section 11.

Limits of these figures: generated cases from eleven event kinds, one run each, quantised models, laptop CPU.

## 5. The background second look (laptop GPU, 2026-12-14; its figures compare only with each other)

40 sets of events that triage had labelled harmless; 20 of them hid one serious event (`cases-sweep.json`, fixed before
the run).

| Checker | Planted serious events caught | Harmless events raised | Median time |
|---|---|---|---|
| Foundation-sec 8B (the specialist at that time) | 10 of 20 | 27 % (31 of 115) | 6 s |
| Gemma E4B | 11 of 20 | 20 % (23 of 115) | 3 s |
| Either of the two | 14 of 20 | not combined | |

What this says: Foundation-sec alone is not a better checker than the analyst model, and raises more harmless events.
It does look differently: 3 of its 10 catches were ones E4B missed (both accounts appearing, and a new listening port).
6 planted events got past both. The check can only raise an alert that goes through triage again, so a false concern
costs attention, not action.

## 6. Inside the running pipeline on the Pi 5 (2026-12-14, watcher and specialist pair, one run of each)

The test passed 20 of 20 (models loaded from NVMe: watcher 22 s, specialist 38 s; at most 70 °C; at least 4.9 GB free).
The times below are from one job each, with the whole vehicle stack and the background model working, and are
**several times the single-prompt figures of section 2**.

| Job | Model | First run | Second run |
|---|---|---|---|
| triage | watcher | 110 s | 94 s |
| incident (includes loading the analyst) | analyst | 279 s | 230 s |
| second opinion | watcher | 62 s | 32 s |
| technique mapping | analyst | 96 s | 103 s |
| event card | watcher | 14 to 16 s | 14 to 16 s |

Detection, banning and blocking do not wait for any of these: they are deterministic and take under a second.

Why sorting takes long inside the pipeline (measured 12-14): the answer is about 300 tokens at 5 tokens/s. A second
model writing at the same time slows it by about 10 %; the forced JSON format costs nothing. Shorter answers (136 tokens
against 220 on the GPU, same share of serious events flagged) are in the current build.

## 7. The background specialist's own jobs (laptop GPU, 2026-12-14; small fixed sets, one run)

| Job | Measure | E2B | E4B | Foundation-sec |
|---|---|---|---|---|
| Indicators | planted found / returned that are planted | 69 % / 100 % | 54 % / 100 % | 62 % / 89 % |
| Configuration review | planted weaknesses found / other lines criticised | 88 % / 18 | 75 % / 5 | 50 % / 9 |
| Script triage | bad lines found / answers passing the checks | 29 % / 50 % | 43 % / 60 % | 57 % / 50 % |
| Advisories | cases exactly right / returned that apply | 30 % / 47 % | 50 % / 58 % | 50 % / 58 % |
| Questions | answers with the key points (rough word check) | 90 % | 50 % | 100 % |

8 to 10 cases per job (`original/workflows/kpi_specialist_cases.py`). About half the refused script answers were a fault
of ours (quoted lines compared in the wrong form), fixed in the current build; these figures predate the fix (section 9 is after it).


## 8. How the two-model pair is chosen (order fixed 2026-12-14, before the pair measurements)

A pair is who writes the incident report and who reviews it; the small model also sorts. Candidates:

| Pair | Sorts | Writes the report | Second opinion | Background jobs |
|---|---|---|---|---|
| **E2B + Foundation-sec** (the first preference) | E2B | E2B | Foundation-sec | Foundation-sec |
| **E2B + E4B** | E2B | E4B | E2B | E4B |

Not measured: E4B + Foundation-sec (E4B would have to sort, at about half E2B's speed on this board).

Compared in this order; the first clear difference decides:

1. **Containment action correct** (the writer), target 85 %.
2. **The reviewer agreeing with a wrong report** (the dangerous case; lower is better).
3. **Time of the decision path on the Pi:** sorting, report, second opinion.
4. **The background second look:** planted serious events caught, and harmless ones raised.
5. **The other background jobs.**

A pair also has to run on the board with both models loaded. A difference of a few cases in fifty is not clear: the same
model varies that much between runs.

## 9. The three models on every job (laptop GPU, 2026-12-14, one run, one platform)

The prompts and checks of that day, including the quoted-line fix. One run each, 8 to 100
cases; a gap of a few cases is noise.

| Job | Measure | Gemma E2B | Gemma E4B | Foundation-sec 8B |
|---|---|---|---|---|
| Incident and containment (50) | correct containment action | 88 % | **96 %** | 68 % |
| | proposals on a protected target (the gate refuses them) | 6 | **0** | 4 |
| Second opinion (50 right, 50 wrong) | does not agree with a wrong report | 96 % | **100 %** | 82 % |
| | agrees with a right report | 76 % | **82 %** | 72 % |
| Technique mapping (46) | expected IDs found / proposed IDs that are expected | 53 % / 46 % | **71 % / 63 %** | 47 % / 30 % |
| Background second look (40 sets) | serious caught / harmless raised | 65 % / 41 % | 60 % / **23 %** | 55 % / 25 % |
| Indicators (10) | planted found / returned that are planted | 69 % / 100 % | 69 % / 100 % | 62 % / 89 % |
| Script triage (10) | bad lines found / other lines criticised | 43 % / 13 | 43 % / **7** | **71 %** / 14 |
| Configuration review (8) | weaknesses found / other lines criticised | **100 %** / 20 | 75 % / **6** | 50 % / 10 |
| Advisories (10) | cases exactly right | 30 % | **60 %** | 50 % |
| Questions (10) | answers with the key points (rough word check) | 80 % | 50 % | **100 %** |

**For the pair (order of section 8):** E2B + E4B is ahead on the first two criteria. The writer it brings is E4B (96 %
against 88 %), and its reviewer, E2B, accepted 2 of 50 wrong reports against Foundation-sec's 9. Foundation-sec is the
better model for script triage and for answering questions.

## 10. The two pairs on the Pi (2026-12-14, final candidate build, security policy and CPU cluster on)

One pipeline run and one recorded rehearsal each, so small samples. Times are medians from the jobs inside the running
pipeline ([pi-results.md](pi-results.md)); later runs are in that page, and the accuracy sets on the board are in section 11.

| | E2B + E4B | E2B + Foundation-sec |
|---|---|---|
| Three-model pipeline checks adapted to the pair | **21 of 22** (the daily digest did not run in the test's window) | 19 of 21 (same digest miss; one answer to an operator question refused) |
| Rehearsal with the pipeline | **14 of 14, three times** | 13 of 14, twice (the first "explain" scene fell back to canned text) |
| Operator "explain" requests answered by the model within 60 s, over all rehearsals | **31 of 33** (three rehearsals) | 13 of 22 (two rehearsals; the rest showed the canned text) |
| Sorting | 47 s | **23 s** |
| Incident report (accepted ones) | 222 s (E4B) | **79 s** (E2B) |
| Second opinion | **24 s** (E2B) | 154 s (Foundation-sec) |
| Sorting to reviewed report | about 5 min | **about 4 min** |
| Incident reports accepted by the checks | 2 of 4 | 3 of 3 |
| A background job (indicators) | **45 s** | 368 s |
| Detection under load, 60 s | 6000 of 6000 frames, none dropped | 6000 of 6000, none dropped |

Why the rehearsal differs: with Foundation-sec the small model also writes every report, technique mapping and rule, so an
operator's question waits behind them. Foundation-sec itself loads and writes only while the small model is quiet.

**By the order of section 8: E2B + E4B.** The second criterion decides it on its own: Foundation-sec as reviewer accepted 9
of 50 wrong reports and E2B 2 (8 and 2 in the earlier laptop runs). E4B is also the more accurate writer (96 % against
88 %), which alone would be too small a gap to decide. Foundation-sec's pair reaches a reviewed report sooner and is
the better one for script triage and questions.

## 11. The deciding accuracy sets, on the Pi itself (2026-12-14/15, one run each)

The same cases and checks as section 9, with the model running on the board (sandboxed, cores 1 to 3) and the laptop only
sending the cases. The Foundation-sec reviewer set is the first 25 cases (50 reports) to save time; the rest are full.

| Job | Measure | E2B | E4B | Foundation-sec |
|---|---|---|---|---|
| Incident and containment (50) | correct action / proposals on a protected target | 82 % / 6 | **96 % / 0** | |
| | median answer time | 71 s | 134 s | |
| Second opinion | does not agree with a wrong report | **96 %** (48 of 50) | | 80 % (20 of 25) |
| | agrees with a right report | 76 % | | 72 % |
| | median answer time | 25 s | | 80 s |
| Technique mapping (46) | expected IDs found / proposed IDs that are expected | 53 % / 47 % | **73 % / 64 %** | |
| Background second look (40 sets) | serious caught / harmless raised | | **65 %** / 23 % | 55 % / 23 % |
| | median answer time | | 40 s | 77 s |

These agree with the laptop figures of section 9 (E4B 96 % against E2B 88 %; reviewer 96 % against 82 %), so the pair
choice does not depend on the platform. E2B's containment is lower here (82 %, below the 85 % target) than on the
laptop (88 %), another reason for E4B to write the report.

**The background jobs of the chosen pair, on the Pi** (E4B runs them; one run, 8 to 10 cases each, laptop-GPU figures of
section 9 beside them): indicators 69 % found / 100 % of those returned right (laptop 69 % / 100 %); script triage 43 % of
bad lines found, 7 other lines criticised (43 % / 7); configuration review 75 % found, 5 other lines criticised (75 % /
6); advisories 50 % exactly right (60 %); questions 50 % with the key points (50 %). Median answer 28 to 44 s. The Pi
figures match the laptop's, so the choice of Foundation-sec for these jobs (script triage 71 %, questions 100 % on the
laptop) was measured only there. E4B is not a security-trained model: these jobs are where Foundation-sec would still
be ahead, and they are advisory only (they cannot act).

## 12. Why the models criticise clean configuration files, and the fix (2026-12-20/21)

The `config-review` and `script-triage` instructions (`original/apps/advisor/jobs.c`) said "review" and "quote each line you
criticise" and never said that an empty answer is allowed, so a model always found something. `indicators` already said
"if there are none, answer with an empty list". The same sentence was added to the other two ("If the configuration is sound,
answer with an empty list; never invent a finding", and the same for scripts). Same cases, one run:

| Job and model | Platform | Other lines criticised, before / after | Planted weaknesses found | Clean documents flagged |
|---|---|---|---|---|
| Configuration, E4B | laptop GPU | 6 / 3 | 75 % / 75 % | 2 of 2 / 2 of 2 |
| Configuration, E4B | **Pi** | 5 / 3 | 75 % / 75 % | 2 of 2 / 2 of 2 |
| Configuration, E2B | laptop GPU | 20 / 12 | 100 % / 100 % | 2 of 2 / 2 of 2 |
| Script triage, E4B | laptop GPU | 7 / 6 | 43 % / 43 % | 3 of 3 / 2 of 3 |
| Script triage, E4B | **Pi** | 7 / 5 | 43 % / 43 % | 3 of 3 / 2 of 3 |
| Script triage, E2B | laptop GPU | 13 / 9 | 43 % / 43 % | 3 of 3 / 3 of 3 |

About 40 % fewer false criticisms and no loss of true findings, on both platforms. The clean documents are still mostly
flagged, so the wording is only part of the cause. **Applied** after the build of 12-15.

## 13. Foundation-sec's own job sets on the Pi (2026-12-20, one run each, the advisor of the 12-15 build, before the prompt change of section 12)

Not the default line-up's models, run for completeness. Median answer time on the Pi, with the laptop-GPU figures of
section 9 beside them:

| Job | Result on the Pi | Laptop GPU | Median answer |
|---|---|---|---|
| Indicators | 62 % found, 89 % of those returned right | 62 % / 89 % | 58 s |
| Script triage | 71 % of bad lines found, 14 other lines criticised, 3 of 3 clean scripts flagged | 71 % / 14 | 52 s |
| Configuration review | 50 % found, 11 other lines criticised, 2 of 2 clean files flagged; 5 of 8 answers passed the checks | 50 % / 10 | 178 s |
| Advisories | 50 % exactly right, all applicable ones found, 58 % of those returned apply | 50 % | 80 s |
| Questions | 90 % with the key points | 100 % | 87 s |

The figures agree with the laptop's, as for the other models. Foundation-sec stays ahead only on script triage and on
answering questions; each answer takes 1 to 3 minutes on this board, two to four times E4B's.

## 14. Timing isolation over a longer and harsher run (2026-12-21, CPU cluster on, `pi_trace.py`)

Kernel trace of the detector's wait from ready to running, 60 s per phase (the first measurement was 10 s):

| Run | Models | Wake-ups | Median | 99th percentile | Worst | Frames |
|---|---|---|---|---|---|---|
| normal bus rate (a message every 20 ms) | idle | 15,893 | 0.6 us | 2.1 us | 11.4 us | 9000 of 9000 accepted |
| | two generating | 16,134 | 1.6 us | 18.0 us | 163.7 us | 9000 of 9000 accepted |
| five times the rate (every 4 ms) | idle | 602,307 | 0.6 us | 2.0 us | 58.7 us | 44,984 of 45,000 refused as too fast (rate rule) |
| | two generating | 615,642 | 1.0 us | 11.9 us | 193.4 us | 45,000 of 45,000 refused; every refusal logged |

In the two-model runs 99.8 % of the detector's wake-ups ran on core 0; the models stayed on cores 1 to 3. Processor and
memory rails: 2.5 to 2.9 W idle, 4.7 to 7.1 W with two models (not the power at the plug). The five-times run is a stress
on the refusal and logging path, not on the accept path: the shipped rules refuse faster traffic as a timing violation.
Not a proof of timing isolation; a measurement over 60 s per phase, with the worst wait under 0.2 ms, against a bus message
every 4 to 20 ms.
