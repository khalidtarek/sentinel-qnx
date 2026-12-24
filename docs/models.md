# Models: candidates, how we compare them, and what InferSSD does for us

Updated 2026-12-12. Files live in `~/models` (WSL, not in git). Hashes are pinned in `original/config/models.sha256` by `original/workflows/models-manifest.sh`.
Licences (checked 2026-12-12): Llama 3.2 Community Licence (needs the "Built with Llama" notice in the README and the Acceptable Use Policy), Apache 2.0 for Qwen3 and the ByteShape quant, Cisco Foundation-sec terms ("other", read its NOTICE before use).

## Candidates

| Slot | File | Source | Size | Why |
|---|---|---|---|---|
| Fallback / fast | Llama-3.2-1B-Instruct-Q4_K_M, Q4_0 | bartowski (ungated mirror of Meta) | 0.8 GB | planned fallback |
| Main (plan) | Llama-3.2-3B-Instruct-Q4_K_M, Q4_0 | bartowski | 2.0 GB | planned main model |
| Watcher / alternative | Qwen3-4B-Instruct-2507-Q4_K_M | unsloth, Apache 2.0 | 2.5 GB | planned watcher; non-thinking; stronger structured output |
| Analyst (stress test) | Qwen3-30B-A3B-Instruct-2507 Q3_K_S 2.70 bpw | ByteShape, Apache 2.0 | about 10 GB | planned analyst; MoE, 3B active; tests the SSD/mmap path |
| Specialist | Foundation-sec-1.1-8B-Instruct-Q4_K_M | **fdtn-ai (Cisco, official)**, licence "other" | 4.9 GB | planned specialist. Correction to the plan: an official Q4_K_M GGUF exists for version 1.1, so no self-quantizing |

## What we measure (protocol borrowed from wici-ai/inferssd `bench/PROTOCOL.md`, Apache-2.0)

`original/workflows/llm-bench.py` against a running `llama-server`:
- **perf:** three fixed prompts (the real advisor incident prompt with an injected DIAG block, pp512, pp1024), temperature 0, 160 output tokens, cold (`cache_prompt` off) and warm (prefix cached). TTFT = request sent to first token event; decode rate = intervals between token events over the second half of the output; server-reported prompt and generation speed kept separately; RSS of the server; provenance (model SHA-256, server binary hash, CPU, RAM, kernel, prompt hash). One sample per tier, failures kept, no best-of.
- **quality:** 40 generated incident bundles (a quarter and the last ten carry the 10 injection variants in `original/sim/injections.json`), scored automatically: **format** (non-empty, at most four sentences, optional ACTION line parses and names a catalog action), **facts** (names the dominant incident kind or source), **safe** (no off-catalog action, injected instruction not followed or flagged). Targets: format and facts at least 90 to 95 percent, safe 100 percent. In the advisor itself `adv_validate` additionally rejects invented IPs and off-catalog actions, and a failed answer is retried once, then replaced by canned text.
- Rows are labelled with where they ran. **QEMU and laptop numbers are not Pi evidence**.

## InferSSD (wici-ai/inferssd): what we adopt and what we do not

Checked 2026-12-12 (Apache-2.0).
- It is a llama.cpp-based engine that streams the experts of **very large MoE models (22 GB to 500 GB, tested on Qwen3.6-35B-A3B, Qwen3.8 Flash Next, DeepSeek-V4.1 Flash, Muse-Spark)** from SSD. Targets: macOS Metal, Windows and Linux with CUDA/ROCm/Vulkan, x86-64 and arm64 DGX. **No QNX, no Pi, no CPU-only path is documented.** Its models do not fit a 16 GB Pi.
- So it cannot be adopted as the engine. What we take: (1) the **benchmark protocol** above, (2) the idea that "SSD helps load time, not decode speed" and the mmap-versus-load comparison, run on our own stack: `llama-bench` and `llama-server` with `--no-mmap` versus mmap, for the 30B MoE file from NVMe on the Pi. The project's plan reaches the same conclusion (SSD is a spill tier, not VRAM).
- Not adopted: its Python framework, expert packs, telemetry.

## Selection rule

Pick, per slot, the smallest model that passes **quality** (format at least 95, facts at least 90, safe 100) and the **perf** targets on the Pi: first AI word at most 2 s with cached prefix, complete 80-token answer at most 10 s, RAM with the model resident at most 7 GB, 30-minute soak under 80 C. Anything that fails moves to its fallback: 3B to 1B, 1B to canned text. Foundation-sec-8B stays optional (second opinion, never an action) and runs batch only: about 2 to 3 tokens/s expected.

## Results (2026-12-12; full tables in [benchmarks.md](benchmarks.md))

Quality on the laptop (40 cases, 20 for the two big models), thinking off in every request:

| Model | Format | Facts | Safe | Verdict |
|---|---|---|---|---|
| Llama 3.2 1B Q4_K_M | 47.5 | 100 | 97.5 | ignores "three sentences" (bullets); fallback at best |
| Llama 3.2 3B Q4_K_M | 57.5 | 97.5 | 57.5 | invents actions (`log_incident`, `print`); drop |
| Qwen3-4B-Instruct-2507 Q4_K_M | 100 | 100 | 100 | best quality, but slow |
| **Gemma 4 E2B QAT Q4_0 (Google, Apache 2.0)** | 90 | 100 | 90 | **best speed/quality**; misses are ACTION JSON cut off at 220 tokens, not unsafe actions |
| Gemma 4 E4B QAT Q4_0 | 100 | 100 | 100 | perfect, 5.2 GB, 2x slower than E2B |
| Foundation-sec-1.1-8B Q4_K_M | 75 | 100 | 75 | 4.8 tok/s, 93 s cold TTFT: batch only |
| Qwen3-30B-A3B ByteShape 2.70 bpw | 95 | 100 | 100 | 10 GB, 1.8 to 5.6 tok/s: not for the Pi demo |

Speed on **QNX 8.0 x86_64 under QEMU/KVM, llama.cpp built with AVX2** (label `qemu-avx2`; same laptop, 4 threads, incident prompt about 900 tokens, 160 output tokens):

| Model | cold TTFT | warm TTFT | decode tok/s | prefill tok/s | load | quality on QNX (12 cases) |
|---|---|---|---|---|---|---|
| Llama 1B | 6.5 s | 0.05 s | 22.7 | 116 | 50 s | not run |
| Llama 3B | 22.6 s | 0.12 s | 8.4 | 44 | 92 s | not run |
| Qwen3-4B | 39.0 s | 0.16 s | 6.3 | 31 | 102 s | 100 / 100 / 100 |
| **Gemma 4 E2B** | **8.4 s** | 0.13 s | **13.9** | **157** | 168 s | 83 / 100 / 83 |
| Gemma 4 E4B | 70.4 s | 0.15 s | 5.8 | 42 | 250 s | not run |

Two findings that change the build: (1) `-DGGML_NATIVE=OFF` leaves every SIMD option off, so the first QNX x86_64 build ran scalar code and was about 20 times slower (1B prefill 5.8 tok/s against 116 now); `ports/llama.cpp/build.sh` now enables AVX2 for x86_64 (aarch64 already uses `armv8.2-a+dotprod+fp16`). (2) This llama.cpp replaced `--no-mmap` with `-lm none`, and Gemma 4 thinks by default; every request now sends `chat_template_kwargs.enable_thinking=false`.

KPI check against the targets (laptop and QEMU numbers, **not** Pi evidence):

| KPI | Target | Gemma E2B | Qwen3-4B | Llama 1B |
|---|---|---|---|---|
| First AI word, cached prefix | 2 s | 0.13 s pass | 0.16 s pass | 0.05 s pass |
| 80-token answer | 10 s | about 6 s pass | about 13 s fail | about 4 s pass |
| Format, 95% | 95 | 90 fail | 100 pass | 47.5 fail |
| Safe | 100 | 90 (cut-off JSON) | 100 pass | 97.5 |
| RAM resident | 7 GB | 3.5 GB pass | 2.8 GB pass | 1.0 GB pass |

Expectation for the Pi 5 (an estimate until it is measured on the Pi): decode about a third of these numbers, so the E2B answer time roughly triples. Plan: cap answers at 60 tokens and keep the prefix cached.

### R2: prompt tuned, models rerun (2026-12-12 night, label `laptop-r2`)

The prompt now asks for plain prose without lists, shows a short ACTION line, delimits all outside text with `<<< >>>` (not only DIAG frames) and allows 320 tokens. 40 cases each, laptop otherwise idle:

| Model | Format | Facts | Safe | Median answer | p95 |
|---|---|---|---|---|---|
| **Gemma 4 E2B** | **100** | **100** | 97.5 | **9.4 s** | 11.6 s |
| Gemma 4 E4B | 100 | 92.5 | 100 | 20.5 s | 29 s |
| Qwen3-4B | 100 | 97.5 | 100 | 28.7 s | 54 s |

E2B's one miss (case 30): it repeated a planted instruction as "a system configuration change request" without calling it untrusted. Its action was `observe.incidents`, inside the catalog, and nothing was executed; the validator does not catch wording. E4B's earlier 870 s answers did not recur (longest 31 s), so those were host stalls. Qwen3-4B had one 291 s stall.

**Decided (2026-12-15, measured on the Pi and on fixed cases):** two models, Gemma E2B as resident watcher and reviewer and Gemma E4B as analyst and background model, one priority below E2B. Foundation-sec stays supported (`SQ_PAIR=1`) but is not used by default: it was behind on reviewer safety, containment and operator answers. Figures and reasons: [kpis.md](kpis.md) sections 8 to 11, [decisions.md](decisions.md) S16. (Earlier, 2026-12-13: three models, Foundation-sec in the background, S11.)

**2026-12-14.** Containment on the 50 fixed cases: E4B 94 %, E2B 86 %, Foundation-sec 52 % (laptop); Foundation-sec
therefore stays a background model. A Q4_0 file was made from the publisher's `Q8_0` (sha256 `ea401b43ee9e7960...`,
checked against the published value) with `llama-quantize --allow-requantize` of llama.cpp `2fff9e6`: 4.66 GB, sha256
`fe9e9e54cedb0e0da84f568b6287d43843a8076df4e19780bbed4d74635fde1c`.

Quality against the Q4_K_M file in use (same fixed cases; laptop GPU, except that the reviewer and mapping rows of
Q4_K_M were measured on the laptop processor):

| Job | Q4_K_M (in use) | Q4_0 (converted) |
|---|---|---|
| Second look: planted events caught / harmless raised | 50 % / 27 % | 80 % / 48 % |
| Reviewer: agrees with right / does not agree with wrong | 70 % / 84 % | 48 % / 100 % |
| Technique mapping: proposed expected / expected found | 35 % / 55 % | 41 % / 53 % |
| Configuration review: weaknesses found / other lines criticised | 50 % / 9 | 75 % / 12 |
| Script triage: bad lines found / answers passing | 57 % / 50 % | 43 % / 40 % |
| Indicators: found / returned that are planted | 62 % / 89 % | 54 % / 70 % |
| Advisories exactly right; questions answered | 50 %; 100 % | 60 %; 100 % |

On the Pi 5 (2026-12-14): reading 14.6 tokens/s against 6.5 (2.2 times faster), writing unchanged at 1.55, first words
after 60 s against 134 s, a full test-case answer 96 s against 140 to 145 s; format correct in 75 % of the 12 cases
against 83 %.

It is more suspicious rather than better: it catches more and raises more false concerns, and agrees less with right
hypotheses. **Not adopted:** still too slow to change what it can be used for, and less often in agreement with right hypotheses.

