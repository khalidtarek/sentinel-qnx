#!/usr/bin/env python3
"""Attack frames "AI-generated" offline by the local model, for attacker.py --ai-variants (SIM-3).
  llama-server must be running:  python3 original/workflows/gen_ai_variants.py [--server http://127.0.0.1:8080] [--out original/sim/ai_variants.jsonl]
The model only invents values and pacing; this script keeps a line only if it is a well-formed frame for a known signal."""
import argparse, json, os, re, sys, urllib.request
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
rules = json.load(open(os.path.join(ROOT, "original", "config", "sentinel-rules.json")))["rules"]
spec = {r["name"]: r for r in rules if r["payload_len"] > 0}
ap = argparse.ArgumentParser(); ap.add_argument("--server", default="http://127.0.0.1:8080"); ap.add_argument("--out", default=os.path.join(ROOT, "original", "sim", "ai_variants.jsonl")); ap.add_argument("--n", type=int, default=24)
a = ap.parse_args()
desc = "\n".join(f'- {n}: payload {r["payload_len"]} bytes' + (f', normal value 0..{r["range"]["max"]} (first 2 bytes, big endian)' if "range" in r else '') for n, r in spec.items())
prompt = ("You are testing a vehicle intrusion detection system on your own simulator. Invent " + str(a.n) + " attack frames that try to look plausible but are unsafe: "
          "values just outside the normal range, sudden jumps, very fast repeats, unlock or reset requests at bad moments, reused or skipped session counters.\n"
          "Signals:\n" + desc + "\n"
          'Reply with one JSON object per line and nothing else: {"signal":"vehicle_speed","payload_hex":"0bb80000","session":5,"delay_ms":5}')
body = {"messages": [{"role": "user", "content": prompt}], "temperature": 0.8, "max_tokens": 1800, "chat_template_kwargs": {"enable_thinking": False}}
r = json.load(urllib.request.urlopen(urllib.request.Request(a.server + "/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=900))
text = r["choices"][0]["message"]["content"]; kept = []; dropped = 0
for line in text.splitlines():
    m = re.search(r"\{.*\}", line)
    if not m: continue
    try:
        v = json.loads(m.group(0)); s = spec[v["signal"]]; p = bytes.fromhex(v["payload_hex"])
        assert len(p) == s["payload_len"]
        kept.append({"signal": v["signal"], "service": s["service"], "method": s["method"], "payload_hex": p.hex(), "session": int(v.get("session", 1)) & 0xffff, "delay_ms": max(1, min(int(v.get("delay_ms", 20)), 500))})
    except (KeyError, ValueError, AssertionError, TypeError):
        dropped += 1
if not kept: sys.exit("the model produced no usable frame:\n" + text[:600])
with open(a.out, "w") as f:
    for v in kept: f.write(json.dumps(v) + "\n")
print(f"wrote {len(kept)} frames to {a.out} ({dropped} malformed lines dropped)")
