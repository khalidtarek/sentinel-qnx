#!/usr/bin/env python3
"""30-minute soak of the resident model on the Pi 5: speed, temperature and free memory over time.
  python3 original/workflows/pi_soak.py [model file] [minutes] [threads]   # model in /mydata/models on the board
The server runs as in production (sandbox-run, uid 1110, 3 threads by default). Stops early at 80 C. Writes one JSON record
to original/bench/results/."""
import json, os, subprocess, sys, time, urllib.request
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODEL = sys.argv[1] if len(sys.argv) > 1 else "gemma-4-E2B_q4_0-it.gguf"
MINUTES = float(sys.argv[2]) if len(sys.argv) > 2 else 30
THREADS = int(sys.argv[3]) if len(sys.argv) > 3 else 3
PI = os.environ.get("SQ_PI", "root@" + os.environ.get("SQ_PI_ADDR", "10.0.0.2")); S = "/mydata/sentinel"; PORT = 8090
O = ["-i", os.path.join(ROOT, "keys", "pi_ed25519"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
     "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15"]
def sh(c): return subprocess.run(["ssh", *O, PI, c], capture_output=True, text=True, timeout=120).stdout.strip()
def temp():
    try: return float(sh("cat /dev/thermal").split()[0])
    except (ValueError, IndexError): return None
def free(): return sh("pidin info | grep -o 'FreeMem:[^ ]*'").split(":")[-1]
PROMPT = ("You explain vehicle security incidents to an operator. Incidents: 14 REPLAY frames from 10.0.0.66 on service 0x1234; "
          "the address was banned after 0.2 s; an unlock request was refused while the vehicle drove at 50 km/h. "
          "Say what happened, what was done and what to check next.\n")
rec = {"kind": "soak", "model_file": MODEL, "minutes_asked": MINUTES, "threads": THREADS, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
       "board": sh("pidin info | grep -m1 -o 'Cortex-A76 [0-9]*MHz'; uname -v").replace("\n", ", "),
       "idle": {"temp_c": temp(), "free": free()}, "samples": []}
sh(f"cd {S} || exit 1; LD_LIBRARY_PATH={S}/lib:/proc/boot:/system/lib bin/sandbox-run -S -u 1110 -m 14000 -- bin/llama-server -m /mydata/models/{MODEL} "
   f"-lm none -fit off -np 1 -t {THREADS} -c 4096 --host 127.0.0.1 --port {PORT} >/mydata/bench-server.log 2>&1 </dev/null & echo $! >/mydata/bench-server.pid")
tunnel = subprocess.Popen(["ssh", *O, "-N", "-o", "ExitOnForwardFailure=yes", "-L", f"{PORT}:127.0.0.1:{PORT}", PI])
try:
    t0 = time.time()
    while True:
        try:
            if b'"ok"' in urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=5).read(): break
        except OSError: pass
        if time.time() - t0 > 900: sys.exit("server not ready after 900 s: " + sh("tail -5 /mydata/bench-server.log"))
        time.sleep(3)
    rec["load_s"] = round(time.time() - t0); rec["loaded"] = {"temp_c": temp(), "free": free()}
    start = time.time(); stop = "time"
    while time.time() - start < MINUTES * 60:
        req = json.dumps({"prompt": PROMPT, "n_predict": 160, "temperature": 0.2, "cache_prompt": False, "ignore_eos": True}).encode()
        t = time.time()
        r = json.load(urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{PORT}/completion", req, {"Content-Type": "application/json"}), timeout=600))
        x = {"at_s": round(time.time() - start), "took_s": round(time.time() - t, 1), "gen_tok_s": round(r["timings"]["predicted_per_second"], 2),
             "prompt_tok_s": round(r["timings"]["prompt_per_second"], 1), "temp_c": temp()}
        if len(rec["samples"]) % 10 == 0: x["free"] = free()
        rec["samples"].append(x); print(json.dumps(x), flush=True)
        if x["temp_c"] is not None and x["temp_c"] >= 80: stop = "80 C"; break
    g = [x["gen_tok_s"] for x in rec["samples"]]; temps = [x["temp_c"] for x in rec["samples"] if x["temp_c"] is not None]
    n = max(1, len(g) // 10)
    rec["end"] = {"temp_c": temp(), "free": free()}
    rec["summary"] = {"stopped_by": stop, "minutes": round((time.time() - start) / 60, 1), "requests": len(g), "gen_tok_s_first": round(sum(g[:n]) / n, 2),
                      "gen_tok_s_last": round(sum(g[-n:]) / n, 2), "gen_tok_s_min": min(g), "temp_c_max": max(temps) if temps else None}
    print(json.dumps(rec["summary"]))
    p = os.path.join(ROOT, "original", "bench", "results", time.strftime("%Y%m%d-%H%M") + f"-pi-soak-{THREADS}t-{MODEL}.json")
    json.dump(rec, open(p, "w"), indent=1); print("wrote", p)
finally:
    tunnel.kill()
    sh("kill $(cat /mydata/bench-server.pid) 2>/dev/null; rm -f /mydata/bench-server.pid")
