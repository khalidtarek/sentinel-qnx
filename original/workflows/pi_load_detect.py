#!/usr/bin/env python3
"""Does the detector keep up while the models generate flat out? Normal ECU traffic for 60 s with the watcher and the
specialist both writing on the board; expected: every frame accepted, none dropped, no TIMING incident for the ECU.
A behavioural check, not a timing trace.   python3 original/workflows/pi_load_detect.py"""
import json, os, subprocess, sys, time, urllib.request
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADDR = os.environ.get("SQ_PI_ADDR", "10.0.0.2"); ME = os.environ.get("SQ_LAPTOP", "10.0.0.10"); S = "/mydata/sentinel"
SECOND = sys.argv[1] if len(sys.argv) > 1 else "foundation-sec-1.1-8b-instruct-q4_k_m.gguf"      # the model beside E2B
K = ["-i", os.path.join(ROOT, "keys", "pi_ed25519"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
     "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15"]
def sh(c, t=600, inp=None):
    r = subprocess.run(["ssh", *K, "root@" + ADDR, c], input=inp, capture_output=True, text=True, timeout=t); return r.stdout + r.stderr
def api(p): return json.load(urllib.request.urlopen(f"http://{ADDR}:8088{p}", timeout=10))

rules = json.load(open(os.path.join(ROOT, "original", "config", "sentinel-rules.json")))
for r in rules["rules"]: r["sources"] = sorted(set(r.get("sources", [])) | {ME})
sh(f"mkdir -p {S}/run && cat > {S}/run/sentinel-rules.vm.json", inp=json.dumps(rules))
sh(f"export SQ_LAPTOP={ME} SQ_RULES={S}/run/sentinel-rules.vm.json SQ_NO_LLM=1; {S}/scripts/start-vehicle.sh stop </dev/null >/dev/null 2>&1; "
   f"{S}/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1")
run = (f"LD_LIBRARY_PATH={S}/lib:/proc/boot:/system/lib SQ_STATE_DIR=/tmp {S}/bin/sandbox-run -C 1-3 -S -u 1110 -m 9000 -p %d -- "
       f"{S}/bin/llama-server -m /mydata/models/%s -c 4096 -lm none -fit off -np 1 -t 3 --host 127.0.0.1 --port %d >/mydata/load-%d.log 2>&1 </dev/null &")
sh("(" + run % (5, "gemma-4-E2B_q4_0-it.gguf", 8091, 8091) + "); (" + run % (3, SECOND, 8092, 8092) + ")")
ok = False
try:
    for _ in range(90):
        if sh("curl -s -m 2 http://127.0.0.1:8091/health; curl -s -m 2 http://127.0.0.1:8092/health").count('"ok"') == 2: break
        time.sleep(3)
    else: sys.exit("the model servers did not become ready")
    ask = "(curl -s -m 600 http://127.0.0.1:%d/completion -d '{\"prompt\":\"Describe every part of a vehicle.\",\"n_predict\":%d,\"ignore_eos\":true}' >/dev/null 2>&1 </dev/null &)"
    sh(ask % (8091, 900) + "; " + ask % (8092, 400)); time.sleep(20)       # both past prompt reading and writing
    s0 = api("/api/sentinel"); t0 = api("/api/events/incidents?n=1")
    mark = sh("toybox date -u +%Y-%m-%dT%H:%M:%S").strip()
    load0 = sh("pidin -F '%a %A %J' | grep -c '[l]lama-server'").strip()
    subprocess.run([sys.executable, os.path.join(ROOT, "original", "sim", "ecu_sim.py"), "--src", "0.0.0.0", "--dst", ADDR + ":30509", "--seconds", "60"],
                   capture_output=True, timeout=120)
    time.sleep(2)
    s1 = api("/api/sentinel")
    timing = [e for e in api("/api/events/incidents?n=300") if e.get("ts", "") >= mark and e.get("kind") == "TIMING"]
    temp = sh("cat /dev/thermal | cut -d' ' -f1").strip()
    acc, drop = s1.get("accepted", 0) - s0.get("accepted", 0), s1.get("dropped", 0) - s0.get("dropped", 0)
    ok = acc > 0 and drop == 0 and not timing
    print(("PASS " if ok else "FAIL ") + f"60 s of normal traffic with two models writing: accepted {acc}, dropped {drop}, TIMING {len(timing)}, "
          f"servers {load0}, temperature {temp} C")
finally:
    sh("pidin -F '%a %A' | grep '[l]lama-server .*--port 809[12]' | while read -r p _; do kill $p; done; rm -f /mydata/load-809[12].log")
sys.exit(0 if ok else 1)
