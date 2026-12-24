#!/usr/bin/env python3
"""On-target checks that are not E-rows: log novelty (R6), key inventory (R16), Foundation-sec second opinion (R7).
  python3 original/workflows/vm_extra.py novelty|inventory|second     # QNX VM via ssh 127.0.0.1:2222, one model resident at a time"""
import json, os, subprocess, sys, time, urllib.request
# the VM key: SQ_VM_KEY, else the documented name, else the name used when the project was developed
VMKEY = os.environ.get("SQ_VM_KEY") or next((k for k in (os.path.expanduser("~/.ssh/sq_vm_ed25519"), os.path.expanduser("~/.ssh/sq_vm_new")) if os.path.exists(k)), os.path.expanduser("~/.ssh/sq_vm_ed25519"))
K = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-i", VMKEY, "-p", "2222"]
D = "/mydata/sentinel"
BASE = f"export SQ_LAPTOP=10.0.2.2 SQ_UPLINK=10.0.2.2:7443 SQ_RULES={D}/run/sentinel-rules.vm.json; "
def sh(c, t=900):
    r = subprocess.run(["ssh", *K, "root@127.0.0.1", c], capture_output=True, text=True, timeout=t); return r.stdout + r.stderr
def events(n="incidents", k=200): return json.load(urllib.request.urlopen(f"http://127.0.0.1:8088/api/events/{n}?n={k}", timeout=10))
def restart(env): return sh(f"{BASE}export {env}; {D}/scripts/start-vehicle.sh stop >/dev/null 2>&1; {D}/scripts/start-vehicle.sh start; {D}/scripts/start-vehicle.sh rebaseline >/dev/null 2>&1")
what = sys.argv[1]
if what == "inventory":
    restart("SQ_NO_LLM=1"); time.sleep(3); o = sh(f"{D}/bin/pqc-inventory -s {D}/run/state 2>&1"); print(o)
elif what == "novelty":
    restart("SQ_NO_LLM=1 SQ_LNV_LEARN_S=20"); time.sleep(25)
    before = len([e for e in events() if e.get("kind") == "log_novelty"])
    subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-p", "2222", "nosuchuser_novelty@127.0.0.1", "true"], capture_output=True, timeout=60)
    t0 = time.time(); new = []
    while time.time() - t0 < 45 and len(new) <= before:
        time.sleep(3); new = [e for e in events() if e.get("kind") == "log_novelty"]
    print("PASS" if len(new) > before else "FAIL", "R6 log_novelty incidents:", len(new), "|", (new[-1]["msg"][:150] if new else ""))
elif what == "second":
    print(restart("SQ_NO_LLM=1 SQ_LLM2_MODEL=/data/models/foundation-sec-1.1-8b-instruct-q4_k_m.gguf SQ_LLM2_MEM=8192")[-300:])
    t0 = time.time()
    while time.time() - t0 < 900:
        if '"ok"' in sh("cd /tmp && toybox wget -q -O - http://127.0.0.1:8081/health 2>/dev/null || curl -s http://127.0.0.1:8081/health"): break
        time.sleep(10)
    print(f"model ready after {time.time() - t0:.0f} s")
    sh("true"); subprocess.run(["python3", "-I", os.path.join(os.path.dirname(__file__), "..", "sim", "inject_prompt.py"), "--dst", "127.0.0.1:30509"], capture_output=True)
    print(sh(f"{D}/scripts/start-vehicle.sh advise")[-400:])
    t0 = time.time(); print(sh(f"{D}/scripts/start-vehicle.sh advise2")[-900:]); print(f"second opinion took {time.time() - t0:.0f} s")
