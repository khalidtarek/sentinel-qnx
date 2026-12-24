#!/usr/bin/env python3
"""The Pi-plan pipeline on the QNX VM (E13): detector -> queue -> triage -> model manager -> deeper model -> gate
(dry run, approval, freeze, protected targets) -> signed audit chain -> off-box alarms -> operator CLI -> cloud relay.
  python3 original/workflows/pipeline_vm.py        # VM from run-qemu.sh with SQ_VM_NIC2=1, models in /data/models, already deployed
The 8 GB VM cannot hold the Gemma E4B analyst next to the watcher, so Qwen3-4B stands in for both deeper roles."""
import argparse, json, os, subprocess, sys, tempfile, time, urllib.request
# the VM key: SQ_VM_KEY, else the documented name, else the name used when the project was developed
VMKEY = os.environ.get("SQ_VM_KEY") or next((k for k in (os.path.expanduser("~/.ssh/sq_vm_ed25519"), os.path.expanduser("~/.ssh/sq_vm_new")) if os.path.exists(k)), os.path.expanduser("~/.ssh/sq_vm_ed25519"))

# The same checks against the real board:
#   python3 original/workflows/pipeline_vm.py --pi            (models in /mydata/models; the uplink goes through ssh -R)
_ap = argparse.ArgumentParser(); _ap.add_argument("--pi", action="store_true")
_ap.add_argument("--real", action="store_true", help="on the VM, the real line-up (Gemma E4B analyst, Foundation-sec specialist): boot it with SQ_VM_RAM=11G")
_ap.add_argument("--pair", action="store_true", help="SQ_PAIR=1: the watcher does the analyst jobs, the specialist gives the second opinion")
_ap.add_argument("--duo", action="store_true", help="SQ_PAIR=analyst: watcher and analyst only; the analyst also does the background jobs")
ARGS = _ap.parse_args()
REAL = ARGS.pi or ARGS.real

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import vm_common   # noqa: E402
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
K = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
K += ["-i", os.path.join(ROOT, "keys", "pi_ed25519")] if ARGS.pi else ["-i", VMKEY, "-p", "2222"]
PIADDR = os.environ.get("SQ_PI_ADDR", "10.0.0.2")               # the board's address (direct cable), and ours as it sees us:
TARGET = "root@" + PIADDR if ARGS.pi else "root@127.0.0.1"      # SQ_LAPTOP, both set differently on a home router
HOSTIP = PIADDR if ARGS.pi else "127.0.0.1"                      # dashboard and SOME/IP port as this machine reaches them
ME = os.environ.get("SQ_LAPTOP", "10.0.0.10") if ARGS.pi else "10.0.2.2"                          # this machine as the vehicle sees it
UPLINK = "127.0.0.1:7443" if ARGS.pi else "10.0.2.2:7443"
D = "/mydata/sentinel"
M = "/mydata/models" if ARGS.pi else "/data/models"
DEEP = "gemma-4-E4B_q4_0-it.gguf" if REAL else "Qwen3-4B-Instruct-2507-Q4_K_M.gguf"
SPEC = "foundation-sec-1.1-8b-instruct-q4_k_m.gguf" if REAL else DEEP
ENV = (f"export SQ_LAPTOP={ME} SQ_UPLINK={UPLINK} SQ_RULES={D}/run/sentinel-rules.vm.json " + ("" if ARGS.pi else f"SQ_PF_CONF={D}/run/pf.vm.conf ") + f"SQ_PIPELINE=1 SQ_PIPELINE_S=100000 SQ_AUDIT_S=20 "
       f"SQ_MODELS_DIR={M} SQ_WATCHER={M}/gemma-4-E2B_q4_0-it.gguf SQ_ANALYST={M}/{DEEP} SQ_SPECIALIST={M}/{SPEC} "
       # the 16 GB board uses the defaults; an 11 GB VM holds watcher + one of E4B / Foundation-sec; 8 GB holds neither
       + ("" if ARGS.pi else "SQ_ANALYST_NEED=5800 SQ_SPECIALIST_NEED=5400 SQ_MIN_FREE_MB=200 SQ_ANALYST_CTX=4096 " if ARGS.real
          else "SQ_ANALYST_NEED=3000 SQ_SPECIALIST_NEED=3000 SQ_MIN_FREE_MB=300 SQ_ANALYST_CTX=4096 ")
       + "SQ_IDLE_UNLOAD_S=240 SQ_TEMPLATE_LEARN_S=20 SQ_VECTOR_S=5 SQ_BASELINE_N=5; " + ("export SQ_PAIR=1; " if ARGS.pair else "export SQ_PAIR=analyst; " if ARGS.duo else "export SQ_PAIR=0; "))   # no flag: the three-model line-up, as labelled
BG = "analyst" if ARGS.duo else "specialist"      # who does the background jobs in this line-up
AUTHOR, REVIEWER = ("watcher", "specialist") if ARGS.pair else ("analyst", "watcher")   # who writes the incident, who reviews it
ADMIN = f"SQ_STATE_DIR={D}/run/state LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib "
res = []

def sh(c, t=300, inp=None):
    try:
        r = subprocess.run(["ssh", *K, TARGET, c], capture_output=True, text=True, timeout=t, input=inp)
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "(timeout)"

def events(n, k=100):
    try: return json.load(urllib.request.urlopen(f"http://{HOSTIP}:8088/api/events/{n}?n={k}", timeout=10))
    except (OSError, ValueError): return []

def snap(n):
    try: return json.load(urllib.request.urlopen(f"http://{HOSTIP}:8088/api/{n}", timeout=10))
    except (OSError, ValueError): return {}

def wait(fn, secs, step=3):
    t0 = time.time()
    while time.time() - t0 < secs:
        v = fn()
        if v: return v
        time.sleep(step)
    return None

def row(name, ok, ev=""):
    res.append((name, ok, ev)); print(("PASS " if ok else "FAIL ") + name + "  " + str(ev)[:230], flush=True)

def gate(action, **params):
    q = json.dumps({"action": action, "params": params, "reason": "pipeline test"})
    return sh(f"{ADMIN}{D}/bin/gatectl request '{q}'", 60).strip()

def admin(*args):
    return sh(f"{ADMIN}{D}/bin/gatectl {' '.join(args)}", 60).strip()

def banned(ip):
    return ip in sh("pfctl -t sentinel_ban -T show", 60)

def role(name):
    return next((m for m in snap("models").get("models", []) if m.get("role") == name), {})

def attack(mode, count=3, dst=PIADDR + ":30509" if ARGS.pi else "127.0.0.1:30510"):
    subprocess.run([sys.executable, os.path.join(ROOT, "original", "sim", "attacker.py"), "--mode", mode, "--count", str(count), "--dst", dst], capture_output=True, timeout=60)

tmp = tempfile.mkdtemp(prefix="sq-pipe-")
if not ARGS.pi: sh(f"mkdir -p {D}/run; " + vm_common.pf_vm_cmd(D))
# ---------- start with the pipeline on ----------
sh(f"{D}/scripts/start-vehicle.sh stop >/dev/null 2>&1; cd {D}/run; rm -f state/*.json* advisor/*.json* audit.jsonl* tier1.enabled frozen gate/tier1.enabled gate/frozen gate/audit.jsonl* modeld.json; "
   f"pfctl -t sentinel_ban -T flush >/dev/null 2>&1; echo ok")
rules = json.load(open(os.path.join(ROOT, "original", "config", "sentinel-rules.json")))
for r in rules["rules"]: r["sources"] = sorted(set(r.get("sources", [])) | {ME})
sh(f"cat > {D}/run/sentinel-rules.vm.json", inp=json.dumps(rules))
o = sh(f"{ENV}{D}/scripts/start-vehicle.sh start", 200)
print(o[-900:])
ok = wait(lambda: role("watcher").get("state") == "ready" and role("embed").get("state") == "ready", 900, 5)
row("E13a modeld loads the watcher and the embedder (hash checked, sandboxed)", bool(ok), f"{snap('models').get('last')}")

# ---------- laptop side of the uplink ----------
if ARGS.pi:      # the board cannot dial into WSL: a reverse tunnel carries the uplink (ssh exits with this script)
    import atexit
    _tunnel = subprocess.Popen(["ssh", *K, "-N", "-o", "ExitOnForwardFailure=yes", "-R", "7443:127.0.0.1:7443", TARGET]); atexit.register(_tunnel.terminate)
pub = os.path.join(tmp, "vehicle.pub")
open(pub, "w").write(sh(f"LD_LIBRARY_PATH={D}/lib {D}/bin/hsmctl pub vehicle"))
rlog = os.path.join(tmp, "recv.log")
cloud_job = os.path.join(tmp, "cloud_job.json")
recv = subprocess.Popen([os.path.join(ROOT, "build", "uplink-recv"), "-k", os.path.join(ROOT, "keys", "backend_kem.key"), "-l", "127.0.0.1:7443",
                         "-V", pub, "-w", "8", "-c", cloud_job], stdout=open(rlog, "w"), stderr=subprocess.STDOUT)
got_link = wait(lambda: "HELLO mode=HYBRID" in open(rlog).read(), 60)

# the background specialist takes the deeper slot first; the escalation below then has to take it from it
ok = wait(lambda: role(BG).get("state") == "ready", 900, 10)
row(f"E13s with nothing to do, the background service loads the {BG} into the deeper slot", bool(ok), f"{snap('models').get('last')}")

# ---------- events -> detector -> queue ----------
attack("replay"); attack("unlock-while-driving"); time.sleep(2); attack("replay", dst=f"{HOSTIP}:30509")
q = wait(lambda: len(events("queue")) >= 2 and events("queue"), 60)
d = snap("detect")
row("E13b detectd turns the attacks into numbered, severity-scored queue records and notifications", bool(q) and bool(events("notify")),
    f"{len(q or [])} records, {len(events('notify'))} notifications, {d.get('templates')} templates")

# ---------- triage and the deeper model ----------
o = sh(f"{D}/scripts/secctl.sh pipeline", 3600)
jobs = events("jobs")
tri = next((j for j in jobs if j.get("job") == "triage"), {})
p = snap("pipeline")
row("E13c pipeline pass: guarded, retrieved, triaged by the watcher, answer checked against the schema and the evidence", tri.get("status") == "ok",
    f"status={tri.get('status')} {tri.get('why', '')} {round(tri.get('took_ms', 0) / 1000)} s; escalated={p.get('escalated')} wake={p.get('wake')}")
print(o[-600:])
if p.get("wake") in ("analyst", "specialist"):
    want = p["wake"]
    deep = next((j for j in jobs if j.get("job") in ("incident", "attack-map")), {})
    row("E13d the gate approves models.wake, modeld loads the deeper model, and that model answers", deep.get("status") == "ok" and "fallback" not in str(deep.get("model_slot")),
        f"{want}: job={deep.get('job')} status={deep.get('status')} slot={deep.get('model_slot')} {deep.get('why', '')} {round(deep.get('took_ms', 0) / 1000)} s")
    if want == "analyst":       # the reviewer checks the author's hypothesis; the author maps the techniques
        so = next((j for j in reversed(jobs) if j.get("job") == "second-opinion"), {}); am = next((j for j in reversed(jobs) if j.get("job") == "attack-map"), {})
        row("E13q a different model from the author gives the second opinion, and the author maps the techniques, with no swap in the decision path",
            so.get("status") == "ok" and so.get("model_slot") == REVIEWER and am.get("status") == "ok" and am.get("model_slot") == AUTHOR,
            f"second-opinion={so.get('status')}/{so.get('model_slot')} {round(so.get('took_ms', 0) / 1000)} s verdict={(so.get('answer') or {}).get('verdict')}, "
            f"attack-map={am.get('status')}/{am.get('model_slot')} {round(am.get('took_ms', 0) / 1000)} s")
    if want == "analyst":
        verdict = (so.get("answer") or {}).get("verdict"); again = [j for j in jobs if j.get("job") == "revise"]
        row("E13v the author looks again, once, only when the reviewer did not agree",
            len(again) == (0 if verdict in (None, "agree") else 1), f"reviewer: {verdict}; second pass: {[j.get('status') for j in again] or 'none'}")
else:
    r = gate("models.wake", slot=1)
    ok = wait(lambda: role("analyst").get("state") == "ready", 600, 5)
    row("E13d the gate approves models.wake and modeld loads the deeper model (triage did not ask: requested by hand)", bool(ok), f"{r} -> {role('analyst')}")

if p.get("wake") == "analyst" and not ARGS.pair:      # the analyst, loaded and idle, takes its own second look (S8)
    looked = any(j.get("job") == "sweep" and j.get("model_slot") == "analyst" and j.get("status") == "ok" for j in events("jobs"))
    state = sh(f"cat {D}/run/advisor/audit.json 2>/dev/null")
    row("E13u after an incident the analyst takes a second look at what was dismissed; the watcher never does",
        "upto_analyst" in state and not any(j.get("job") == "sweep" and j.get("model_slot") == "watcher" for j in events("jobs")),
        ("its answer is recorded" if looked else "nothing had been dismissed") + f"; {state.strip()[:120]}")

# ---------- the jobs nobody asks for (scheduled) ----------
ran = {}
for _ in range(4):
    sh(f"SQ_DIGEST_S=60 {D}/scripts/secctl.sh pipeline", 3600)
    ran = {j.get("job"): j for j in events("jobs") if j.get("job") in ("card", "digest", "indicators", "rules")}
    if ran.get("card") and ran.get("digest"): break
    time.sleep(30)
row("E13r jobs run by themselves on their triggers: an event card and the daily digest (period shortened) by the watcher",
    all(ran.get(n, {}).get("status") == "ok" and ran.get(n, {}).get("model_slot") == "watcher" for n in ("card", "digest")),
    ", ".join(f"{n}={v.get('status')}/{v.get('model_slot')} {round(v.get('took_ms', 0) / 1000)} s" for n, v in ran.items()) or "none ran")

# after the escalation the analyst idles out and the specialist returns for its background round
ok = wait(lambda: any(j.get("job") in ("sweep", "indicators", "config-review", "script-triage") and j.get("model_slot") == BG and j.get("status") == "ok" for j in events("jobs")), 1500, 15)
done = [f"{j.get('job')}={j.get('status')}/{j.get('model_slot')} {round(j.get('took_ms', 0) / 1000)} s" for j in events("jobs") if j.get("model_slot") == BG]
row(f"E13t the {BG} does background work on its own, never replaced by the watcher", bool(ok), ", ".join(done[-4:]) or "nothing ran")

# ---------- response tiers ----------
r = gate("respond.block_ip", target="10.0.3.99", severity=80, confidence=0.9, agree=1)
time.sleep(2)
row("E13e tier 1 starts in dry run: logged as 'would', nothing blocked", "dry run" in r and not banned("10.0.3.99"), r)
r = gate("respond.block_ip", target="10.0.3.98", severity=40, confidence=0.9, agree=1)
row("E13f tier 1 below the severity bar waits for a person", "pending" in r, r)
admin("enable-tier1")
r = gate("respond.block_ip", target="10.0.3.99", severity=80, confidence=0.9, agree=1)
ok = wait(lambda: banned("10.0.3.99"), 20, 2)
row("E13g after the operator enables tier 1 the same request blocks the address in pf", bool(ok), r)
admin("freeze")
r = gate("respond.block_ip", target="10.0.3.97", severity=90, confidence=0.95, agree=1)
time.sleep(2)
row("E13h freeze: the same kind of request is not executed", "pending" in r and not banned("10.0.3.97"), r)
admin("unfreeze")
r = gate("respond.block_ip", target=ME, severity=90, confidence=0.95, agree=1)
r2 = gate("respond.stop_service", target="sentineld", severity=90, confidence=0.95, agree=1)
row("E13i protected targets are refused whatever the confidence", "protected" in r and "protected" in r2, f"{r} | {r2}")
sh("echo planted > /tmp/sq-bad.bin")
r = gate("respond.quarantine_file", target="/tmp/sq-bad.bin", severity=90, confidence=0.95, agree=1)
pid = json.loads(r).get("id") if r.startswith("{") else None
still = "sq-bad" in sh("ls /tmp")
a = admin("approve", str(pid)) if pid else ""
ok = wait(lambda: "sq-bad.bin" not in sh("ls /tmp") and "sq-bad" in sh(f"ls {D}/run/quarantine"), 20, 2)
row("E13j tier 2 waits for approval, then the file is moved to quarantine (kept, not deleted)", bool(still and ok), f"{r} -> {a}")

# ---------- audit ----------
good = admin("audit")
sh(f"cp {D}/run/audit.jsonl /tmp/audit.bak; sed 's/10\\.0\\.3\\.99/10.0.3.11/' /tmp/audit.bak > {D}/run/audit.jsonl")
bad = admin("audit")
sh(f"cp /tmp/audit.bak {D}/run/audit.jsonl")
again = admin("audit")
row("E13k the audit chain verifies, one edited character breaks it", '"ok":true' in good and '"ok":false' in bad and '"ok":true' in again, f"{good} | edited: {bad}")

# ---------- off-box ----------
time.sleep(6)
log = open(rlog).read()
row("E13l the laptop receives the audit head with the telemetry and shows the vehicle's alerts", bool(got_link) and "audit_head" in log and ('"alerts":' in log),
    next((l for l in log.splitlines() if "ALERT" in l), log.splitlines()[-1][:200] if log else "no frames"))
upid = sh(f"cat {D}/run/uplinkd.pid").strip()
sh(f"kill -STOP {upid}")
ok = wait(lambda: "heartbeat lost" in open(rlog).read(), 30, 2)
sh(f"kill -CONT {upid}")
row("E13m the laptop raises an alarm when the vehicle goes silent", bool(ok), f"uplinkd pid {upid} paused")

# ---------- operator CLI and cloud ----------
o = sh(f"{D}/scripts/secctl.sh ask 'Which source should I worry about most, and why?'", 400)
ask = next((j for j in reversed(events("jobs")) if j.get("job") == "ask"), {})
row("E13n secctl ask: an answer from the events, with event IDs that exist", ask.get("status") == "ok", o.replace("\n", " "))
r = gate("cloud.analyze")
pid = json.loads(r).get("id") if r.startswith("{") else None
waiting = "pending" in r and not os.path.exists(cloud_job)
if pid: admin("approve", str(pid))
ok = wait(lambda: os.path.exists(cloud_job), 30, 2)
row("E13o cloud analysis leaves the vehicle only after a person approves it, inside the hybrid uplink", bool(waiting and ok), f"{r} -> job file {'received' if ok else 'missing'}")

# ---------- thermal and idle ----------
if ARGS.duo:       # both stay loaded: the analyst has the background work
    time.sleep(270)
    row("E13p the analyst stays loaded for its background work", role("analyst").get("state") == "ready", f"{snap('models').get('last')}")
else:
    ok = wait(lambda: not role("analyst").get("state") == "ready", 330, 10)     # the specialist stays: it has background work
    row("E13p the analyst is unloaded after being idle", bool(ok), snap("models").get("last"))

recv.terminate()
fails = [x for x in res if not x[1]]
print(f"\n{len(res) - len(fails)}/{len(res)} checks passed; files in {tmp}")
sys.exit(1 if fails else 0)
