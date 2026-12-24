#!/usr/bin/env python3
"""Failure drills (C16/R4) against the QNX VM: each drill breaks something and checks the system's answer.
  python3 original/workflows/drills_vm.py            # uses ssh root@127.0.0.1 -p 2222 -i ~/.ssh/sq_vm_new, dashboard on 127.0.0.1:8088
  python3 original/workflows/drills_vm.py --pi       # the board (keys/pi_ed25519); every file a drill edits is restored"""
import atexit, json, os, socket, subprocess, sys, threading, time, urllib.request
# the VM key: SQ_VM_KEY, else the documented name, else the name used when the project was developed
VMKEY = os.environ.get("SQ_VM_KEY") or next((k for k in (os.path.expanduser("~/.ssh/sq_vm_ed25519"), os.path.expanduser("~/.ssh/sq_vm_new")) if os.path.exists(k)), os.path.expanduser("~/.ssh/sq_vm_ed25519"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import vm_common   # noqa: E402
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PI = "--pi" in sys.argv
K = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
K += ["-i", os.path.join(ROOT, "keys", "pi_ed25519")] if PI else ["-i", VMKEY, "-p", "2222"]
PIADDR = os.environ.get("SQ_PI_ADDR", "10.0.0.2")
HOST = "root@" + PIADDR if PI else "root@127.0.0.1"
ME = os.environ.get("SQ_LAPTOP", "10.0.0.10") if PI else "10.0.2.2"          # this machine as the vehicle sees it
DASH = f"http://{PIADDR}:8088" if PI else "http://127.0.0.1:8088"
SRC, IDS = ("0.0.0.0", f"{PIADDR}:30509") if PI else ("127.0.0.1", "127.0.0.1:30509")
MODELS = "/mydata/models" if PI else "/data/models"
OWN = PIADDR if PI else "10.0.2.15"                                          # the vehicle's own bus address
D = "/mydata/sentinel"
ENV = (f"export SQ_LAPTOP={ME} SQ_UPLINK={ME}:7443 SQ_RULES={D}/run/sentinel-rules.vm.json " + ("" if PI else f"SQ_PF_CONF={D}/run/pf.vm.conf ")
       + f"SQ_LLM_MODEL={MODELS}/gemma-4-E2B_q4_0-it.gguf SQ_LLM_MEM=8192; ")
def sh(c, t=900):   # a start hashes a 3 GB model first: minutes when the host disk is busy
    r = subprocess.run(["ssh", *K, HOST, c], capture_output=True, text=True, timeout=t); return r.stdout + r.stderr
if not PI: sh(f"mkdir -p {D}/run; " + vm_common.pf_vm_cmd(D))
_rules = json.load(open(os.path.join(ROOT, "original", "config", "sentinel-rules.json")))
for _r in _rules["rules"]: _r["sources"] = sorted(set(_r.get("sources", [])) | {ME})
subprocess.run(["ssh", *K, HOST, f"mkdir -p {D}/run && cat > {D}/run/sentinel-rules.vm.json"], input=json.dumps(_rules), text=True, timeout=120)
def events(n="incidents", k=60):
    return json.load(urllib.request.urlopen(DASH + f"/api/events/{n}?n={k}", timeout=10))
res = []
def row(name, ok, ev): res.append((name, ok, ev)); print(("PASS " if ok else "FAIL ") + name + "  " + ev, flush=True)
def skip(name, why): print("SKIP " + name + "  " + why, flush=True)

# Every file a drill edits is put back even when the script stops half way (on the board these are its real files).
sh("rm -f /tmp/keys.orig /tmp/profile.orig /tmp/qkeys.orig /tmp/qkeys.none /tmp/post_startup.sh.orig /tmp/gate-catalog.orig")
@atexit.register
def restore():
    r, u = "/data/home/root", "/data/home/qnxuser"
    sh(f"[ -f /tmp/keys.orig ] && cp -p /tmp/keys.orig {r}/.ssh/authorized_keys; [ -f /tmp/profile.orig ] && cp -p /tmp/profile.orig {r}/.profile; "
       f"[ -f /tmp/qkeys.orig ] && cp -p /tmp/qkeys.orig {u}/.ssh/authorized_keys; [ -f /tmp/qkeys.none ] && rm -f {u}/.ssh/authorized_keys; "
       f"[ -f /tmp/post_startup.sh.orig ] && cp /tmp/post_startup.sh.orig /usr/etc/startup/post_startup.sh; "
       f"[ -f /tmp/gate-catalog.orig ] && cp /tmp/gate-catalog.orig {D}/etc/gate-catalog.json; "
       "rm -f /tmp/drillkey /tmp/drillkey.pub /tmp/keys.orig /tmp/profile.orig /tmp/qkeys.orig /tmp/qkeys.none /tmp/post_startup.sh.orig /tmp/gate-catalog.orig /data/drill-miner; "
       "toybox date -u " + time.strftime("%m%d%H%M%Y.%S", time.gmtime()) + " >/dev/null")

# D1 llama-server killed: advisor must still answer (canned) fast
def up(n): return f"up    {n}" in sh(f"{D}/scripts/start-vehicle.sh status")
if not up("llama-server"):      # whatever ran before (e2e leaves the stack without a model): start the stack this drill needs
    sh(f"{ENV}{D}/scripts/start-vehicle.sh stop >/dev/null; {D}/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1", 900)
sh("i=0; while ! curl -s -m 2 http://127.0.0.1:8080/health | grep -q ok; do sleep 5; i=$((i+1)); [ $i -gt 120 ] && break; done", 700)
was_up = up("llama-server") and "ok" in sh("curl -s -m 2 http://127.0.0.1:8080/health")   # an old log line proves nothing
sh("slay -f -s SIGKILL llama-server; sleep 1"); t0 = time.time(); o = sh(f"{ENV}{D}/scripts/start-vehicle.sh advise"); dt = time.time() - t0
row("D1 llama-server crashed (SIGKILL): advisor falls back to canned text", was_up and ("The IDS dropped" in o or "No intrusion" in o) and dt < 10, f"{dt:.1f} s, mode canned; the server was {'up' if was_up else 'NOT up'} before the kill")
# D2 supervised daemons killed: restarted and alarm raised
for n in ("sentineld", "gated", "pfband", "collectord"):
    before = len([e for e in events() if e.get("kind") == "service_restarted" and n in e.get("msg", "")])
    sh(f"kill $(cat {D}/run/{n}.pid)"); t0 = time.time(); ok = False
    while time.time() - t0 < 20:
        time.sleep(1.5)
        if up(n) and len([e for e in events() if e.get("kind") == "service_restarted" and n in e.get("msg", "")]) > before: ok = True; break
    row(f"D2 {n} killed: supervisor restarts it and raises service_restarted", ok, f"{time.time() - t0:.1f} s")
# D3 IDS still correct after its restart
o = sh(f"{D}/scripts/start-vehicle.sh status"); row("D3 all supervised daemons up after the drills", all(f"up    {n}" in o for n in ("hsmd", "pfband", "sentineld", "gated", "memwatchd", "collectord", "otad", "dashd")), o.replace("\n", "; ")[:90])
# D4 wrong model hash: llama-server must not start
sh(f"mkdir -p {MODELS}/bad && head -c 1000000 {MODELS}/gemma-4-E2B_q4_0-it.gguf > {MODELS}/bad/gemma-4-E2B_q4_0-it.gguf")
o = sh(f"{ENV}export SQ_LLM_MODEL={MODELS}/bad/gemma-4-E2B_q4_0-it.gguf; {D}/scripts/start-vehicle.sh stop >/dev/null; {D}/scripts/start-vehicle.sh start | grep -i -E 'MISMATCH|llama'")
ev = [e for e in events() if e.get("kind") == "model_hash_mismatch"]
row("D4 model file with a wrong hash: llama-server not started, incident raised", "MISMATCH" in o and bool(ev) and not up("llama-server"), o.strip().splitlines()[0][:90] if o.strip() else "")
sh(f"rm -rf {MODELS}/bad")
# D5 planted startup script change is reported with its own kind (C14/R5)
sh(f"{ENV}{D}/scripts/start-vehicle.sh stop >/dev/null; {D}/scripts/start-vehicle.sh start >/dev/null; {D}/scripts/start-vehicle.sh rebaseline >/dev/null")
sh("cp /usr/etc/startup/post_startup.sh /tmp/post_startup.sh.orig; echo '# planted by drill' >> /usr/etc/startup/post_startup.sh"); t0 = time.time(); ok = False
while time.time() - t0 < 90 and not ok:
    time.sleep(5); ok = any(e.get("kind") == "startup_modified" and "post_startup" in e.get("msg", "") for e in events())
sh("cp /tmp/post_startup.sh.orig /usr/etc/startup/post_startup.sh")
row("D5 planted line in /usr/etc/startup/post_startup.sh reported as startup_modified (T1037)", ok, f"{time.time() - t0:.0f} s")
# D6 corrupted config: gated must fail closed (no gate, no actions), and the supervisor must give up with one alarm
sh(f"cp {D}/etc/gate-catalog.json /tmp/gate-catalog.orig; echo 'not json' > {D}/etc/gate-catalog.json; kill $(cat {D}/run/gated.pid)"); t0 = time.time(); ok = False
while time.time() - t0 < 30 and not ok:
    time.sleep(2); ok = any(e.get("kind") == "service_failed" and "gated" in e.get("msg", "") for e in events())
n_failed = len([e for e in events() if e.get("kind") == "service_failed" and "gated" in e.get("msg", "")])
o = sh(f"{ENV}{D}/scripts/start-vehicle.sh advise"); closed = "gate: (no reply)" in o or "requested" not in o
row("D6 corrupt gate catalog: gated stays down (fail closed), one service_failed alarm", ok and not up("gated") and closed, f"{time.time() - t0:.0f} s, alarms={n_failed}")
sh(f"cp /tmp/gate-catalog.orig {D}/etc/gate-catalog.json; {ENV}export SQ_NO_LLM=1; {D}/scripts/start-vehicle.sh stop >/dev/null; {D}/scripts/start-vehicle.sh start >/dev/null")   # the gate is under test, not the model
row("D6b restored config: stack healthy again", up("gated") and up("sentineld"), "")
# D7 throttle (mbox-bcm does not exist on QEMU: the collector reads a test command instead)
sh(f"{D}/scripts/start-vehicle.sh stop >/dev/null; echo 0x0 > /tmp/throttle; {ENV}export SQ_NO_LLM=1 SQ_MBOX_THROTTLED_CMD='cat /tmp/throttle'; {D}/scripts/start-vehicle.sh start >/dev/null")
time.sleep(12); before = len([e for e in events() if e.get("kind") == "throttled"]); sh("echo 0x50005 > /tmp/throttle"); t0 = time.time(); ok = False
while time.time() - t0 < 40 and not ok:
    time.sleep(3); ok = len([e for e in events() if e.get("kind") == "throttled"]) > before
row("D7 throttle flag set: collectord raises a throttled incident", ok, f"{time.time() - t0:.0f} s")

def frames(seconds, start):
    subprocess.run([sys.executable, os.path.join(ROOT, "original", "sim", "ecu_sim.py"), "--src", SRC, "--dst", IDS, "--seconds", str(seconds),
                    "--start-session", str(start)], capture_output=True, timeout=seconds + 30)
def sentinel():
    time.sleep(1.5); return json.load(urllib.request.urlopen(DASH + "/api/sentinel", timeout=10))
def gate(action, **p):
    return sh(f"SQ_STATE_DIR={D}/run/state LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib {D}/bin/gatectl request '{json.dumps({'action': action, 'params': p, 'reason': 'drill'})}'", 60).strip()

# D8 the clock jumps (a Pi 5 boots without one, and somebody may set it while the vehicle runs): timers are monotonic
sh(f"{D}/scripts/start-vehicle.sh stop >/dev/null; {ENV}export SQ_NO_LLM=1; {D}/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1", 300); time.sleep(3)
def setclock(epoch):
    sh("toybox date -u " + time.strftime("%m%d%H%M%Y.%S", time.gmtime(epoch)) + " >/dev/null")
s0 = sentinel(); queued = gate("pf.ban_ip", ip="10.0.3.77", ttl_s=600)
setclock(time.time() + 3 * 86400); frames(4, 1000)
s1 = sentinel(); listed = sh(f"SQ_STATE_DIR={D}/run/state LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib {D}/bin/gatectl list", 60)
setclock(time.time() - 3 * 86400); frames(4, 2000)
s2 = sentinel(); setclock(time.time())
acc, drop = s2.get("accepted", 0) - s0.get("accepted", 0), s2.get("dropped", 0) - s0.get("dropped", 0)
row("D8 clock set 3 days ahead, then back: the detector keeps accepting normal traffic and a waiting approval is not expired", acc > 300 and drop == 0 and "pending" in queued and "10.0.3.77" in listed,
    f"accepted +{acc}, dropped +{drop}; pending after the jump: {'10.0.3.77' in listed}")

# D9 the disk holding the audit log is full: nothing above tier 0 is executed, detection goes on
V = "/mydata/drill-full" if PI else "/data/drill-full"
sh(f"{D}/scripts/start-vehicle.sh stop >/dev/null; rm -f {V}.img; dd if=/dev/zero of={V}.img bs=1024k count=4 2>/dev/null; "
   f"(devb-loopback loopback fd={V}.img,prefix=sqfull >/dev/null 2>&1 &); waitfor /dev/sqfull0 10; {D}/bin/mkqnx6fs -q /dev/sqfull0; mkdir -p {V}; mount -t qnx6 /dev/sqfull0 {V}", 90)
sh(f"{ENV}export SQ_NO_LLM=1 SQ_AUDIT_DIR={V}; {D}/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1", 300); time.sleep(3)
good = gate("respond.block_ip", target="10.0.3.78", severity=90, confidence=0.95, agree=1)      # tier 1, dry run: allowed
mounted = "sqfull" in sh(f"mount | grep ' on {V} '")
if mounted: sh(f"dd if=/dev/zero of={V}/filler bs=4k count=4096 2>/dev/null; sync", 120)   # bounded: the volume has 4 MB
for _ in range(40 if mounted else 0):                 # the audit file's last block still has room: keep asking until the disk is really needed
    full = gate("respond.block_ip", target="10.0.3.79", severity=90, confidence=0.95, agree=1)
    if "cannot be written" in full: break
if not mounted: full = "the drill volume did not mount"
a0 = sentinel().get("accepted", 0); frames(4, 3000); a1 = sentinel().get("accepted", 0)
sh(f"rm -f {V}/filler; sync")
freed = gate("respond.block_ip", target="10.0.3.80", severity=90, confidence=0.95, agree=1)
row("D9 audit disk full: an action above tier 0 is refused, detection continues, service resumes when space returns",
    "allowed" in good and "audit log cannot be written" in full and a1 - a0 > 150 and "audit log cannot be written" not in freed, f"full: {full[:110]} | frames accepted while full +{a1 - a0}")
sh(f"{D}/scripts/start-vehicle.sh stop >/dev/null; umount {V}; for p in $(pidin -F '%a %A' | grep '[p]refix=sqfull' | while read -r a _; do echo $a; done); do kill $p; done; rm -rf {V}.img {V}", 90)
# ---- detections of the plan (D1 new source, D2/D7 outbound, D3 shell profile and ssh keys, D5 CPU)
def mark():     # the vehicle's own clock: only alerts raised after this moment count
    return sh("toybox date -u +%Y-%m-%dT%H:%M:%S").strip()
def since(m):
    return [e for e in events("incidents", 100) if e.get("ts", "") >= m]
def seen(kind, want, t, m):
    t0 = time.time()
    while time.time() - t0 < t:
        if any(e.get("kind") == kind and want in e.get("msg", "") for e in since(m)): return True, time.time() - t0
        time.sleep(3)
    return False, time.time() - t0
ROOTHOME = "/data/home/root"
U = "/data/home/qnxuser"
start = mark()
sh(f"{D}/scripts/start-vehicle.sh stop >/dev/null; rm -f {D}/baseline/known_logins {D}/pfband/known_logins; {ENV}export SQ_NO_LLM=1; {D}/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1; {D}/scripts/start-vehicle.sh rebaseline >/dev/null 2>&1", 400)
time.sleep(75)          # longer than the CPU-abuse window, so a noisy system process would show
quiet = [e for e in since(start) if e.get("kind") in ("new_login_source", "new_outbound", "cpu_abuse", "integrity_unreadable")]
row("D10 the operator's own logins and links raise none of the new alarms, and every watched file is readable", not quiet, "; ".join(e.get("msg", "") for e in quiet)[:150])

# a changed shell profile, then a key added for root: both are root-only or login-time files
m = mark()
sh(f"cp -p {ROOTHOME}/.profile /tmp/profile.orig; cp -p {ROOTHOME}/.ssh/authorized_keys /tmp/keys.orig; echo '# drill' >> {ROOTHOME}/.profile")
ok, dt = seen("startup_modified", ".profile", 90, m)
row("D11 a changed root shell profile is reported", ok, f"{dt:.0f} s")
m = mark()
sh(f"rm -f /tmp/drillkey /tmp/drillkey.pub; ssh-keygen -q -t ed25519 -N '' -f /tmp/drillkey; cat /tmp/drillkey.pub >> {ROOTHOME}/.ssh/authorized_keys")
ok, dt = seen("startup_modified", "authorized_keys", 90, m)
row("D12 a key added to root's authorized_keys (a root-only file) is reported", ok, f"{dt:.0f} s")
# log in from an address the vehicle has never seen (its own bus address, not the operator's). The image refuses root
# from anywhere but the operator, so an ordinary account is used.
sh(f"if [ -f {U}/.ssh/authorized_keys ]; then cp -p {U}/.ssh/authorized_keys /tmp/qkeys.orig; else touch /tmp/qkeys.none; fi; mkdir -p {U}/.ssh; "
   f"cat /tmp/drillkey.pub >> {U}/.ssh/authorized_keys; chown qnxuser {U}/.ssh {U}/.ssh/authorized_keys; chmod 600 {U}/.ssh/authorized_keys")
m = mark()
o = sh("ssh -i /tmp/drillkey -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null qnxuser@" + OWN + " echo in-ok </dev/null 2>&1", 90)
ok, dt = seen("new_login_source", OWN, 45, m)
row("D13 a successful login from an address never seen before is reported", ok and "in-ok" in o, f"{dt:.0f} s; login {'succeeded' if 'in-ok' in o else 'FAILED: ' + o.strip()[-60:]}")
sh(f"if [ -f /tmp/qkeys.orig ]; then cp -p /tmp/qkeys.orig {U}/.ssh/authorized_keys; else rm -f {U}/.ssh/authorized_keys; fi; rm -f /tmp/qkeys.orig")
sh(f"cp -p /tmp/keys.orig {ROOTHOME}/.ssh/authorized_keys; cp -p /tmp/profile.orig {ROOTHOME}/.profile; rm -f /tmp/drillkey /tmp/drillkey.pub /tmp/keys.orig /tmp/profile.orig")

# an unknown program keeps a core busy (a copy of the shell outside the system folders, not root)
m = mark()
sh("cp /system/bin/sh /data/drill-miner; chmod 755 /data/drill-miner")
sh(f"(SQ_STATE_DIR={D}/run/state {D}/bin/sandbox-run -S -u 1103 -g 1103 -- /data/drill-miner -c 'i=0; while [ $i -lt 100000000 ]; do i=$((i+1)); done' >/dev/null 2>&1 &) </dev/null >/dev/null 2>&1")
ok, dt = seen("cpu_abuse", "drill-miner", 100, m)
row("D14 an unknown program that keeps the CPU busy is reported", ok, f"{dt:.0f} s")
sh("slay -f -s SIGKILL drill-miner >/dev/null 2>&1; rm -f /data/drill-miner")

if PI:      # the board's Wi-Fi reaches the home router: a real host that is not one of the vehicle's peers
    gw = sh("netstat -rn -f inet | grep ^default").split()
    gw = gw[1] if len(gw) > 1 else ""
    if gw and sh(f"curl -s -m 8 -o /dev/null -w '%{{http_code}}' http://{gw}/").strip()[-3:] not in ("", "000"):
        m = mark()
        sh(f"(sleep 25 | curl -s -m 25 telnet://{gw}:80 >/dev/null 2>&1 &) </dev/null >/dev/null 2>&1")
        ok, dt = seen("new_outbound", f"{gw}:80", 45, m)
        row("D15 a connection opened to an address that is not a peer is reported", ok, f"{dt:.0f} s")
        ask = f"LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib {D}/bin/sandbox-run -S -u 1110 -g 1110 -- curl -s -m 8 -o /dev/null -w '%{{http_code}}' http://{gw}/ 2>/dev/null"
        as_models = sh(ask, 60).strip()[-3:]; as_root = sh(f"curl -s -m 8 -o /dev/null -w '%{{http_code}}' http://{gw}/", 60).strip()[-3:]
        row("D16 the models' user cannot open a connection off the vehicle; the same request as another user can", as_models in ("", "000") and as_root not in ("", "000"),
            f"uid 1110: http {as_models}; root: http {as_root}")
    else:
        skip("D15, D16", "no non-peer host answers from the board (needs its Wi-Fi)")
else:
    # a connection to somebody who is not a peer (the second network's host address)
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 9911)); srv.listen(1)
    m = mark()
    sh("(curl -s -m 25 http://10.0.3.2:9911/ >/dev/null 2>&1 &) </dev/null >/dev/null 2>&1")
    ok, dt = seen("new_outbound", "10.0.3.2:9911", 45, m); srv.close()
    row("D15 a connection opened to an address that is not a peer is reported", ok, f"{dt:.0f} s")
    # the models' user may not reach anybody (pf), although the same request by another user gets through
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 9912)); srv.listen(8)
    def serve():
        try:
            while True:
                c, _ = srv.accept(); c.sendall(b"HTTP/1.0 200 OK\r\n\r\nreached\n"); c.close()
        except OSError: pass
    threading.Thread(target=serve, daemon=True).start()
    ask = f"LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib {D}/bin/sandbox-run -S -u 1110 -g 1110 -- curl -s -m 8 http://10.0.3.2:9912/ 2>/dev/null; echo rc=$?"
    as_models = sh(ask, 60); as_root = sh("curl -s -m 8 http://10.0.3.2:9912/", 60); srv.close()
    row("D16 the models' user cannot open a connection off the vehicle; the same request as another user can", "reached" not in as_models and "reached" in as_root,
        f"uid 1110: {as_models.strip()[-20:]}; root: {as_root.strip()[:20]}")
# the dashboard has no login: the firewall must keep everyone but the operator away from it. The shipped rules do not
# name the VM's NAT address, so with them loaded this machine is a stranger.
def page(base=DASH):
    try: return urllib.request.urlopen(base + "/api/health", timeout=6).status
    except OSError: return 0
if PI:
    wifi = sh("ifconfig bcm0 | grep 'inet '").split()
    wifi = wifi[1] if len(wifi) > 1 else ""
    if wifi:
        before, stranger = page(), page(f"http://{wifi}:8088")
        row("D17 the dashboard answers the operator only", before == 200 and stranger == 0, f"operator on the cable {before}, the same machine over Wi-Fi {stranger}")
    else:
        skip("D17", "the board has no Wi-Fi address")
else:
    before = page()
    sh(f"pfctl -f {D}/etc/pf.conf >/dev/null 2>&1"); stranger = page()
    sh(f"pfctl -f {D}/run/pf.vm.conf >/dev/null 2>&1"); after = page()
    row("D17 the dashboard answers the operator only", before == 200 and stranger == 0 and after == 200, f"operator {before}, stranger {stranger}, operator again {after}")
# requests carry their own severity and confidence, so only the models' user and root may send any
def ask_gate(uid):
    return sh(f"SQ_STATE_DIR={D}/run/state LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib {D}/bin/sandbox-run -S -u {uid} -g {uid} -- "
              f"{D}/bin/gatectl request '{{\"action\":\"observe.incidents\"}}' 2>&1", 60)
models, other = ask_gate(1110), ask_gate(1103)       # the models' user; the dashboard's user
row("D18 only the models' user (and root) can talk to the gate", '"allowed"' in models and '"allowed"' not in other, f"models: {models.strip()[-40:]!r}; other: {other.strip()[-50:]!r}")
sys.exit(0 if all(r[1] for r in res) else 1)
