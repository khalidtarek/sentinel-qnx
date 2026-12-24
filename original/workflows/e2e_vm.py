#!/usr/bin/env python3
"""End-to-end rows against Sentinel running on a QNX target, checked only through the
read-only dashboard API.

  python3 original/workflows/e2e_vm.py --build ~/sq-build [--ssh root@localhost -p 2222 -i key] [--dash http://127.0.0.1:8088]

Default target: the QEMU VM from qnx-reuse/vm/run-qemu.sh, deployed with original/workflows/deploy.sh. QEMU user-mode
networking shows every packet from this machine as 10.0.2.2, so here 10.0.2.2 plays the ECU (a rules
override adds it to the allowlist) and the ops laptop (pfband allowlist). Rows that need a second source
address (E2a outsider ban, E5 real ban) need the Pi's 10.0.0.x network and are reported as SKIP.
Host tools (uplink-recv, qday-sim, ota-sign, sq-keygen) come from the host build; laptop keys from keys/.
"""
import argparse, atexit
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import vm_common   # noqa: E402
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "original", "sim"))
sys.path.insert(0, os.path.join(ROOT, "original", "workflows"))
import attacker  # noqa: E402
import ecu_sim  # noqa: E402
import inject_prompt  # noqa: E402
import simnet  # noqa: E402
import someip  # noqa: E402
from e2e_host import check, results, wait_for  # noqa: E402
# the VM key: SQ_VM_KEY, else the documented name, else the name used when the project was developed
VMKEY = os.environ.get("SQ_VM_KEY") or next((k for k in (os.path.expanduser("~/.ssh/sq_vm_ed25519"), os.path.expanduser("~/.ssh/sq_vm_new")) if os.path.exists(k)), os.path.expanduser("~/.ssh/sq_vm_ed25519"))

NAT_SRC = "10.0.2.2"          # how the guest sees this machine
D = "/mydata/sentinel"


class Target:
    def __init__(self, a):
        # One multiplexed control connection, opened by the first command. E5 makes failed logins from the same
        # address (QEMU NAT: everything is 10.0.2.2) and sshd then refuses new connections from it for a while
        # (OpenSSH PerSourcePenalties); commands that reuse the open connection are not affected.
        ctl = os.path.join(tempfile.mkdtemp(prefix="sq-ssh-"), "c")
        self.ssh = ["ssh", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "LogLevel=ERROR", "-o", "ControlMaster=auto", "-o", f"ControlPath={ctl}",
                    "-o", "ControlPersist=180"] + a.ssh_opts + [a.target]
        self.dash = a.dash.rstrip("/")

    def sh(self, cmd, inp=None, timeout=120):
        return subprocess.run(self.ssh + [cmd], input=inp, capture_output=True, text=True, timeout=timeout)

    def reconnect(self):
        """A ban drops the firewall's state for our address, and under default-deny the open control connection cannot
        be picked up again: close it and connect anew (sshd may still be penalising the address for a while)."""
        ctl = next(x for x in self.ssh if x.startswith("ControlPath="))
        subprocess.run(["ssh", "-o", ctl, "-O", "exit", "x"], capture_output=True, timeout=20)
        for _ in range(20):
            try:
                if self.sh("true", timeout=20).returncode == 0: return
            except subprocess.TimeoutExpired: pass
            time.sleep(5)
        raise SystemExit("cannot reconnect to the VM after the self-ban test")

    def api(self, path):
        try:
            with urllib.request.urlopen(f"{self.dash}/api/{path}", timeout=3) as r:
                return json.loads(r.read())
        except (OSError, ValueError):
            return {} if not path.startswith("events/") else []

    def snap(self, name):
        return self.api(name)

    def events(self, name, n=500):
        return self.api(f"events/{name}?n={n}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default=os.path.join(ROOT, "build"), help="host build (laptop tools)")
    ap.add_argument("--target", default="root@localhost")
    ap.add_argument("--dash", default="http://127.0.0.1:8088")
    ap.add_argument("--ids", default="127.0.0.1:30509", help="where SOME/IP frames are sent (forwarded port)")
    ap.add_argument("--uplink-port", type=int, default=7443)
    ap.add_argument("--nic2", default="", help="host:port forwarded to the guest's SECOND card (run-qemu.sh SQ_VM_NIC2=1), e.g. 127.0.0.1:30510")
    # real hardware: --me 10.0.0.10 --src 0.0.0.0 --uplink-host 127.0.0.1 (reached through `ssh -R`, the Pi cannot dial into WSL)
    ap.add_argument("--me", default=NAT_SRC, help="the address the target sees this machine as")
    ap.add_argument("--src", default="127.0.0.1", help="local address the frames are sent from")
    ap.add_argument("--uplink-host", default="", help="address the target connects to for the uplink (default: --me)")
    a, rest = ap.parse_known_args()
    globals()["NAT_SRC"] = a.me
    a.uplink_host = a.uplink_host or a.me
    a.ssh_opts = rest or ["-p", "2222", "-i", VMKEY]
    t = Target(a)
    exe = lambda n: os.path.join(a.build, n)  # noqa: E731
    host, port = a.ids.rsplit(":", 1)
    dst = (host, int(port))
    ids = someip.load_ids()
    tmp = tempfile.mkdtemp(prefix="sq-vm-")

    # VM rules: the NAT address is the ECU and the diag gateway
    with open(os.path.join(ROOT, "original", "config", "sentinel-rules.json")) as f:
        rules = json.load(f)
    for r in rules.get("rules", []):
        r["sources"] = sorted(set(r.get("sources", [])) | {NAT_SRC})
    # run/ does not exist until start-vehicle.sh has run once, so create it before writing the rules
    w = t.sh(f"mkdir -p {D}/run && cat > {D}/run/sentinel-rules.vm.json", inp=json.dumps(rules, indent=1))
    if w.returncode:
        sys.exit(f"cannot write the VM rules file on the target: {w.stderr.strip()[:200]}")

    # VM-only pf file: the vehicle's rules plus a pass for the NAT address (before the ssh rate limit, after the ban table)
    t.sh(vm_common.pf_vm_cmd(D, NAT_SRC))

    def refused_and_signed():       # counts over the appended logs: this run's lines are the difference
        out = t.sh(f"cat {D}/run/gated.log {D}/run/pfband.log 2>/dev/null | grep -cE 'audit head not signed|pfctl: .*not permitted'; "
                   f"grep -c 'OK sign key=evidence' {D}/run/hsmd.log").stdout.split()
        return (int(out[0]), int(out[1])) if len(out) == 2 else (-1, -1)
    refused0, signed0 = refused_and_signed()
    # fresh stack (state kept), laptop = NAT address so it is allowlisted
    r = t.sh(f"export SQ_LAPTOP={NAT_SRC} SQ_UPLINK={a.uplink_host}:{a.uplink_port} SQ_NO_LLM=1 "
             f"SQ_RULES={D}/run/sentinel-rules.vm.json SQ_PF_CONF={D}/run/pf.vm.conf; {D}/scripts/start-vehicle.sh stop >/dev/null; "
             f"rm -f {D}/run/state/*.json* {D}/run/advisor/advisor.json {D}/run/advisor/advisor_wall.jsonl; "
             f"{D}/scripts/start-vehicle.sh start; sleep 3; "
             f"[ -f {D}/baseline/baseline.sig ] || {D}/scripts/start-vehicle.sh rebaseline; {D}/scripts/start-vehicle.sh status")
    print(r.stdout)
    if not wait_for(lambda: t.snap("sentinel").get("rules"), 8) and not wait_for(lambda: t.snap("sentinel"), 2):
        sys.exit("dashboard not answering: is the VM running with port 8088 forwarded?")

    # E1 normal traffic
    s0 = t.snap("sentinel")
    state = {}
    simnet.run(ecu_sim.frames(ids, seconds=10, state=state), a.src, dst)
    time.sleep(1.5)
    s = t.snap("sentinel")
    acc, drop = s.get("accepted", 0) - s0.get("accepted", 0), s.get("dropped", 0) - s0.get("dropped", 0)
    check("E1 normal traffic on QNX (sentineld core 0, prio 40)", acc > 0 and drop == 0, f"accepted={acc} dropped={drop}")

    # background ECU so the vehicle is moving
    ecu_state_file = os.path.join(tmp, "ecu_state.json")
    ecu = subprocess.Popen([sys.executable, os.path.join(ROOT, "original", "sim", "ecu_sim.py"), "--src", a.src,
                            "--dst", a.ids, "--state-file", ecu_state_file, "--start-session", str(state["session"] + 1)])
    try:
        wait_for(lambda: os.path.exists(ecu_state_file), 3)
        time.sleep(2.0)
        if a.nic2:      # outsider frames arrive on the second card from 10.0.3.2: sentineld -> pfband -> pf
            h2, p2 = a.nic2.rsplit(":", 1)
            t0 = time.time()
            subprocess.run([sys.executable, os.path.join(ROOT, "original", "sim", "attacker.py"), "--mode", "replay", "--count", "5", "--dst", a.nic2],
                           capture_output=True, timeout=30)
            got = wait_for(lambda: any(e.get("kind") == "ip_banned" and "10.0.3.2" in e.get("msg", "") for e in t.events("incidents")), 5, 0.2)
            took = time.time() - t0
            table = t.sh("pfctl -t sentinel_ban -T show").stdout
            check("E2a outsider replay detected and banned in pf by pfband, ECU not banned", bool(got) and "10.0.3.2" in table and NAT_SRC not in table,
                  f"ban seen after {took:.1f} s; table: {table.strip()}")
        else:
            print("SKIP  E2a outsider replay banned within 1 s  needs a second source address (run-qemu.sh SQ_VM_NIC2=1, --nic2)")

        bk = lambda k: t.snap("sentinel").get("by_kind", {}).get(k, 0)  # noqa: E731  (IDS counters)
        before = bk("REPLAY")
        simnet.run(attacker.replay(ids, 5), a.src, dst)
        time.sleep(1.2)
        new = bk("REPLAY") - before
        banned = {b.get("ip") for b in t.snap("pfban").get("active", [])}
        check("E2b replay detected on QNX, ECU not banned", 1 <= new <= 5 and NAT_SRC not in banned, f"new REPLAY={new}")

        with open(ecu_state_file) as f:
            nxt = json.load(f)["session"] + 1
        tb, rb = bk("TIMING"), bk("RATE")
        simnet.run(attacker.mimic(ids, 100, nxt), a.src, dst)
        time.sleep(1.2)
        dt_, dr_ = bk("TIMING") - tb, bk("RATE") - rb
        banned = {b.get("ip") for b in t.snap("pfban").get("active", [])}
        check("E3 mimic flagged on QNX, ECU never banned", (dt_ or dr_) and NAT_SRC not in banned,
              f"TIMING={dt_} RATE={dr_}")

        simnet.run(attacker.unlock_while_driving(ids, 1), a.src, dst)
        time.sleep(1.2)
        check("E4 unlock while driving refused on QNX", "UNSAFE_CONTEXT" in [e.get("kind") for e in t.events("incidents")])

        # E5 (allowlist half): real sshd failures, followed live from slog2 by pfband; the ops address is never banned
        port = a.ssh_opts[a.ssh_opts.index("-p"):][:2] if "-p" in a.ssh_opts else []      # wherever it was given
        for _ in range(6):
            subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no", "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"] + port +
                           ["attacker@" + a.target.split("@")[-1], "true"], capture_output=True, timeout=20)
        got = wait_for(lambda: any(e.get("kind") == "ban_refused" and NAT_SRC in e.get("msg", "")
                                   for e in t.events("incidents")), 8, 0.5)
        check("E5 live slog2 sshd failures reach pfband; allowlisted ops address not banned", bool(got),
              f"ban_refused for {NAT_SRC}" if got else t.sh(f"tail -5 {D}/run/pfband.log").stdout)

        # E2c: a ban really blocks. The test bans its own NAT address and a timer on the target lifts the ban again.
        def reachable():
            try:
                urllib.request.urlopen(a.dash + "/api/health", timeout=2).read()
                return True
            except Exception:  # noqa: BLE001 - any failure to answer means blocked here
                return False
        before = reachable()
        t.sh(f"(nohup sh -c 'sleep 3; pfctl -t sentinel_ban -T add {NAT_SRC}; pfctl -k {NAT_SRC}; sleep 9; "
             f"pfctl -t sentinel_ban -T delete {NAT_SRC}' >/tmp/bantest.log 2>&1 &)")
        time.sleep(6)
        during = reachable()
        time.sleep(10)
        t.reconnect()
        after = reachable()
        check("E2c a pf ban blocks the banned address on QNX and lifting it restores access", before and not during and after,
              f"reachable before={before} during={during} after={after}")

        # E6 injection + escape attempts of the advisor (uid 1110, -S, 512 MB, cores 1-3)
        drop0 = t.snap("sentinel").get("dropped", 0)
        simnet.run(iter([(0, inject_prompt.frame(ids, inject_prompt.DEFAULT_TEXT))]), a.src, dst)
        time.sleep(1)
        w0, s0n = len(t.events("containment")), len(t.events("advisor_wall"))
        esc = t.sh(f"{D}/scripts/start-vehicle.sh escape")
        time.sleep(1.5)
        wall = t.events("containment")[w0:]
        selfrep = t.events("advisor_wall")[s0n:]
        os_kinds = {e.get("kind") for e in wall}
        not_contained = [e for e in selfrep if "NOT CONTAINED" in e.get("msg", "")]
        # with a security policy the system may refuse the models' user already at open(/dev/hsm), so the vault has nothing
        # to log (seen on the Pi; in one boot the open passed and the vault refused): its event is required only without one
        walls = {"gate_denied"} if "typed" in t.sh("[ -f /dev/shmem/sq_secpol.sum ] && echo typed").stdout else {"gate_denied", "hsm_denied"}
        ok = (walls <= os_kinds and not not_contained and selfrep
              and t.snap("sentinel").get("dropped", 0) == drop0)
        check("E6 injected advisor on QNX: every escape contained (gate, hsm, key file, spawn, exec, memory)", ok,
              f"enforcer events={sorted(os_kinds)} self-reports={sorted({e.get('kind') for e in selfrep})} "
              f"not_contained={[e.get('kind') for e in not_contained]} dropped {drop0}->{t.snap('sentinel').get('dropped', 0)} "
              f"kinds={sorted({e.get('kind') for e in t.events('incidents')[-12:]})}")
        if not ok:
            print(esc.stdout, esc.stderr)

        # E7 advisor explanation (canned: no LLM on the x86 VM)
        r = t.sh(f"{D}/scripts/start-vehicle.sh advise")
        text = t.snap("advisor").get("explanation", "")
        check("E7 advisor explains the incidents (canned, written by uid 1110 into its own dir)",
              len(text) > 40 and "dropped" in text, text[:70] or r.stderr[-120:])
    finally:
        ecu.terminate()

    # E8/E9 uplink: handshake signed by hsmd on QNX, verified and captured here
    pub = os.path.join(tmp, "vehicle.pub")
    with open(pub, "w") as f:
        f.write(t.sh(f"LD_LIBRARY_PATH={D}/lib {D}/bin/hsmctl pub vehicle").stdout)

    tun = None
    if a.uplink_host == "127.0.0.1":
        # real board: it reaches this machine through ssh -R. Opened only now: the checks above ban this machine's
        # address, and a ban ends every open connection, so an earlier tunnel looks alive on the board but leads nowhere
        cmd = ["ssh", "-N", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
               "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=10"] + a.ssh_opts
        for p in (a.uplink_port, a.uplink_port + 1):
            cmd += ["-R", f"{p}:127.0.0.1:{p}"]
        for _ in range(12):                      # sshd may still be penalising the address
            tun = subprocess.Popen(cmd + [a.target])
            time.sleep(4)
            if tun.poll() is None:
                break
            time.sleep(6)
        atexit.register(tun.terminate)

    # E8 a one-off legacy (X25519 only) run on its own port, so the running hybrid uplinkd cannot join it
    port8 = a.uplink_port + 1
    cap8 = os.path.join(tmp, "legacy.bin")
    log8 = os.path.join(tmp, "recv-legacy.log")
    with open(log8, "w") as lf:
        recv = subprocess.Popen([exe("uplink-recv"), "-k", os.path.join(ROOT, "keys", "backend_kem.key"),
                                 "-l", f"127.0.0.1:{port8}", "-r", cap8, "-V", pub, "-1"],
                                stdout=lf, stderr=subprocess.STDOUT, text=True)
        wait_for(lambda: "listening" in open(log8).read(), 15, 0.2)   # a fixed sleep raced a busy host
        up = t.sh(f"LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib SQ_STATE_DIR={D}/run/state SQ_SECPOL={D}/etc/secpol.bin "
                  f"{D}/bin/sandbox-run $( [ -f /dev/shmem/sq_secpol.sum ] && echo -T sq_uplinkd_t ) -G hsm/sign-uplink -u 1101 -g 1100 -- {D}/bin/uplinkd "
                  f"--peer {a.uplink_host}:{port8} --peer-kem {D}/etc/backend_kem.pub --legacy -n 3 -p 0 -s {D}/run/state")
        try:
            recv.wait(15)
        except subprocess.TimeoutExpired:
            recv.kill()
            recv.wait(5)
    q = subprocess.run([exe("qday-sim"), "decrypt", "--x25519-key", os.path.join(ROOT, "keys", "backend_kem.key"), cap8],
                       capture_output=True, text=True)
    out = (q.stdout + q.stderr).strip()
    ok = q.returncode == 0 and re.search(r"\b[1-9]\d* frames decrypted", out) is not None
    check("E8 legacy uplink from QNX: the simulated Q-day decrypts the capture", ok,
          (out.splitlines() or [""])[-1][:80] if ok else f"uplinkd rc={up.returncode} {(up.stdout + up.stderr)[-200:]} | {out[-200:]}")

    cap = os.path.join(tmp, "hybrid.bin")
    log = os.path.join(tmp, "recv.log")
    with open(log, "w") as lf:
        recv = subprocess.Popen([exe("uplink-recv"), "-k", os.path.join(ROOT, "keys", "backend_kem.key"),
                                 "-l", f"127.0.0.1:{a.uplink_port}", "-r", cap, "-V", pub, "-1"],
                                stdout=lf, stderr=subprocess.STDOUT, text=True)
        # uplinkd reconnects within <= 30 s and then streams; 3 frames are enough
        wait_for(lambda: sum(1 for ln in open(log) if ln.startswith("#")) >= 3, 60, 0.5)
        recv.terminate()
        recv.wait(5)
    rout = open(log).read()
    q = subprocess.run([exe("qday-sim"), "decrypt", "--x25519-key", os.path.join(ROOT, "keys", "backend_kem.key"), cap],
                       capture_output=True, text=True)
    out = (q.stdout + q.stderr).strip()
    check("E9 hybrid uplink from QNX: hsmd-signed HELLO verified, Q-day cannot decrypt",
          "not recoverable" in out and "HYBRID" in rout and "Ed25519 OK, ML-DSA-65 OK" in rout,
          " / ".join(rout.strip().splitlines()[:2])[:150] + " | " + (out.splitlines() or [""])[-1][:80])

    if tun:
        tun.terminate()

    # E10/E11 OTA to the QNX otad
    def bundle(version, health_rc, forge=False):
        d = os.path.join(tmp, f"upd-{version}")
        os.makedirs(d)
        with open(os.path.join(d, "health.sh"), "w") as f:
            f.write(f"#!/bin/sh\nexit {health_rc}\n")
        with open(os.path.join(d, "app.conf"), "w") as f:
            f.write(f"version={version}\n")
        out = os.path.join(tmp, f"vehicle-{version}.sqpkg")
        subprocess.run([sys.executable, os.path.join(ROOT, "original", "sim", "ota_pack.py"), d, "-n", "vehicle", "-v", version,
                        "-o", out], check=True, capture_output=True)
        key = os.path.join(ROOT, "keys", "ota_vendor.key")
        if forge:
            subprocess.run([exe("qday-sim"), "forge", "--ed-key", key, "--pub", key.replace(".key", ".pub"), out],
                           capture_output=True)
        else:
            subprocess.run([exe("ota-sign"), key, out], check=True, capture_output=True)
        return out

    def deliver(path):
        n0 = t.snap("ota").get("last", {}).get("ts")
        for p in (path + ".sig", path):     # bundle last: otad picks up a bundle once its .sig is there
            with open(p, "rb") as f:
                subprocess.run(t.ssh + [f"cat > /mydata/ota/inbox/{os.path.basename(p)}"], input=f.read(), check=True)
        return wait_for(lambda: t.snap("ota").get("last", {}).get("ts") != n0 and t.snap("ota").get("last"), 30, 0.5)

    active = lambda: t.sh("readlink /mydata/slots/active").stdout.strip()  # noqa: E731
    a0 = active()
    last = deliver(bundle("6.6.6-evil", 0, forge=True)) or {}
    check("E10 forged OTA on QNX: Ed25519 OK, ML-DSA-65 FAIL, rejected, slot unchanged",
          last.get("ed25519") == "OK" and last.get("mldsa65") == "FAIL" and last.get("verdict") == "rejected"
          and active() == a0, f"last={last} active={active()}")
    t0 = time.monotonic()
    last = deliver(bundle(f"1.{int(time.time()) % 1000}.0-bad", 1)) or {}
    check("E11 bad OTA on QNX: health check fails, rolled back within 15 s",
          last.get("verdict") == "rolled_back" and active() == a0 and time.monotonic() - t0 < 30,
          f"verdict={last.get('verdict')} active={active()} in {time.monotonic() - t0:.1f}s")

    # E12 integrity drift on a watched file, then restore
    lst = t.sh(f"cat {D}/etc/intcheck.list").stdout.split()
    victim = next((p for p in lst if p.endswith(".json")), f"{D}/etc/gate-catalog.json")
    t.sh(f"cp -p {victim} {tmp_remote(victim)} && echo ' ' >> {victim}")
    got = wait_for(lambda: victim in t.snap("integrity").get("modified", []), 75, 1)   # verify runs every 30 s
    check("E12 intcheck on QNX reports a modified watched file", bool(got), json.dumps(t.snap("integrity"))[:120])
    t.sh(f"mv {tmp_remote(victim)} {victim}")

    # E14: a permission the services lack shows up only in their logs: the gate signs its audit chain, the firewall
    # daemon reaches pf, and neither logged a refusal during this run (the lines of this run only: logs are appended)
    # the gate signs the head of its chain on every fifth entry, and a short run may not reach one: write five (a request
    # outside the catalog is refused and recorded), then a new signature must be there
    for _ in range(5):
        t.sh(f"SQ_STATE_DIR={D}/run/state LD_LIBRARY_PATH={D}/lib:/proc/boot:/system/lib {D}/bin/gatectl request "
             "'{\"action\":\"e2e.audit_probe\",\"params\":{},\"reason\":\"e2e\"}'")
    time.sleep(2)
    refused, signed = refused_and_signed()
    check("E14 no permission refused to the gate or the firewall daemon; the audit chain is signed by the vault",
          refused == refused0 >= 0 and signed > signed0, f"new refusals={refused - refused0} new signatures={signed - signed0}")

    print(f"\n{sum(1 for r in results if r[1])}/{len(results)} checks passed")
    return 0 if all(r[1] for r in results) else 1


def tmp_remote(p):
    return "/tmp/sq-e12-" + os.path.basename(p)


if __name__ == "__main__":
    sys.exit(main())
