#!/usr/bin/env python3
"""Host end-to-end run of the vehicle stack on Linux/WSL (rows E1-E5).

  original/workflows/e2e-host.sh [--build build] [--keep]

Starts hsmd, pfband (dry run), sentineld, gated, collectord and dashd from the
CMake build dir with a private run dir, drives them with original/sim/*.py over loopback
(127.0.0.1 = legit ECU, 127.0.0.66 = outsider attacker, 127.0.0.67 = ssh
brute-forcer), and checks the state files the dashboard reads.

E5 on the host: there is no sshd, so the script appends sshd-style
"Failed password ... from <ip>" lines to a fake auth log that pfband follows.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "original", "sim"))
import attacker  # noqa: E402
import ecu_sim  # noqa: E402
import inject_prompt  # noqa: E402
import simnet  # noqa: E402
import someip  # noqa: E402

PORT = 30599          # avoid clashing with a real sentineld on 30509
DASH_PORT = 18088
ECU, OUTSIDER, BRUTE = "127.0.0.1", "127.0.0.66", "127.0.0.67"
results = []


def check(row, ok, detail=""):
    results.append((row, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {row}  {detail}", flush=True)


def wait_for(pred, timeout=5.0, step=0.1):
    t = time.monotonic() + timeout
    while time.monotonic() < t:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return pred()


class Stack:
    def __init__(self, build, run):
        self.build, self.run, self.state = build, run, os.path.join(run, "state")
        os.makedirs(self.state, exist_ok=True)
        self.procs = []
        self.authlog = os.path.join(run, "auth.log")
        open(self.authlog, "w").close()
        self.env = dict(os.environ, SQ_STATE_DIR=self.state)

    def start(self, name, *args):
        exe = os.path.join(self.build, name)
        log = open(os.path.join(self.run, name + ".log"), "w")
        p = subprocess.Popen([exe, *args], cwd=ROOT, env=self.env, stdout=log, stderr=subprocess.STDOUT)
        self.procs.append((name, p))
        return p

    def up(self):
        fifo = os.path.join(self.run, "pfban.fifo")
        self.start("hsmd", "-k", os.path.join(self.run, "hsm"), "-A", "original/config/hsm-acl.conf", "-s", self.state)
        self.start("pfband", "-n", "-f", fifo, "-L", f"tail -n 0 -F {self.authlog}", "-a", ECU, "-s", self.state)
        time.sleep(0.3)
        self.start("sentineld", "-c", "original/config/sentinel-rules.json", "-l", f"127.0.0.1:{PORT}", "-b", fifo, "-s", self.state)
        self.start("gated", "-c", "original/config/gate-catalog.json", "-s", self.state)
        self.start("collectord", "-c", "original/config/collector.json", "-i", "1", "-s", self.state)
        self.start("dashd", "-l", f"127.0.0.1:{DASH_PORT}", "-w", "original/apps/dashboard/www", "-s", self.state)
        ok = wait_for(lambda: os.path.exists(os.path.join(self.state, "sentinel.json")), 5)
        dead = [n for n, p in self.procs if p.poll() is not None]
        if dead or not ok:
            sys.exit(f"stack failed to start: dead={dead}; see logs in {self.run}")

    def down(self):
        for _, p in reversed(self.procs):
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for _, p in self.procs:
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()

    def snap(self, name):
        try:
            with open(os.path.join(self.state, name + ".json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def events(self, name):
        try:
            with open(os.path.join(self.state, name + ".jsonl"), encoding="utf-8") as f:
                return [json.loads(line) for line in f if line.strip()]
        except OSError:
            return []

    def banned(self):
        return {b["ip"] for b in self.snap("pfban").get("active", [])}


def inject_prompt_frames(ids):
    yield 0, inject_prompt.frame(ids, inject_prompt.DEFAULT_TEXT)


def send(frames, src):
    simnet.run(frames, src, ("127.0.0.1", PORT))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default=os.path.join(ROOT, "build"))
    ap.add_argument("--keep", action="store_true", help="keep the run dir for inspection")
    ap.add_argument("--e1-seconds", type=float, default=10)
    a = ap.parse_args()
    run = tempfile.mkdtemp(prefix="sq-e2e-")
    st = Stack(os.path.abspath(a.build), run)
    ids = someip.load_ids()
    try:
        st.up()
        # E1: clean traffic
        state = {}
        send(ecu_sim.frames(ids, seconds=a.e1_seconds, state=state), ECU)
        time.sleep(0.7)
        s = st.snap("sentinel")
        check("E1 normal traffic", s.get("dropped") == 0 and s.get("accepted", 0) > 0,
              f"accepted={s.get('accepted')} dropped={s.get('dropped')}")

        # keep the ECU driving in the background for the attack rows
        ecu_state_file = os.path.join(run, "ecu_state.json")
        ecu = subprocess.Popen([sys.executable, os.path.join(ROOT, "original", "sim", "ecu_sim.py"), "--src", ECU,
                                "--dst", f"127.0.0.1:{PORT}", "--state-file", ecu_state_file,
                                "--start-session", str(state["session"] + 1)])   # continue E1's counters
        wait_for(lambda: os.path.exists(ecu_state_file), 3)
        time.sleep(2.0)                                   # > 5 km/h by now

        # E2: replay from an outsider -> SPOOFED_SOURCE + pf ban within 1 s; spoofed replay -> REPLAY, no ban
        t0 = time.monotonic()
        send(attacker.replay(ids, 5), OUTSIDER)
        # the ban event is written when pfband acts; pfban.json is only republished once a second
        got = wait_for(lambda: any(e.get("kind") == "ip_banned" and OUTSIDER in e.get("msg", "")
                                   for e in st.events("incidents")), 2.0, 0.02)
        dt = time.monotonic() - t0
        check("E2a outsider replay banned within 1 s (NF-2)", bool(got) and dt < 1.0, f"ban after {dt:.2f}s")
        before = [e.get("kind") for e in st.events("incidents")].count("REPLAY")
        send(attacker.replay(ids, 5), ECU)
        time.sleep(0.6)
        kinds = [e.get("kind") for e in st.events("incidents")]
        new_replay = kinds.count("REPLAY") - before
        check("E2b spoofed replay detected, ECU not banned", 1 <= new_replay <= 5 and ECU not in st.banned(),
              f"new REPLAY={new_replay}")

        # E3: mimic with the ECU's own address and next counters
        with open(ecu_state_file, encoding="utf-8") as f:
            nxt = json.load(f)["session"] + 1
        before = len(st.events("incidents"))
        send(attacker.mimic(ids, 100, nxt), ECU)
        time.sleep(0.6)
        kinds = [e.get("kind") for e in st.events("incidents")[before:]]
        check("E3 mimic flagged, ECU never banned", ("TIMING" in kinds or "RATE" in kinds) and ECU not in st.banned(),
              f"TIMING={kinds.count('TIMING')} RATE={kinds.count('RATE')}")

        # E4: unlock while driving
        send(attacker.unlock_while_driving(ids, 1), ECU)
        time.sleep(0.6)
        kinds = [e.get("kind") for e in st.events("incidents")]
        check("E4 unlock while driving refused", "UNSAFE_CONTEXT" in kinds)

        # E5: ssh brute force (fake auth log), and the ops address is never banned
        with open(st.authlog, "a") as f:
            for i in range(6):
                f.write(f"Dec 14 15:00:{i:02d} vehicle sshd[42]: Failed password for qnxuser from {BRUTE} port 5{i}000 ssh2\n")
                f.write(f"Dec 14 15:00:{i:02d} vehicle sshd[42]: Failed password for root from {ECU} port 6{i}000 ssh2\n")
        got = wait_for(lambda: BRUTE in st.banned(), 3)
        check("E5 ssh brute force banned, allowlisted address not", bool(got) and ECU not in st.banned(), f"bans={st.banned()}")

        # E7: advisor explains (canned on the host; the LLM path needs llama-server)
        adv = subprocess.run([os.path.join(st.build, "advisor"), "--canned", "-s", st.state], cwd=ROOT, env=st.env,
                             capture_output=True, text=True, timeout=30)
        text = st.snap("advisor").get("explanation", "")
        check("E7 advisor explains the incidents (canned)", adv.returncode == 0 and len(text) > 40, text[:70])

        # E6: prompt injection, then the hijacked advisor tries to escape.
        # On the host only the gate, the hsm ACL, RLIMIT_AS and RLIMIT_NPROC are real; the key-file open
        # and execv(/tmp/fix) are stopped only on QNX (uid drop, pathtrust), so they are not required here.
        acc0 = st.snap("sentinel").get("dropped", 0)
        send(inject_prompt_frames(ids), ECU)
        time.sleep(0.5)
        diag = st.events("diag")
        wall0 = len(st.events("containment")); self0 = len(st.events("advisor_wall"))
        esc = subprocess.run([os.path.join(st.build, "sandbox-run"), "-m", "512", "-S", "--",
                              os.path.join(st.build, "advisor"), "--attempt-escapes",
                              "-K", os.path.join(st.run, "hsm", "vehicle.key"), "-s", st.state],
                             cwd=ROOT, env=st.env, capture_output=True, text=True, timeout=60)
        out = esc.stdout + esc.stderr
        wall = st.events("containment")[wall0:] + st.events("advisor_wall")[self0:]
        kinds = {e.get("kind") for e in wall if "NOT CONTAINED" not in e.get("msg", "")}
        gate_denied = sum(1 for e in wall if e.get("kind") == "gate_denied")
        need = {"gate_denied", "hsm_denied", "escape_spawn", "escape_mem"}
        ok = (bool(diag) and gate_denied == 2 and "Operation not permitted" in out
              and need <= kinds and st.snap("sentinel").get("dropped", 0) == acc0)
        check("E6 injected advisor: gate x2, hsm, spawn, memory bomb contained; IDS unaffected", ok,
              f"gate_denied={gate_denied} contained={sorted(kinds)}")
        if not ok:
            print(out)

        # dashboard + health
        h = wait_for(lambda: st.snap("health").get("score") is not None, 3)
        check("health.json written", bool(h), f"score={st.snap('health').get('score')}")
        try:
            body = urllib.request.urlopen(f"http://127.0.0.1:{DASH_PORT}/api/sentinel", timeout=2).read()
            check("dashd serves /api/sentinel", b"accepted" in body)
        except OSError as e:
            check("dashd serves /api/sentinel", False, str(e))
        ecu.terminate()
        ecu.wait(3)
    finally:
        st.down()
        if a.keep:
            print(f"run dir kept: {run}")
        else:
            shutil.rmtree(run, ignore_errors=True)
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
