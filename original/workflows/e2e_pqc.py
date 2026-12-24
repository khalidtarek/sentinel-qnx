#!/usr/bin/env python3
"""Host end-to-end run of the PQC, OTA and integrity rows (E8-E12).

  python3 original/workflows/e2e_pqc.py --build build [--keep]

E8   legacy uplink (X25519 only) is captured, and the simulated Q-day decrypts it
E9   hybrid uplink (X25519+ML-KEM-768) is captured, and Q-day cannot decrypt it
E10  OTA forged with only the Ed25519 key: Ed25519 OK, ML-DSA-65 FAIL, rejected, slot unchanged
E11  genuine OTA whose health.sh fails: installed to B, then rolled back to A
E10b genuine good OTA: installed, active slot flips
E12  intcheck: a signed baseline, then a modified watched file is reported (exit 1)

Everything runs on loopback in a private temp dir. Keys are generated per run and deleted.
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

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "original", "workflows"))
from e2e_host import check, results, wait_for  # noqa: E402

UPORT = 17443


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default=os.path.join(ROOT, "build"))
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    b = os.path.abspath(a.build)
    exe = lambda n: os.path.join(b, n)  # noqa: E731
    tmp = tempfile.mkdtemp(prefix="sq-pqc-")
    state = os.path.join(tmp, "state")
    os.makedirs(state)
    env = dict(os.environ, SQ_STATE_DIR=state)
    procs = []
    try:
        k = lambda n: os.path.join(tmp, n)  # noqa: E731
        for kind, name in (("sig", "ota_vendor"), ("kem", "backend_kem"), ("sig", "vehicle")):
            r = run([exe("sq-keygen"), kind, k(name)])
            if r.returncode:
                sys.exit(f"sq-keygen {kind} {name}: {r.stderr}")

        # ---- E8 / E9: uplink capture + Q-day decrypt -------------------------------
        for row, legacy in (("E8 legacy uplink: Q-day decrypts the capture", True),
                            ("E9 hybrid uplink: ML-KEM half not recoverable", False)):
            cap = k("legacy.bin" if legacy else "hybrid.bin")
            recv = subprocess.Popen([exe("uplink-recv"), "-k", k("backend_kem.key"), "-l", f"127.0.0.1:{UPORT}",
                                     "-r", cap, "-V", k("vehicle.pub"), "-1"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
            time.sleep(0.4)
            up = [exe("uplinkd"), "--peer", f"127.0.0.1:{UPORT}", "--peer-kem", k("backend_kem.pub"),
                  "-K", k("vehicle.key"), "-n", "3", "-p", "0", "-s", state] + (["--legacy"] if legacy else [])
            ru = run(up, env=env)
            try:
                rout, _ = recv.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                recv.kill()
                rout = "timeout"
            q = run([exe("qday-sim"), "decrypt", "--x25519-key", k("backend_kem.key"), cap])
            out = q.stdout + q.stderr
            if legacy:
                ok = q.returncode == 0 and "frames decrypted" in out and "0 frames decrypted" not in out
            else:
                ok = "not recoverable" in out
            check(row, ok and ru.returncode == 0, out.strip().splitlines()[-1] if out.strip() else
                  f"uplinkd rc={ru.returncode} {ru.stderr.strip()[:200]} recv={rout.strip()[:200]}")
            if not ok:
                print(ru.stdout, ru.stderr, rout, out, sep="\n---\n")

        # ---- E10 / E11: OTA -------------------------------------------------------
        inbox, slots = k("inbox"), k("slots")
        os.makedirs(inbox)
        os.makedirs(os.path.join(slots, "A"))
        os.symlink("A", os.path.join(slots, "active"))
        with open(os.path.join(slots, "A", ".version"), "w") as f:
            f.write("1.0.0\n")

        def bundle(name, version, health_rc):
            d = k(f"upd-{version}")
            os.makedirs(d)
            with open(os.path.join(d, "health.sh"), "w") as f:
                f.write(f"#!/bin/sh\nexit {health_rc}\n")
            with open(os.path.join(d, "app.conf"), "w") as f:
                f.write(f"version={version}\n")
            out = k(f"{name}-{version}.sqpkg")
            r = run([sys.executable, os.path.join(ROOT, "original", "sim", "ota_pack.py"), d, "-n", name, "-v", version, "-o", out])
            if r.returncode:
                sys.exit(f"ota_pack: {r.stderr}")
            return out

        def deliver(path):
            for p in (path, path + ".sig"):
                shutil.move(p, os.path.join(inbox, os.path.basename(p)))
            return run([exe("otad"), "-k", k("ota_vendor.pub"), "-i", inbox, "-S", slots, "-t", "5", "-s", state, "-1"],
                       env=env)

        def active():
            return os.readlink(os.path.join(slots, "active"))[-1]

        def ota():
            try:
                with open(os.path.join(state, "ota.json")) as f:
                    return json.load(f)
            except (OSError, ValueError):
                return {}

        evil = bundle("vehicle", "6.6.6-evil", 0)
        r = run([exe("qday-sim"), "forge", "--ed-key", k("ota_vendor.key"), "--pub", k("ota_vendor.pub"), evil])
        deliver(evil)
        last = ota().get("last", {})
        check("E10 forged OTA: Ed25519 OK, ML-DSA-65 FAIL, rejected, slot unchanged",
              last.get("ed25519") == "OK" and last.get("mldsa65") == "FAIL" and last.get("verdict") == "rejected"
              and active() == "A", f"last={last} active={active()}")

        good = bundle("vehicle", "1.1.0", 0)
        run([exe("ota-sign"), k("ota_vendor.key"), good])
        deliver(good)
        last = ota().get("last", {})
        check("E10b genuine OTA installed, active slot flips to B", last.get("verdict") == "installed" and active() == "B",
              f"verdict={last.get('verdict')} active={active()}")

        bad = bundle("vehicle", "1.2.0-bad", 1)
        run([exe("ota-sign"), k("ota_vendor.key"), bad])
        t0 = time.monotonic()
        deliver(bad)
        dt = time.monotonic() - t0
        last = ota().get("last", {})
        check("E11 bad OTA: health.sh fails, rolled back within 15 s", last.get("verdict") == "rolled_back"
              and active() == "B" and dt < 15, f"verdict={last.get('verdict')} active={active()} in {dt:.1f}s")

        # ---- E12: intcheck --------------------------------------------------------
        watched = k("watched")
        os.makedirs(watched)
        for n in ("sentineld", "gated"):
            with open(os.path.join(watched, n), "w") as f:
                f.write(f"binary {n}\n")
        lst = k("intcheck.list")
        with open(lst, "w") as f:
            f.write(f"{watched}/*\n")
        acl = k("hsm-acl.conf")             # this uid plays intcheck: grant it the integrity ability only
        with open(acl, "w") as f:
            f.write(f"{os.getuid()} hsm/sign-integrity\n")
        hsm = subprocess.Popen([exe("hsmd"), "-k", k("hsm"), "-A", acl, "-s", state],
                               cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(hsm)
        wait_for(lambda: os.path.exists(os.path.join(tmp, "hsm.sock")), 3)
        base = k("baseline")
        ri = run([exe("intcheck"), "init", "-l", lst, "-o", base], cwd=ROOT, env=env)
        r0 = run([exe("intcheck"), "verify", "-l", lst, "-o", base, "-k", k("hsm/integrity.pub")], cwd=ROOT, env=env)
        with open(os.path.join(watched, "gated"), "a") as f:
            f.write("trojan\n")
        r1 = run([exe("intcheck"), "verify", "-l", lst, "-o", base, "-k", k("hsm/integrity.pub")], cwd=ROOT, env=env)
        try:
            with open(os.path.join(state, "integrity.json")) as f:
                integ = f.read()
        except OSError:
            integ = ""
        check("E12 intcheck: clean baseline verifies, tampered file reported",
              ri.returncode == 0 and r0.returncode == 0 and r1.returncode == 1 and "gated" in integ,
              f"init={ri.returncode} clean={r0.returncode} tampered={r1.returncode}")
        if r1.returncode != 1:
            print(ri.stdout, ri.stderr, r0.stdout, r0.stderr, r1.stdout, r1.stderr, sep="\n---\n")
    finally:
        for p in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                p.wait(3)
        if a.keep:
            print(f"run dir kept: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
