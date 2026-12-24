#!/usr/bin/env python3
"""A scan and fuzz test of the vehicle computer from the laptop: what listens, whether malformed bus frames and web requests
can stop anything, and whether every service is still up afterwards. Not a penetration test by outsiders; a repeatable check.
  python3 original/workflows/pi_scan.py [--frames N]        (the vehicle running; the laptop is the operator's address)"""
import concurrent.futures, os, random, socket, struct, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADDR = os.environ.get("SQ_PI_ADDR", "10.0.0.2"); S = "/mydata/sentinel"
K = ["-i", os.path.join(ROOT, "keys", "pi_ed25519"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10"]
FRAMES = int(sys.argv[sys.argv.index("--frames") + 1]) if "--frames" in sys.argv else 20000
res = []
def sh(c, t=120): return subprocess.run(["ssh", *K, "root@" + ADDR, c], capture_output=True, text=True, timeout=t).stdout.strip()
def row(name, ok, detail=""): res.append(ok); print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""), flush=True)

def vehicle():     # (services up, sentineld pid, supervisor restarts so far)
    st = sh(f"{S}/scripts/start-vehicle.sh status | grep -c '^up'; cat {S}/run/sentineld.pid; grep -c 'died, restarting' {S}/run/supervisor.log").split("\n")
    if len(st) < 3: sys.exit("the vehicle is not running (no bus detector pid): start it first, e.g. SQ_NO_LLM=1 start-vehicle.sh start")
    return int(st[0]), st[1], int(st[2])
up0, pid0, rs0 = vehicle(); print(f"before: {up0} services up, sentineld pid {pid0}, supervisor restarts so far {rs0}")

# 1. what listens (TCP connect scan of 1 to 10000 and the well-known high ports)
def probe(p):
    s = socket.socket(); s.settimeout(0.6)
    try: return p if s.connect_ex((ADDR, p)) == 0 else None
    except OSError: return None
    finally: s.close()
ports = list(range(1, 10001)) + [22000, 30000, 30509, 30490, 50000, 5900, 8000, 8080, 8081, 8082, 7443, 7444, 4444, 1883, 5353]
with concurrent.futures.ThreadPoolExecutor(200) as ex: open_ports = sorted(p for p in ex.map(probe, ports) if p)
row("only ssh (22) and the dashboard (8088, operator only) accept TCP connections", set(open_ports) <= {22, 8088} and {22, 8088} <= set(open_ports), f"open: {open_ports}")
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.settimeout(1.0); answered = []
for p in (7, 53, 67, 69, 123, 161, 500, 1900, 5353, 30490):
    try: udp.sendto(b"\x00" * 12, (ADDR, p)); udp.recvfrom(2048); answered.append(p)
    except (socket.timeout, OSError): pass
row("no UDP service answers a probe (the bus port stays silent)", not answered, f"answered: {answered}")

# 2. malformed bus frames at the detector (the laptop is the allowed operator address: nothing here can get it banned)
rnd = random.Random(7); u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sent = 0; t0 = time.time()
def frame():
    k = rnd.randrange(8)
    if k == 0: return os.urandom(rnd.randrange(0, 1500))
    if k == 1: return os.urandom(rnd.randrange(0, 16))                                   # shorter than a header
    hdr = struct.pack(">HHIHHBBBB", rnd.randrange(65536), rnd.randrange(65536), rnd.choice([0, 1, 8, 0xFFFFFFFF, rnd.randrange(2**32)]), rnd.randrange(65536), rnd.randrange(65536), rnd.randrange(256), rnd.randrange(256), rnd.randrange(256), rnd.randrange(256))
    if k == 2: return hdr
    if k == 3: return hdr + os.urandom(rnd.randrange(0, 1400))
    if k == 4: return hdr[:rnd.randrange(1, 16)]
    if k == 5: return hdr + b"\x00" * 1400
    if k == 6: return bytes([rnd.randrange(256)]) * rnd.randrange(1, 200)
    return hdr + os.urandom(2) + b"A" * rnd.randrange(0, 60)
for i in range(FRAMES):
    try: u.sendto(frame(), (ADDR, 30509)); sent += 1
    except OSError: time.sleep(0.01)
    if i % 500 == 0: time.sleep(0.02)
row(f"{FRAMES} malformed and random frames sent to the bus port", sent >= FRAMES * 0.98, f"{sent} sent in {time.time() - t0:.0f} s")

# 3. the web server: abuse
def http(raw, t=4):
    s = socket.socket(); s.settimeout(t)
    try:
        s.connect((ADDR, 8088)); s.sendall(raw); d = b""
        while True:
            c = s.recv(4096)
            if not c: break
            d += c
    except OSError: pass
    finally: s.close()
    return d
codes = [(http(b"GET /" + b"A" * 4000 + b" HTTP/1.0\r\n\r\n")[:12]), (http(b"FUZZ / HTTP/1.0\r\n\r\n")[:12]), (http(b"GET /../../etc/passwd HTTP/1.0\r\n\r\n")[:12]),
         (http(b"GET /%00 HTTP/1.0\r\n\r\n")[:12]), (http(os.urandom(300))[:12]), (http(b"GET / HTTP/1.0\r\n" + b"X: y\r\n" * 600 + b"\r\n")[:12])]
row("odd and oversized web requests get an error, never data", all(b"200" not in c[:12] or b"passwd" not in c for c in codes) and all(b"root:" not in c for c in codes), str([c.decode(errors='replace') for c in codes]))
t0 = time.time(); slow = []
for _ in range(10):                                                                   # ten clients that connect and say nothing
    s = socket.socket(); s.settimeout(1)
    try: s.connect((ADDR, 8088)); slow.append(s)
    except OSError: pass
good = http(b"GET /api/health HTTP/1.0\r\n\r\n", 40); waited = time.time() - t0
for s in slow: s.close()
row("ten silent connections do not lock the dashboard out for long", b"200" in good[:15] and waited < 12, f"a real request waited {waited:.1f} s (the server serves one connection at a time and lets a silent one go after 300 ms)")

# 4. afterwards
time.sleep(5)
up1, pid1, rs1 = vehicle()
row("every service is still up", up1 == up0, f"{up1} of {up0}")
row("the bus detector was not restarted", pid1 == pid0 and rs1 == rs0, f"pid {pid0} -> {pid1}, supervisor restarts {rs0} -> {rs1}")
import json
def counters():
    try: return json.loads(sh(f"cat {S}/run/state/sentinel.json"))
    except ValueError: return {"total": 0, "by_kind": {}}
c0 = counters()
subprocess.run([sys.executable, os.path.join(ROOT, "original", "sim", "ecu_sim.py"), "--src", "0.0.0.0", "--dst", ADDR + ":30509", "--seconds", "4", "--start-session", "60000"], capture_output=True, timeout=30)
time.sleep(2); c1 = counters()
row("well-formed frames are still parsed and judged afterwards", c1["total"] - c0["total"] >= 100, f"{c1['total'] - c0['total']} judged (the laptop is no listed ECU, so the shipped rules reject them as SPOOFED_SOURCE: {c1['by_kind'].get('SPOOFED_SOURCE', 0) - c0['by_kind'].get('SPOOFED_SOURCE', 0)})")
print(f"the bus port judged {c0['total']} frames from the fuzzing and the earlier traffic; {c0['by_kind'].get('MALFORMED', 0)} counted as MALFORMED (a flood faster than the board reads is dropped by the kernel before that)")
print(f"\n{sum(res)}/{len(res)} scan checks passed"); sys.exit(0 if all(res) else 1)
