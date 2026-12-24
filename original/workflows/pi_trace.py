#!/usr/bin/env python3
"""How long does the detector wait for a core, and what does the board draw, without and with the models generating?
Records a kernel trace (thread events only) on the Pi while the ECU sends normal traffic, and reads the power monitor.
  python3 original/workflows/pi_trace.py <label> [out dir]        # label: e.g. before-cluster, after-cluster
The raw traces are kept in <out dir>, so that the analysis can be redone:  pi_trace.py --parse <file.kev.txt> <pid>"""
import json, os, re, subprocess, sys, time, urllib.request
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADDR = os.environ.get("SQ_PI_ADDR", "10.0.0.2"); ME = os.environ.get("SQ_LAPTOP", "10.0.0.10"); S = "/mydata/sentinel"
PRINTER = os.path.expanduser("~/qnx800/host/linux/x86_64/usr/bin/traceprinter")
K = ["-i", os.path.join(ROOT, "keys", "pi_ed25519"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
     "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15"]
def sh(c, t=600, inp=None):
    r = subprocess.run(["ssh", *K, "root@" + ADDR, c], input=inp, capture_output=True, text=True, timeout=t); return r.stdout + r.stderr

def pct(v, q): return sorted(v)[min(len(v) - 1, int(q * len(v)))]

def parse(path, pids):
    """pids: {name: pid}. Wait from ready to running per process, and on which CPUs it ran."""
    hz = None; ready = {}; waits = {n: [] for n in pids}; cpus = {n: {} for n in pids}; byid = {int(p): n for n, p in pids.items()}
    line_re = re.compile(r"t:0x([0-9a-f]+)\s+CPU:(\d+)\s+THREAD\s*:(TH\w+)\s+pid:(\d+)\s+tid:(\d+)")
    base = 0; last = 0
    with open(path, errors="replace") as f:
        for l in f:
            if hz is None:
                m = re.search(r"(?i)cycles_per_sec\D*(\d{6,})", l)
                if m: hz = int(m.group(1))
            m = line_re.search(l)
            if not m: continue
            t = int(m.group(1), 16); cpu = int(m.group(2)); ev = m.group(3); pid = int(m.group(4)); tid = int(m.group(5))
            if t < last - (1 << 31): base += 1 << 32          # the printed counter is the low 32 bits
            last = t; t += base
            n = byid.get(pid)
            if n is None: continue
            if ev == "THREADY": ready[(pid, tid)] = t
            elif ev == "THRUNNING":
                cpus[n][cpu] = cpus[n].get(cpu, 0) + 1
                if (pid, tid) in ready: waits[n].append(t - ready.pop((pid, tid)))
    out = {"cycles_per_sec": hz}
    for n in pids:
        us = [w * 1e6 / hz for w in waits[n]] if hz else []
        out[n] = {"wakeups": len(us), "runs_per_cpu": cpus[n]}
        if us: out[n].update(median_us=round(pct(us, 0.5), 1), p99_us=round(pct(us, 0.99), 1), max_us=round(max(us), 1))
    return out

def power():
    cur, volt = {}, {}
    for m in re.finditer(r"(\w+)_([AV])\s+(?:current|volt)\(\d+\)=([\d.]+)", sh("vcgencmd pmic_read_adc", 60)):
        (cur if m.group(2) == "A" else volt)[m.group(1)] = float(m.group(3))
    return round(sum(cur[n] * volt[n] for n in cur if n in volt), 2)      # PMIC rails only, not the power at the plug

SECS = int(os.environ.get("SQ_TRACE_SECONDS", "10"))            # how long the kernel trace runs (the default is the 10 s of the first measurement)
PERIOD_MS = int(os.environ.get("SQ_TRACE_PERIOD_MS", "20"))     # ECU message period: 4 gives five times the normal bus load
TRAFFIC_S = SECS + 30
TICKS = TRAFFIC_S * 1000 // PERIOD_MS                          # the session counter the second phase continues from

def traffic(seconds, session):
    return subprocess.Popen([sys.executable, os.path.join(ROOT, "original", "sim", "ecu_sim.py"), "--src", "0.0.0.0", "--dst", ADDR + ":30509",
                             "--seconds", str(seconds), "--start-session", str(session), "--period-ms", str(PERIOD_MS)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def phase(name, label, out):
    api = lambda: json.load(urllib.request.urlopen(f"http://{ADDR}:8088/api/sentinel", timeout=10))
    time.sleep(3); s0 = api(); sim = traffic(TRAFFIC_S, 100 if name == "idle" else 100 + TICKS)   # the second phase continues where the first stopped: a jump is refused
    time.sleep(5)
    watts = [power()]
    pids = {}
    for line in sh("pidin -F '%a %A'").splitlines():
        p = line.split(None, 1)
        if len(p) == 2 and "sentineld" in p[1] and "sandbox" not in p[1]: pids["sentineld"] = p[0]
        if len(p) == 2 and "llama-server" in p[1] and "sandbox-run" not in p[1]: pids[f"llama-server-{len(pids)}"] = p[0]
    sh(f"tracelogger -s {SECS} -F 1 -F 2 -F 3 -F 6 -F 7 -S {min(1000, max(300, SECS * 16))}M -f /mydata/trace.kev >/dev/null 2>&1", SECS + 110)
    watts += [power(), power()]
    sim.wait(TRAFFIC_S + 60); time.sleep(2); s1 = api()
    kev = os.path.join(out, f"trace-{label}-{name}.kev"); txt = kev + ".txt"
    subprocess.run(["scp", *K, f"root@{ADDR}:/mydata/trace.kev", kev], timeout=1800, check=True)
    sh("rm -f /mydata/trace.kev")
    host = os.path.expanduser("~/qnx800/host/linux/x86_64")     # the decoder wants the SDP environment
    r = subprocess.run([PRINTER, "-f", kev, "-o", txt], timeout=3600, capture_output=True, text=True,
                       env=dict(os.environ, QNX_HOST=host, QNX_TARGET=os.path.expanduser("~/qnx800/target/qnx")))
    if not os.path.exists(txt): print("traceprinter failed:", (r.stdout + r.stderr)[-200:])
    res = parse(txt, pids) if os.path.exists(txt) else {}
    res.update(pmic_watts=watts, accepted=s1.get("accepted", 0) - s0.get("accepted", 0), dropped=s1.get("dropped", 0) - s0.get("dropped", 0), pids=pids)
    return res

def main():
    label = sys.argv[1]; out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "original", "bench", "pi-campaign", "trace")
    os.makedirs(out, exist_ok=True)
    rules = json.load(open(os.path.join(ROOT, "original", "config", "sentinel-rules.json")))
    for r in rules["rules"]: r["sources"] = sorted(set(r.get("sources", [])) | {ME})
    sh(f"mkdir -p {S}/run && cat > {S}/run/sentinel-rules.vm.json", inp=json.dumps(rules))
    sh(f"export SQ_LAPTOP={ME} SQ_RULES={S}/run/sentinel-rules.vm.json SQ_NO_LLM=1; {S}/scripts/start-vehicle.sh stop </dev/null >/dev/null 2>&1; "
       f"{S}/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1")
    result = {"label": label, "idle": phase("idle", label, out)}
    run = (f"LD_LIBRARY_PATH={S}/lib:/proc/boot:/system/lib SQ_STATE_DIR=/tmp {S}/bin/sandbox-run -C 1-3 -S -u 1110 -m 9000 -p %d -- "
           f"{S}/bin/llama-server -m /mydata/models/%s -c 4096 -lm none -fit off -np 1 -t 3 --host 127.0.0.1 --port %d >/mydata/load-%d.log 2>&1 </dev/null &")
    sh("(" + run % (5, "gemma-4-E2B_q4_0-it.gguf", 8091, 8091) + "); (" + run % (3, "foundation-sec-1.1-8b-instruct-q4_k_m.gguf", 8092, 8092) + ")")
    try:
        for _ in range(90):
            if sh("curl -s -m 2 http://127.0.0.1:8091/health; curl -s -m 2 http://127.0.0.1:8092/health").count('"ok"') == 2: break
            time.sleep(3)
        ask = "(curl -s -m 600 http://127.0.0.1:%d/completion -d '{\"prompt\":\"Describe every part of a vehicle.\",\"n_predict\":%d,\"ignore_eos\":true}' >/dev/null 2>&1 </dev/null &)"
        sh(ask % (8091, 900) + "; " + ask % (8092, 400)); time.sleep(20)
        result["two_models"] = phase("two-models", label, out)
    finally:
        sh("pidin -F '%a %A' | grep '[l]lama-server .*--port 809[12]' | while read -r p _; do kill $p; done; rm -f /mydata/load-809[12].log")
    json.dump(result, open(os.path.join(out, f"trace-{label}.json"), "w"), indent=1)
    for k in ("idle", "two_models"):
        r = result.get(k, {}); d = r.get("sentineld", {})
        print(f"{label} {k}: detector waited median {d.get('median_us')} us, p99 {d.get('p99_us')} us, max {d.get('max_us')} us over {d.get('wakeups')} wake-ups, "
              f"CPUs {d.get('runs_per_cpu')}; accepted {r.get('accepted')}, dropped {r.get('dropped')}; PMIC rails {r.get('pmic_watts')} W")

if __name__ == "__main__":
    if len(sys.argv) > 3 and sys.argv[1] == "--parse": print(json.dumps(parse(sys.argv[2], {"sentineld": sys.argv[3]}), indent=1))
    else: main()
