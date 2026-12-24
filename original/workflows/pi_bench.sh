#!/bin/bash
# Model speed and answer quality on the Pi 5 itself. The server runs there as in production (sandbox-run, unprivileged,
# 3 threads so that core 0 stays with the detector); this machine only sends requests through an ssh tunnel.
#   original/workflows/pi_bench.sh <model file name> [cases] [threads]      # models in /mydata/models on the Pi and ~/models here
set -eu
cd "$(dirname "$0")/../.."
M=${1:?model file name}; CASES=${2:-12}; T=${3:-3}
PI=${SQ_PI:-root@10.0.0.2}; S=/mydata/sentinel
O=(-i "$PWD/keys/pi_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 -o ServerAliveInterval=15)
info="Raspberry Pi 5, QNX 8.0, $(ssh "${O[@]}" "$PI" "pidin info | grep -m1 -o 'Cortex-A76 [0-9]*MHz'"), $T threads, model on NVMe"
t0=$(date +%s)
# separate statements, so that only the server is put in the background: a backgrounded `cd && ...` keeps the ssh session
# open and this command would never return
ssh "${O[@]}" "$PI" "cd $S || exit 1; LD_LIBRARY_PATH=$S/lib:/proc/boot:/system/lib bin/sandbox-run -S -u 1110 -m 14000 -- bin/llama-server -m /mydata/models/$M -lm none -fit off -np 1 -t $T -c 4096 --host 127.0.0.1 --port 8090 >/mydata/bench-server.log 2>&1 </dev/null & echo \$! >/mydata/bench-server.pid"
ssh "${O[@]}" -f -N -o ExitOnForwardFailure=yes -L 8090:127.0.0.1:8090 "$PI"
tunnel=$(pgrep -n -f -- "-L 8090:127.0.0.1:8090")
cleanup() {
    kill "$tunnel" 2>/dev/null || true
    # sandbox-run forwards the signal to the server it started
    # a server busy with a long answer can outlive its launcher (seen on the Pi): then stop it by its own process id
    ssh "${O[@]}" "$PI" 'kill $(cat /mydata/bench-server.pid) 2>/dev/null; rm -f /mydata/bench-server.pid; sleep 5
        pidin -F "%a %A" | grep "[l]lama-server .*--port 8090" | while read -r p _; do kill "$p"; done' || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM
until curl -s -m 5 http://127.0.0.1:8090/health | grep -q '"ok"'; do
    [ $(( $(date +%s) - t0 )) -lt 900 ] || { echo "server not ready after 900 s"; ssh "${O[@]}" "$PI" 'tail -5 /mydata/bench-server.log'; exit 1; }
    read -r -t 3 < <(tail -f /dev/null) || true
done
echo "load_time_s=$(( $(date +%s) - t0 )) lm=none model=$M label=pi" | tee -a original/bench/results/load-times.txt
python3 original/workflows/llm-bench.py perf --server http://127.0.0.1:8090 --model "$HOME/models/$M" --label pi --host-info "$info"
[ "$CASES" = 0 ] || python3 original/workflows/llm-bench.py quality --server http://127.0.0.1:8090 --model "$HOME/models/$M" --label pi --host-info "$info" --cases "$CASES"
