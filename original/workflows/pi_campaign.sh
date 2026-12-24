#!/bin/bash
# Repeated test and measurement runs on the Pi, unattended. Every run is recorded, failed ones too.
#   original/workflows/pi_campaign.sh <out dir>
# Runs the lines of <out dir>/queue one at a time and removes each when it starts, so the queue can be edited while it runs.
# A line is one of:
#   check | e2e | enc | drills | reh | reh-pl | pipe [--pair]   test suites (the stack is restarted and rebaselined first)
#   bench <model file> | soak                               model speed and heat on the board
#   cmd <name> <command...>                                 any other measurement; its output is kept
# Results: <out dir>/runs.jsonl (one line per run) and <out dir>/<nn>-<name>.log
set -u
cd "$(dirname "$0")/../.." || exit 2
OUT=${1:?out dir}; mkdir -p "$OUT"; Q=$OUT/queue; touch "$Q"
PI=${SQ_PI:-root@10.0.0.2}; S=/mydata/sentinel
O=(-i "$PWD/keys/pi_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 -o ServerAliveInterval=15)
on() { timeout "${T:-120}" ssh "${O[@]}" "$PI" "$@" 2>/dev/null; }
temp() { on 'cat /dev/thermal' | awk '{print $1; exit}'; }
freemem() { on 'pidin info' | grep -o 'FreeMem:[^ /]*' | cut -d: -f2; }
nap() { read -r -t "$1" < <(tail -f /dev/null) || true; }
code() { git log -1 --format=%h -- CMakeLists.txt original/apps original/config original/workflows/start-vehicle.sh third_party; }
reset_stack() {
    T=600 on "$S/scripts/start-vehicle.sh stop </dev/null >/dev/null 2>&1; SQ_NO_LLM=1 $S/scripts/start-vehicle.sh start </dev/null >/dev/null 2>&1; $S/scripts/start-vehicle.sh rebaseline >/dev/null 2>&1; sync"
}
n=$(ls "$OUT"/*.log 2>/dev/null | wc -l)
# what is really installed on the board (the git tree here may move on while the campaign runs)
DEPLOYED=$(T=300 on "cat $S/bin/* $S/scripts/*.sh | sha256sum" | cut -c1-12)
while :; do
    line=$(head -n 1 "$Q"); [ -n "$line" ] || break
    sed -i 1d "$Q"
    read -r kind a rest <<<"$line"
    n=$((n + 1)); name=$kind; [ "$kind" = bench ] && name=bench-${a%%_*}; [ "$kind" = cmd ] && name=$a; [ "$kind $a" = "pipe --pair" ] && name=pipe-pair; [ "$kind $a" = "pipe --duo" ] && name=pipe-duo
    log=$OUT/$(printf '%03d' $n)-$name.log
    # models left loaded by the run before (with their background work) keep the board hot: stop them first
    on "pidin -f aA | grep -q '[l]lama-server' && $S/scripts/start-vehicle.sh stop </dev/null >/dev/null 2>&1" >/dev/null
    # the board's temperature driver has crashed twice: bring it back, and say so in the campaign's output
    on '[ -e /dev/thermal ] || { (rpi_thermal </dev/null >/tmp/rpi_thermal.log 2>&1 &); echo restarted; }' | grep -q restarted && echo "   the temperature driver had stopped: restarted before run $n"
    for i in $(seq 1 60); do                       # every run starts from a cool board (SQ_COOL_C, default 50 C; or after 15 minutes)
        t=$(temp); [ -n "$t" ] && awk -v t="$t" -v m="${SQ_COOL_C:-50}" 'BEGIN{exit !(t < m)}' && break
        # no reading (the firmware mailbox can wedge until a reboot): a fixed two-minute pause, not the full 15
        [ -z "$t" ] && { echo "   no temperature reading: pausing 2 minutes before run $n"; nap 120; break; }
        nap 15
    done
    case $kind in check|e2e|enc|drills|reh|reh-pl|pipe) reset_stack ;; esac
    t0=$(date +%s); start=$(date -u +%FT%TZ); c=$(code); head=$(git log -1 --format=%h); t_in=$(temp); m_in=$(freemem)
    echo "== $(date +%T) run $n: $line (code $c)"
    case $kind in
    check)   T=400 on "$S/scripts/target-check.sh" >"$log" 2>&1; rc=$?
             sum="$(grep -c '| PASS |' "$log") PASS, $(grep -c '| FAIL |' "$log") FAIL" ;;
    e2e)     timeout 1200 original/workflows/pi_bringup.sh e2e >"$log" 2>&1; rc=$?; sum=$(grep -m1 '^e2e:' "$log") ;;
    enc)     timeout 900 original/workflows/pi_bringup.sh enc >"$log" 2>&1; rc=$?; sum=$(grep -m1 '^encryption:' "$log") ;;
    drills)  timeout 2400 python3 original/workflows/drills_vm.py --pi >"$log" 2>&1; rc=$?
             sum="$(grep -c '^PASS' "$log") PASS, $(grep -c '^FAIL' "$log") FAIL, $(grep -c '^SKIP' "$log") SKIP" ;;
    reh)     timeout 2400 python3 original/workflows/rehearse_vm.py --pi --suite >"$log" 2>&1; rc=$?; sum=$(grep 'checks passed' "$log") ;;
    reh-pl)  timeout 2400 python3 original/workflows/rehearse_vm.py --pi --suite --pipeline >"$log" 2>&1; rc=$?; sum=$(grep 'checks passed' "$log") ;;
    pipe)    timeout 6000 python3 original/workflows/pipeline_vm.py --pi $a >"$log" 2>&1; rc=$?; sum=$(grep 'checks passed' "$log")
             T=120 on "cd $S/run && for f in llama-*.log; do echo \"## \$f\"; grep -E 'print_timing.*eval time' \$f; done; echo '## jobs'; cat state/jobs.jsonl" >"${log%.log}.board" ;;
    bench)   timeout 5400 original/workflows/pi_bench.sh "$a" 12 >"$log" 2>&1; rc=$?; sum=$(grep -m1 load_time_s "$log") ;;
    soak)    timeout 3600 python3 original/workflows/pi_soak.py >"$log" 2>&1; rc=$?; sum=$(tail -n 1 "$log") ;;
    cmd)     timeout 21600 bash -c "$rest" >"$log" 2>&1; rc=$?; sum=$(tail -n 1 "$log") ;;
    *)       rc=2; sum="unknown stage"; : >"$log" ;;
    esac
    fails=$(grep -E '^FAIL' "$log" | cut -c1-200 | head -8)
    python3 - "$OUT/runs.jsonl" "$n" "$line" "$start" "$(($(date +%s) - t0))" "$rc" "$c" "$head" "$t_in" "$(temp)" "$m_in" "$(freemem)" "$sum" "$fails" "${log##*/}" "$DEPLOYED" <<'PY'
import json, sys
k = "run stage start seconds rc code head temp_start temp_end free_start free_end summary failures log deployed".split()
open(sys.argv[1], "a").write(json.dumps(dict(zip(k, sys.argv[2:]))) + "\n")
PY
    echo "   rc=$rc $(($(date +%s) - t0)) s  $sum"
    [ -z "$fails" ] || echo "$fails"
done
reset_stack
echo "== $(date +%T) queue empty"
