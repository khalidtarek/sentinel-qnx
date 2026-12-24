#!/bin/bash
# Everything to do once the Pi is up, in order, from this machine. Each step can be run alone.
#   original/workflows/pi_bringup.sh                 # build deploy models check e2e enc pipeline bench collect
#   original/workflows/pi_bringup.sh deploy models   # just these
#   original/workflows/pi_bringup.sh --big models    # also the 10 GB Qwen3-30B (mmap experiment)
# Results go to ~/qnx_tmp/pi-<date>/ and a summary is printed. A failed step does not stop the later ones, except deploy.
set -u
cd "$(dirname "$0")/../.."
BIG=0; [ "${1:-}" = --big ] && { BIG=1; shift; }
STEPS=${*:-"build deploy models check e2e enc pipeline bench collect"}
ADDR=${SQ_PI_ADDR:-10.0.0.2}; export SQ_PI_ADDR=$ADDR; ME=${SQ_LAPTOP:-10.0.0.10}; export SQ_LAPTOP=$ME
PI=${SQ_PI:-root@$ADDR}; export SQ_PI=$PI; S=/mydata/sentinel
O=(-i "$PWD/keys/pi_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 -o ServerAliveInterval=15)
OUT=$HOME/qnx_tmp/pi-$(date +%Y%m%d-%H%M); mkdir -p "$OUT"
SUMMARY=$OUT/summary.txt
note() { echo "$*" | tee -a "$SUMMARY"; }
on() { timeout "${T:-120}" ssh "${O[@]}" "$PI" "$@"; }

on true || { note "FAIL the Pi does not answer on $PI"; exit 1; }
note "== $(date -u +%FT%TZ) commit $(git log --oneline | head -1 | cut -c1-7)"
note "board: $(on 'uname -n; pidin info | grep -m1 -o "Cortex-A76 [0-9]*MHz"; pidin info | grep -m1 -o "FreeMem:[^ ]*"' | tr '\n' ' ')"
note "disks: $(on 'df -k 2>/dev/null | grep -E " /usr/| /data/| /mydata/" | while read d a b c p m; do echo -n "$m=$d "; done')"
note "temperature: $(on 'cat /dev/thermal' 2>/dev/null) C"

for step in $STEPS; do
    note "-- $step"
    case $step in
    build)
        ( unset NAME; source "$HOME/qnx800/qnxsdp-env.sh" >/dev/null 2>&1
          cmake --build build -j4 >"$OUT/host-build.log" 2>&1 || cmake -B build >"$OUT/host-build.log" 2>&1 && cmake --build build -j4 >>"$OUT/host-build.log" 2>&1
          original/workflows/build-qnx.sh aarch64le >"$OUT/qnx-build.log" 2>&1 ) && note "PASS build (warnings: $(grep -c 'warning:' "$OUT/qnx-build.log"))" || note "FAIL build, see $OUT/qnx-build.log" ;;
    deploy)
        on "$S/scripts/start-vehicle.sh stop" >/dev/null 2>&1
        if (source "$HOME/qnx800/qnxsdp-env.sh" >/dev/null 2>&1; original/workflows/deploy.sh aarch64le "$PI" "${O[@]}" >"$OUT/deploy.log" 2>&1); then note "PASS deploy"
        else note "FAIL deploy, see $OUT/deploy.log"; exit 1; fi ;;
    models)
        list="gemma-4-E2B_q4_0-it.gguf bge-small-en-v1.5-q8_0.gguf gemma-4-E4B_q4_0-it.gguf foundation-sec-1.1-8b-instruct-q4_k_m.gguf"     # = get-models.sh pipeline
        [ $BIG = 1 ] && list="$list Qwen3-30B-A3B-Instruct-2507-Q3_K_S-2.70bpw.gguf"
        on "mkdir -p /mydata/models"
        for f in $list; do
            want=$(grep " $f\$" original/config/models.sha256 | cut -d' ' -f1)
            have=$(T=900 on "[ -f /mydata/models/$f ] && toybox sha256sum /mydata/models/$f" | cut -d' ' -f1)
            if [ "$have" != "$want" ]; then
                t0=$(date +%s); timeout 3600 scp "${O[@]}" "$HOME/models/$f" "$PI:/mydata/models/" 2>/dev/null
                have=$(T=900 on "toybox sha256sum /mydata/models/$f" | cut -d' ' -f1); note "   copied $f in $(( $(date +%s)-t0 )) s"
            fi
            [ "$have" = "$want" ] && note "PASS model $f" || note "FAIL model $f: hash differs or missing"
        done; on sync ;;
    check)
        T=400 on "$S/scripts/target-check.sh" >"$OUT/target-check.md" 2>&1
        note "target-check: $(grep -c '| PASS |' "$OUT/target-check.md") PASS, $(grep -c '| FAIL |' "$OUT/target-check.md") FAIL" ;;
    e2e)
        timeout 900 python3 -u original/workflows/e2e_vm.py --build build --target "$PI" --dash "http://$ADDR:8088" --ids "$ADDR:30509" --me "$ME" \
            --src 0.0.0.0 --uplink-host 127.0.0.1 --uplink-port 7543 "${O[@]:0:8}" >"$OUT/e2e.log" 2>&1
        note "e2e: $(tail -1 "$OUT/e2e.log")"; grep '^FAIL' "$OUT/e2e.log" | cut -c1-200 | tee -a "$SUMMARY" ;;
    enc)
        T=400 on 'sh -s' <original/workflows/enc_test.sh >"$OUT/enc.log" 2>&1
        note "encryption: $(tail -1 "$OUT/enc.log")"; grep '^FAIL' "$OUT/enc.log" | tee -a "$SUMMARY" ;;
    pipeline)
        timeout 3000 python3 -u original/workflows/pipeline_vm.py --pi >"$OUT/pipeline.log" 2>&1
        note "pipeline: $(grep 'checks passed' "$OUT/pipeline.log")"; grep '^FAIL' "$OUT/pipeline.log" | cut -c1-200 | tee -a "$SUMMARY" ;;
    bench)
        on "$S/scripts/start-vehicle.sh stop" >/dev/null 2>&1
        for m in gemma-4-E2B_q4_0-it.gguf gemma-4-E4B_q4_0-it.gguf foundation-sec-1.1-8b-instruct-q4_k_m.gguf; do      # every model in a role
            timeout 3600 original/workflows/pi_bench.sh "$m" 12 >"$OUT/bench-$m.log" 2>&1
            note "bench $m: $(grep -E 'load_time_s|wrote' "$OUT/bench-$m.log" | head -2 | tr '\n' ' ') temperature after: $(on 'cat /dev/thermal' 2>/dev/null) C"
        done
        python3 original/workflows/llm-report.py >/dev/null 2>&1 && note "docs/benchmarks.md regenerated (commit it)" ;;
    collect)
        T=120 on "cd $S && tar -cf - run/*.log run/state/*.json run/state/*.jsonl 2>/dev/null" | tar -xf - -C "$OUT" 2>/dev/null
        note "logs copied to $OUT" ;;
    *) note "unknown step $step" ;;
    esac
done
note "== done; summary in $SUMMARY"
