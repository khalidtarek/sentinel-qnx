#!/bin/bash
# The accuracy sets of kpi.py with the model running on the Pi (sandboxed, uid 1110, cores 1-3); this machine only sends
# the cases through an ssh tunnel.   original/workflows/pi_kpi.sh <actions|reviewer|mapping|sweep|indicators|scripts|config|advisories|qa> <E2B|E4B|FS>
set -eu
# a fourth argument limits the run to the first N cases; SQ_HOST_ADVISOR names a frozen copy of the host advisor
cd "$(dirname "$0")/../.."
SET=${1:?set}; NAME=${2:?E2B, E4B or FS}     # a third argument names a repeat run, so that it is not skipped as done
case $NAME in
    E2B) M=gemma-4-E2B_q4_0-it.gguf; CTX=4096; LABEL=pi-gemma-E2B${3:+-$3} ;;
    E4B) M=gemma-4-E4B_q4_0-it.gguf; CTX=8192; LABEL=pi-gemma-E4B${3:+-$3} ;;
    FS)  M=foundation-sec-1.1-8b-instruct-q4_k_m.gguf; CTX=4096; LABEL=pi-foundation-sec${3:+-$3} ;;
    *) echo "unknown model $NAME" >&2; exit 2 ;;
esac
PI=${SQ_PI:-root@10.0.0.2}; S=/mydata/sentinel
O=(-i "$PWD/keys/pi_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 -o ServerAliveInterval=15)
run="LD_LIBRARY_PATH=$S/lib:/proc/boot:/system/lib SQ_STATE_DIR=/tmp $S/bin/sandbox-run -C 1-3 -S -u 1110 -m 14000 -- $S/bin/llama-server -lm none -fit off -np 1 -t 3 --host 127.0.0.1"
ssh "${O[@]}" "$PI" "($run -m /mydata/models/bge-small-en-v1.5-q8_0.gguf --embedding -c 512 --port 8092 >/mydata/kpi-embed.log 2>&1 </dev/null &); ($run -m /mydata/models/$M -c $CTX --port 8091 >/mydata/kpi-server.log 2>&1 </dev/null &)"
ssh "${O[@]}" -N -o ExitOnForwardFailure=yes -L 8091:127.0.0.1:8091 -L 8092:127.0.0.1:8092 "$PI" & TUN=$!
cleanup() {
    kill "$TUN" 2>/dev/null || true
    ssh "${O[@]}" "$PI" 'pidin -F "%a %A" | grep "[l]lama-server .*--port 809[12]" | while read -r p _; do kill "$p"; done' || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM
for i in $(seq 1 180); do
    curl -s -m 3 http://127.0.0.1:8091/health | grep -q '"ok"' && curl -s -m 3 http://127.0.0.1:8092/health | grep -q '"ok"' && break
    [ "$i" = 180 ] && { echo "the model server did not become ready"; exit 1; }
    read -r -t 3 < <(tail -f /dev/null) || true
done
python3 original/workflows/kpi.py run --set "$SET" --label "$LABEL" --heavy http://127.0.0.1:8091 --embed http://127.0.0.1:8092 --advisor "${SQ_HOST_ADVISOR:-build/advisor}" ${4:+--n "$4"}
python3 original/workflows/kpi.py report | grep -E "^$SET +$LABEL"
