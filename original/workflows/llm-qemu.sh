#!/bin/bash
# Run the llama-server on the QNX x86_64 VM (QEMU, KVM) and benchmark it through an ssh tunnel.
#   original/workflows/llm-qemu.sh <label> <threads> <modes> <cases> model-file-in-/data/models ...
# VM prerequisites: llama-server in /data/llm, models in /data/models, ssh key ~/.ssh/sq_vm_new on port 2222.
set -u
LABEL=${1:?}; THR=${2:?}; MODES=${3:?}; CASES=${4:?}; shift 4
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i ${SQ_VM_KEY:-$HOME/.ssh/sq_vm_ed25519}"
S() { ssh $O -p 2222 root@127.0.0.1 "$@"; }
cd "$(cd "$(dirname "$0")/../.." && pwd)"
for M in "$@"; do
  echo "=== $M on QNX ($(S uname -sr))"
  S 'slay -f llama-server' >/dev/null 2>&1; sleep 2
  S "cd /data/llm && (nohup ./llama-server -m /data/models/$M -c 2048 -t $THR -lm none --host 127.0.0.1 --port 8080 > /data/llm/server.log 2>&1 &)" 
  ssh -f -N $O -p 2222 -L 18080:127.0.0.1:8080 root@127.0.0.1; T0=$(date +%s)
  for i in $(seq 1 900); do curl -s -m 3 http://127.0.0.1:18080/health | grep -q '"ok"' && break; sleep 2; done
  echo "load_time_s=$(( $(date +%s) - T0 )) lm=none model=$M label=$LABEL (QNX)" | tee -a original/bench/results/load-times.txt
  case "$MODES" in *perf*) python3 -I original/workflows/llm-bench.py perf --server http://127.0.0.1:18080 --model "$HOME/models/$M" --label "$LABEL" ;; esac
  case "$MODES" in *quality*) python3 -I original/workflows/llm-bench.py quality --cases "$CASES" --server http://127.0.0.1:18080 --model "$HOME/models/$M" --label "$LABEL" ;; esac
  kill $(pgrep -f "L 18080" | head -1) 2>/dev/null; S 'slay -f llama-server' >/dev/null 2>&1
done
echo QEMUDONE
