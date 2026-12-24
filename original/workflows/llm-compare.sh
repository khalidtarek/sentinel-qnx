#!/bin/bash
# Run the perf and quality benchmarks for each model on a local llama-server (laptop baseline).
#   original/workflows/llm-compare.sh <label> <threads> model.gguf [model2.gguf ...]
# One model at a time, nothing else heavy running. Server: ${LLAMA_SERVER:-~/qnx_tmp/llama-host/bin/llama-server}
set -u
LABEL=${1:?label}; THR=${2:?threads}; shift 2
SRV=${LLAMA_SERVER:-$HOME/qnx_tmp/llama-host/bin/llama-server}; HERE=$(cd "$(dirname "$0")/../.." && pwd); cd "$HERE"
for M in "$@"; do
  echo "=== $M"; pkill -x llama-server 2>/dev/null; sleep 2
  "$SRV" -m "$M" -c 2048 -t "$THR" -lm "${LM:-none}" --host 127.0.0.1 --port 8080 > "/tmp/llama-$LABEL.log" 2>&1 &
  P=$!; T0=$(date +%s)
  for i in $(seq 1 600); do curl -s -m 2 http://127.0.0.1:8080/health | grep -q '"ok"' && break; sleep 2; done
  echo "load_time_s=$(( $(date +%s) - T0 )) lm=${LM:-none} model=$(basename "$M") label=$LABEL" | tee -a original/bench/results/load-times.txt
  case "${MODES:-perf quality}" in *perf*) python3 -I original/workflows/llm-bench.py perf    --server http://127.0.0.1:8080 --model "$M" --server-bin "$SRV" --pid $P --label "$LABEL" ;; esac
  case "${MODES:-perf quality}" in *quality*) python3 -I original/workflows/llm-bench.py quality --cases "${CASES:-40}" --server http://127.0.0.1:8080 --model "$M" --server-bin "$SRV" --pid $P --label "$LABEL" ;; esac
  kill $P 2>/dev/null; wait $P 2>/dev/null
done
echo ALLDONE
