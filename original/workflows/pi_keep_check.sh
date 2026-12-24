#!/bin/bash
# The anomaly samples survive a restart (SQ_BASELINE_KEEP=1): learn a few on the board, restart, and the detector must say
# it restored them.   original/workflows/pi_keep_check.sh
set -u
cd "$(dirname "$0")/../.." || exit 2
PI=${SQ_PI:-root@10.0.0.2}; S=/mydata/sentinel
ssh -i keys/pi_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 "$PI" "
  S=$S; V=\$S/scripts/start-vehicle.sh
  E='env SQ_PIPELINE=1 SQ_PIPELINE_S=100000 SQ_VECTOR_S=5 SQ_BASELINE_N=5 SQ_BASELINE_KEEP=1'
  \$V stop </dev/null >/dev/null 2>&1; rm -f \$S/run/state/anomaly.samples; : >\$S/run/detectd.log
  \$E \$V start </dev/null >/dev/null 2>&1; toybox sleep 60
  kept=\$(wc -c <\$S/run/state/anomaly.samples 2>/dev/null || echo 0)
  \$V stop </dev/null >/dev/null 2>&1; toybox sleep 3; \$E \$V start </dev/null >/dev/null 2>&1; toybox sleep 15
  line=\$(grep 'restored from' \$S/run/detectd.log | tail -1 | cut -c26-)
  \$V stop </dev/null >/dev/null 2>&1; rm -f \$S/run/state/anomaly.samples
  echo \"kept bytes before the restart: \$kept\"; echo \"after the restart: \${line:-nothing restored}\"
  [ -n \"\$line\" ] && echo '1/1 checks passed' || { echo '0/1 checks passed'; exit 1; }
"
