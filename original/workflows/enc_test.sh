#!/bin/sh
# Encryption at rest, checked on a QNX target (VM or Pi). Runs ON the target as root:
#   ssh root@target 'sh -s' < original/workflows/enc_test.sh
# It creates a throw-away volume, tries it, and removes it. It refuses to run where a volume already exists, so it can
# never destroy real keys. It stops the services and leaves them stopped.
# It works in a separate install directory that only links to the real programs: `unlock` moves keys and state onto the
# volume and this test deletes the volume, so it must never see the vehicle's own.
REAL=${SQ_ROOT:-/mydata/sentinel}; S=${SQ_ENC_TEST_ROOT:-/data/enc-test}
export LD_LIBRARY_PATH=$REAL/lib:/proc/boot:/system/lib
[ -f /dev/shmem/sq.secure ] && { echo "FAIL an encrypted volume is unlocked: lock it first"; exit 2; }
[ -e "$S" ] && [ ! -f "$S/.enc-test" ] && { echo "FAIL $S exists and is not a test directory: not touching it"; exit 2; }
SQ_ROOT=$REAL $REAL/scripts/start-vehicle.sh stop >/dev/null 2>&1
rm -rf "$S"; mkdir -p "$S" && : >"$S/.enc-test" || exit 2
for d in bin etc lib scripts www; do ln -s "$(toybox realpath "$REAL/$d")" "$S/$d"; done
export SQ_ROOT=$S LD_LIBRARY_PATH=$S/lib:/proc/boot:/system/lib SQ_NO_LLM=1 SQ_SECURE_MB=64
V="$S/scripts/start-vehicle.sh"; R=$(toybox realpath "$S")
PASSPHRASE=sentinel-enc-test-only
n=0; bad=0
check() { n=$((n+1)); if eval "$2"; then echo "PASS $1"; else bad=$((bad+1)); echo "FAIL $1"; fi; }
G="env SQ_STATE_DIR=$S/run/state $S/bin/gatectl"
$V stop >/dev/null 2>&1
o=$(printf '%s\n' "$PASSPHRASE" | $V unlock 2>&1)
check "unlock creates an encrypted volume (and tests it before use)" 'echo "$o" | grep -q "are on the encrypted volume"'
$V start </dev/null >/dev/null 2>&1; sleep 8
$V rebaseline >/dev/null 2>&1
check "keys are on the volume, none in the plain directory" '[ "$(ls $R/vault/enc/hsm | grep -c .)" -gt 0 ] && [ "$(ls $R/hsm 2>/dev/null | grep -c .)" = 0 ]'
$G freeze >/dev/null 2>&1; $G unfreeze >/dev/null 2>&1
check "the audit chain is on the volume and verifies" '$G audit 2>/dev/null | grep -q "\"ok\":true" && [ -s $R/vault/enc/audit/audit.jsonl ]'
P1=$($S/bin/hsmctl pub vehicle 2>/dev/null | head -2 | tail -1); kill "$(cat $S/run/hsmd.pid)"; sleep 6
check "a restarted hsmd has the same keys" '[ -n "$P1" ] && [ "$P1" = "$($S/bin/hsmctl pub vehicle 2>/dev/null | head -2 | tail -1)" ]'
echo "marker-SQPLAINTEXT-4471" >"$S/run/state/marker.txt"
$V lock >/dev/null 2>&1
check "after lock the files cannot be read" '! grep -q SQPLAINTEXT "$R/vault/enc/state/marker.txt" 2>/dev/null'
sync
check "the raw image holds no marker, private key or audit text" \
    '[ "$(grep -a -c SQPLAINTEXT-4471 $R/secure.img)" = 0 ] && [ "$(grep -a -c "PRIVATE KEY" $R/secure.img)" = 0 ] && [ "$(grep -a -c "\"what\":\"operator\"" $R/secure.img)" = 0 ]'
o=$($V start </dev/null 2>&1)
check "start refuses while locked" 'echo "$o" | grep -q "^locked" && ! echo "$o" | grep -q "^started"'
o=$(printf '%s\n' "not-the-passphrase" | $V unlock 2>&1)
check "a wrong passphrase is refused" 'echo "$o" | grep -q "unlock failed"'
o=$(printf '%s\n' "$PASSPHRASE" | $V unlock 2>&1)
check "the right passphrase restores the data" 'grep -q SQPLAINTEXT "$S/run/state/marker.txt" 2>/dev/null'
$V lock >/dev/null 2>&1
rm -rf "$S"
echo "$((n-bad))/$n encryption checks passed (the test directory is removed; start the vehicle again as usual)"
[ $bad = 0 ]
