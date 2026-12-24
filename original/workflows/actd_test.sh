#!/bin/sh
# actd, the small program that does the gate's three root-only responses, against the real binary (host or vehicle).
#   original/workflows/actd_test.sh [bin dir]
# Runs as whoever calls it (the pipe is handed to that user): nothing outside a temporary folder is touched.
BIN=${1:-build}; [ -x "$BIN/actd" ] || { echo "no actd in $BIN"; exit 2; }
T=$(mktemp -d); trap 'kill $PID $SL 2>/dev/null; rm -rf "$T"' EXIT; mkdir -p "$T/run/state"; ME=$(id -u); n=0; bad=0
check() { n=$((n+1)); if eval "$2"; then echo "PASS $1"; else bad=$((bad+1)); echo "FAIL $1"; fi; }
SQ_AUTH_KEYS="$T/ak" "$BIN/actd" -f "$T/run/actd.fifo" -u "$ME" -r "$T/run" -s "$T/run/state" > "$T/log" 2>&1 & PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -p "$T/run/actd.fifo" ] && break; sleep 1; done
sleep 1
R="$T/run/state/actd_results.jsonl"
req() { printf '%s\n' "$1" > "$T/run/actd.fifo"; sleep 2; }
check "the pipe is made, write-only, for the gate's user" '[ -p "$T/run/actd.fifo" ] && [ "$(ls -ld "$T/run/actd.fifo" | cut -c1-10)" = "p-w-------" ]'
sleep 300 & SL=$!; echo $SL > "$T/run/victim.pid"
req "stop_service victim"
check "stop_service: the service is stopped and its pid file removed" '! kill -0 $SL 2>/dev/null && [ ! -f "$T/run/victim.pid" ] && grep -q "stopped" "$R"'
req "stop_service ../etc/passwd"
check "stop_service: a name with a path in it is refused" 'grep -q "bad name" "$R"'
echo evil > "$T/bad.bin"
req "quarantine_file $T/bad.bin"
check "quarantine_file: the file is moved aside (mode 0, hash in the name), not deleted" '[ ! -f "$T/bad.bin" ] && ls "$T/run/quarantine"/bad.bin.* >/dev/null 2>&1 && [ "$(ls -l "$T/run/quarantine"/bad.bin.* | cut -c1-10)" = "----------" ]'
req "quarantine_file /nonexistent/file"
check "quarantine_file: a missing file is reported, nothing happens" 'grep -q "not a regular readable file" "$R"'
printf 'ssh-ed25519 AAAAkeepthis sentinel-pi\nssh-ed25519 AAAAbadbadbadbadbadbad attacker@evil\n' > "$T/ak"
req "revoke_ssh_key AAAAbadbadbadbadbadbad"
check "revoke_ssh_key: the matching key is removed, the deploy key stays, a backup is kept" '! grep -q attacker "$T/ak" && grep -q keepthis "$T/ak" && [ -f "$T/ak.revoked.bak" ]'
req "format_disk /"
check "anything else is ignored" 'grep -q "ignored a line" "$T/log"'
check "every answer is one JSON line the gate can read" '[ "$(wc -l < "$R")" -ge 5 ] && ! grep -qv "^{\"action\":\"respond\." "$R"'
echo "$((n-bad))/$n actd checks passed"; [ $bad = 0 ]
