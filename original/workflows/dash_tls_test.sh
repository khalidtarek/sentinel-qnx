#!/bin/sh
# The dashboard with TLS and a password, against the real dashd (host or vehicle).
#   original/workflows/dash_tls_test.sh [bin dir] [www dir]        host: build/ and the repository's www; vehicle: /mydata/sentinel/bin and www
# Starts its own dashd on 127.0.0.1:18443 with a throw-away certificate and password; touches nothing else.
BIN=${1:-build}; WWW=${2:-original/apps/dashboard/www}
[ -x "$BIN/dashd" ] && [ -x "$BIN/sq-dashtool" ] || { echo "no dashd and sq-dashtool in $BIN"; exit 2; }
T=$(mktemp -d); trap 'kill $PID 2>/dev/null; rm -rf "$T"' EXIT; ST=$T/state; mkdir -p "$ST"; echo '{"accepted":7}' > "$ST/sentinel.json"
PORT=18443; U=https://127.0.0.1:$PORT; n=0; bad=0; PW="test password 1"
check() { n=$((n+1)); if eval "$2"; then echo "PASS $1"; else bad=$((bad+1)); echo "FAIL $1"; fi; }
"$BIN/sq-dashtool" cert test-dash 2 "$T/c.pem" "$T/k.pem" "DNS:localhost,IP:127.0.0.1" >/dev/null
printf '%s\n' "$PW" | "$BIN/sq-dashtool" hash operator > "$T/auth"
check "a certificate and a password hash are made; the key is mode 600" '[ -s "$T/c.pem" ] && [ -s "$T/auth" ] && ! grep -q "$PW" "$T/auth" && [ "$(ls -l "$T/k.pem" | cut -c1-10)" = "-rw-------" ]'
"$BIN/dashd" -l 127.0.0.1:$PORT -w "$WWW" -s "$ST" -T "$T/c.pem,$T/k.pem" -A "$T/auth" > "$T/log" 2>&1 & PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sk -m 2 -o /dev/null $U/ 2>/dev/null; [ $? != 7 ] && break; sleep 1; done
code() { curl -sk -m 8 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
check "no credentials: 401, and no data" '[ "$(code $U/api/sentinel)" = 401 ] && ! curl -sk -m 5 $U/api/sentinel | grep -q accepted'
check "a wrong password: 401" '[ "$(code -u operator:wrong $U/api/sentinel)" = 401 ]'
check "a wrong user: 401" '[ "$(code -u admin:"$PW" $U/api/sentinel)" = 401 ]'
check "the right password: the data and the page" '[ "$(code -u "operator:$PW" $U/api/sentinel)" = 200 ] && curl -sk -m 5 -u "operator:$PW" $U/api/sentinel | grep -q accepted && [ "$(code -u "operator:$PW" $U/)" = 200 ]'
curl -sk -m 8 -u "operator:$PW" -D "$T/h" -o /dev/null $U/api/sentinel
COOKIE=$(sed -n 's/^[Ss]et-[Cc]ookie: \(sq_session=[0-9a-f]*\).*/\1/p' "$T/h" | tr -d '\r')
check "a login gives a Secure, HttpOnly session cookie" 'grep -qi "^set-cookie:.*Secure" "$T/h" && grep -qi "^set-cookie:.*HttpOnly" "$T/h" && [ -n "$COOKIE" ]'
check "the cookie works without the password; a forged one does not" '[ "$(code -H "Cookie: $COOKIE" $U/api/sentinel)" = 200 ] && [ "$(code -H "Cookie: sq_session=00000000000000000000000000000000" $U/api/sentinel)" = 401 ]'
check "the server stays read-only after a login" '[ "$(code -X POST -u "operator:$PW" $U/api/sentinel)" = 405 ]'
check "TLS 1.3, and HSTS on every answer" 'curl -skv -m 8 -u "operator:$PW" $U/api/sentinel 2>&1 | grep -qi "TLSv1.3" && curl -sk -m 8 -I -u "operator:$PW" $U/ | grep -qi "^strict-transport-security"'
check "plain HTTP on the TLS port gets no data" '! curl -s -m 4 http://127.0.0.1:$PORT/api/sentinel | grep -q accepted'
if command -v openssl >/dev/null && openssl s_client -help 2>&1 | grep -q -- -groups; then
  G=$(printf '' | openssl s_client -connect 127.0.0.1:$PORT -groups X25519MLKEM768 -brief 2>&1 | grep -i 'group')
  case "$G" in *MLKEM*) check "the key exchange is the post-quantum hybrid (X25519MLKEM768)" true ;; "") echo "SKIP the hybrid key exchange: this openssl prints no group" ;; *) check "the key exchange is the post-quantum hybrid (X25519MLKEM768)" false ;; esac
else echo "SKIP the hybrid key exchange: no openssl s_client with -groups here"; fi
kill $PID 2>/dev/null; wait $PID 2>/dev/null
"$BIN/dashd" -l 127.0.0.1:$((PORT+1)) -w "$WWW" -s "$ST" -A "$T/auth" > "$T/log2" 2>&1 & P2=$!; sleep 1
check "a password without TLS is refused at start-up" '! kill -0 $P2 2>/dev/null && grep -q "needs -T" "$T/log2"'
: > "$T/empty"; "$BIN/dashd" -l 127.0.0.1:$((PORT+2)) -w "$WWW" -s "$ST" -T "$T/c.pem,$T/k.pem" -A "$T/empty" > "$T/log3" 2>&1 & P3=$!; sleep 1
check "an unusable password file stops the dashboard instead of leaving it open" '! kill -0 $P3 2>/dev/null && grep -q "missing or malformed" "$T/log3"'
"$BIN/dashd" -l 127.0.0.1:$((PORT+3)) -w "$WWW" -s "$ST" > "$T/log4" 2>&1 & P4=$!; sleep 1
for i in 1 2 3 4 5 6; do curl -sk -m 1 -o /dev/null https://127.0.0.1:$((PORT+3))/ 2>/dev/null & done
check "a browser tab still on https:// does not block the plain dashboard" '[ "$(curl -s -m 4 -o /dev/null -w "%{http_code}" http://127.0.0.1:$((PORT+3))/api/sentinel)" = 200 ]'
kill $P4 2>/dev/null
echo "$((n-bad))/$n dashboard TLS and login checks passed"; [ $bad = 0 ]
