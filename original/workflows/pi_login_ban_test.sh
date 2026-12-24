#!/bin/bash
# The failed-login ban, from an address that is NOT the operator's (scenario 8; e2e E5 only covers the operator address, which
# is never banned). Control goes over the cable (10.0.0.2); the attack goes to the board's other address, so it comes from a
# different network card, subnet and hardware address than the operator.
#   original/workflows/pi_login_ban_test.sh <board address on the other network>        this machine attacks (its Wi-Fi card)
#   original/workflows/pi_login_ban_test.sh <board address on the other network> --wait  another device attacks; this only watches
#                                                     (SQ_BAN_HOLD=40 keeps the ban 40 s so the device can try ssh once banned)
# From the other device (a phone with Termux, another laptop, a second Pi), 14 times:
#   ssh -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no intruder@<board address> true
set -u
cd "$(dirname "$0")/../.."
TGT=${1:?usage: pi_login_ban_test.sh <board address> [--wait]}; MODE=${2:-attack}
PI=${SQ_PI_ADDR:-10.0.0.2}; K=(-i keys/pi_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)
S=/mydata/sentinel; n=0; bad=0
row() { n=$((n+1)); if [ "$2" = ok ]; then echo "PASS $1"; else bad=$((bad+1)); echo "FAIL $1  $3"; fi; }
cab() { ssh "${K[@]}" root@"$PI" "$@" </dev/null; }
before=$(cab "pfctl -t sentinel_ban -T show 2>/dev/null | tr -d ' ' | sort")
[ -z "$before" ] && row "the ban table starts empty" ok || row "the ban table starts empty" no "$before"
if [ "$MODE" = --wait ]; then
  echo "waiting up to 5 minutes for failed logins from another device to $TGT ..."
else
  for i in $(seq 1 14); do timeout 7 ssh -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR intruder@"$TGT" true >/dev/null 2>&1; done
fi
new=
for i in $(seq 1 60); do new=$(comm -13 <(echo "$before") <(cab "pfctl -t sentinel_ban -T show 2>/dev/null | tr -d ' ' | sort") | head -1); [ -n "$new" ] && break; sleep 5; done
[ -n "$new" ] && row "the address that guessed passwords is in the pf table: $new" ok || row "the address that guessed passwords is in the pf table" no "nothing was banned (a link that drops packets can keep the failures below 5 in 60 s)"
[ -n "$new" ] || { echo "$((n-bad))/$n"; exit 1; }
cab "grep -a ssh_banned $S/run/state/incidents.jsonl | grep -a '$new' | tail -1" | grep -q T1110 && row "an ssh_banned incident names it (ATT&CK T1110.001)" ok || row "an ssh_banned incident names it" no ""
cab "pfctl -s rules 2>/dev/null | grep -q 'sentinel_ban'" && row "the rule that blocks the table is loaded" ok || row "the rule that blocks the table is loaded" no ""
[ "$MODE" = --wait ] || { timeout 12 ssh "${K[@]}" -o ConnectTimeout=8 root@"$TGT" true </dev/null >/dev/null 2>&1 && row "the banned address can no longer open ssh on the board" no "still connected" || row "the banned address can no longer open ssh on the board" ok; }
cab "echo ok" | grep -q ok && row "the operator, over the cable, is not affected" ok || row "the operator, over the cable, is not affected" no ""
[ "$MODE" = --wait ] && [ -n "${SQ_BAN_HOLD:-}" ] && { echo "holding the ban for $SQ_BAN_HOLD s: check from the attacking device that ssh to $TGT now times out"; sleep "$SQ_BAN_HOLD"; }
cab "echo 'unban $new' > $S/run/pfban.fifo; sleep 3; pfctl -t sentinel_ban -T show 2>/dev/null | grep -c ." | grep -qx 0 && row "the ban is lifted again by hand" ok || row "the ban is lifted again by hand" no ""
echo "$((n-bad))/$n failed-login ban checks passed"; [ $bad = 0 ]
