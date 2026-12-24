#!/bin/sh
# Operator command line (the operator CLI), run on the vehicle as root.
#   secctl.sh status | events | jobs | ask "question" | job <name> [file] | pipeline
#   secctl.sh list | approve <id> | reject <id> | freeze | unfreeze | enable-tier1 | dry-run | audit
S=${SQ_ROOT:-/mydata/sentinel}; BIN=$S/bin; ETC=$S/etc; RUN=$S/run; STATE=$RUN/state; ADVD=$RUN/advisor
export SQ_STATE_DIR=$STATE
ADV_UID=${SQ_ADVISOR_UID:-1110}
adv() { "$BIN/sandbox-run" -C 1-3 -p 5 -m 512 -S -u "$ADV_UID" -g "$ADV_UID" -- "$BIN/advisor" "$@" --etc "$ETC" -s "$ADVD" 2>/dev/null; }
case ${1:-status} in
    status)   for f in detect models pipeline gate; do [ -f "$STATE/$f.json" ] && { echo "== $f"; head -c 900 "$STATE/$f.json"; echo; }; done ;;
    events)   tail -n "${2:-15}" "$STATE/queue.jsonl" ;;
    jobs)     tail -n "${2:-10}" "$ADVD/jobs.jsonl" ;;
    ask)      printf '%s\n' "$2" | adv --job ask ;;
    job)      if [ -n "$3" ]; then adv --job "$2" < "$3"; else adv --job "$2" </dev/null; fi ;;
    pipeline) adv --pipeline ;;
    list|approve|reject|freeze|unfreeze|enable-tier1|dry-run|audit) "$BIN/gatectl" "$@" ;;
    *) sed -n '2,4p' "$0"; exit 2 ;;
esac
