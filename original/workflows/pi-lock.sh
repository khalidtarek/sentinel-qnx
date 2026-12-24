#!/bin/bash
# Advisory lock for the Pi, and the laptop's disk and memory, when more than one person or job uses them.
#   original/workflows/pi-lock.sh take <who> "<why>" [pi|laptop]     fails (exit 1) if someone else holds it
#   original/workflows/pi-lock.sh release <who> [pi|laptop]
#   original/workflows/pi-lock.sh check <who> [pi|laptop]            exit 0 if free or held by <who>; else prints the holder, exit 1
#   original/workflows/pi-lock.sh status
# The lock lives on the laptop ($SQ_LOCK_DIR, default ~/qnx_tmp/locks), so it also works while the Pi is off.
set -eu
D=${SQ_LOCK_DIR:-$HOME/qnx_tmp/locks}; mkdir -p "$D"
usage() { sed -n '3,6p' "$0" >&2; exit 2; }
res() { case ${1:-pi} in pi|laptop) echo "${1:-pi}" ;; *) usage ;; esac; }
holder() { head -1 "$D/$1/owner" 2>/dev/null || true; }
held_by_other() { [ -d "$D/$1" ] && [ "$(holder "$1")" != "$2" ]; }
show() { if [ -d "$D/$1" ]; then echo "$1: held by $(holder "$1") since $(sed -n 2p "$D/$1/owner" 2>/dev/null): $(sed -n 3p "$D/$1/owner" 2>/dev/null)"; else echo "$1: free"; fi; }
case ${1:-} in
  take)
    [ $# -ge 3 ] || usage; r=$(res "${4:-pi}")
    mkdir "$D/$r" 2>/dev/null || [ "$(holder "$r")" = "$2" ] || { show "$r" >&2; exit 1; }
    printf '%s\n%s\n%s\n' "$2" "$(date '+%F %T')" "$3" > "$D/$r/owner"; show "$r" ;;
  release)
    [ $# -ge 2 ] || usage; r=$(res "${3:-pi}")
    if held_by_other "$r" "$2"; then show "$r" >&2; exit 1; fi
    rm -rf "${D:?}/$r"; show "$r" ;;
  check)
    [ $# -ge 2 ] || usage; r=$(res "${3:-pi}")
    if held_by_other "$r" "$2"; then show "$r" >&2; exit 1; fi ;;
  status) show pi; show laptop ;;
  *) usage ;;
esac
