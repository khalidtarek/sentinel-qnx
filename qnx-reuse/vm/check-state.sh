#!/bin/bash
# Does a running VM match the verified one? Kernel date, OpenSSL and every package against qnx-reuse/vm/packages.lock.
#   qnx-reuse/vm/check-state.sh [ssh options...]            exit 0 = same
#   qnx-reuse/vm/check-state.sh --record [ssh options...]   write the lock from this VM (after it passed the tests)
set -euo pipefail
LOCK="$(cd "$(dirname "$0")" && pwd)/packages.lock"; REC=; [ "${1:-}" = --record ] && { REC=1; shift; }
now=$(ssh -p "${SQ_VM_PORT:-2222}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@" root@127.0.0.1 \
    'echo "kernel $(uname -v)"; echo "openssl $(openssl version | cut -d" " -f2)"; apk info -v 2>/dev/null | sort')
[ -n "$REC" ] && { printf '%s\n' "$now" >"$LOCK"; echo "recorded $(wc -l <"$LOCK") lines in $LOCK"; exit 0; }
if d=$(diff "$LOCK" <(printf '%s\n' "$now")); then echo "VM matches the record ($(($(wc -l <"$LOCK") - 2)) packages, $(head -1 "$LOCK"))"
else echo "VM differs from the record ('<' recorded, '>' this VM):"; printf '%s\n' "$d" | grep '^[<>]'; exit 1; fi
