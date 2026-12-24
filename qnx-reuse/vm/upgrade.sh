#!/bin/sh
# Bring a running VM's packages to the current QNX repository level, as done on the Pi. Run on the laptop.
#   qnx-reuse/vm/upgrade.sh [ssh options...]        e.g. qnx-reuse/vm/upgrade.sh -i ~/.ssh/sq_vm_ed25519
# It installs what the repository offers on the day, not the recorded versions (the Pi images carry the exact verified
# files instead), so always compare afterwards. It exits non-zero when any step fails.
# Then: qnx-reuse/vm/check-state.sh [ssh options...] compares the result with qnx-reuse/vm/packages.lock.
exec ssh -p "${SQ_VM_PORT:-2222}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@" root@127.0.0.1 \
    'apk update && apk upgrade && apk fix openssl gawk && openssl version && { /system/bin/sshd -t 2>/dev/null || sshd -t; } && sync'
