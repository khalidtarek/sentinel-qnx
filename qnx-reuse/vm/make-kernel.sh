#!/bin/bash
# Rebuild the QNX reference VM's boot image with the installed SDP, so the VM runs the same kernel level as the Pi.
# libcrypto is taken from the reference boot image itself: the SDP's copy is older than the image's userland and
# breaks openssl and TLS. Nothing in the reference image folder is changed.
#   source ~/qnx800/qnxsdp-env.sh
#   qnx-reuse/vm/make-kernel.sh <reference image output dir> <new image dir>
#   qnx-reuse/vm/run-qemu.sh <new image dir>/output --ref
set -euo pipefail
REF=$(cd "${1:?usage: make-kernel.sh <reference output dir> <new image dir>}" && pwd)
mkdir -p "${2:?usage: make-kernel.sh <reference output dir> <new image dir>}/output"; NEW=$(cd "$2" && pwd)
: "${QNX_TARGET:?source qnxsdp-env.sh first}"; unset NAME
[ -f "$REF/ifs.bin" ] && [ -f "$REF/build/ifs.build" ] || { echo "not a reference image output dir: $REF" >&2; exit 2; }
W=$NEW/work; rm -rf "$W"; mkdir -p "$W"
( cd "$W" && dumpifs -x -b -d "$W" "$REF/ifs.bin" libcrypto.so.3 >/dev/null 2>&1 ) || true    # nonzero even on success; checked below
[ -s "$W/libcrypto.so.3" ] || { echo "libcrypto.so.3 not found in $REF/ifs.bin" >&2; exit 1; }
sed -e "s|^\[search=.*\]\$|[search=$QNX_TARGET/x86_64:$QNX_TARGET/x86_64/boot/sys:$QNX_TARGET]|" \
    -e "s|^usr/lib/libcrypto\.so\.3\$|usr/lib/libcrypto.so.3=$W/libcrypto.so.3|" "$REF/build/ifs.build" >"$W/ifs.build"
# the same cluster for the models as on the Pi (cores 1 to 3); SQ_AI_CPUS=0 leaves it out
[ $(( ${SQ_AI_CPUS:-0xe} )) = 0 ] || { sed -i "s|startup-x86 |startup-x86 -c sq_ai:${SQ_AI_CPUS:-0xe} |" "$W/ifs.build"; grep -q "startup-x86 -c sq_ai:" "$W/ifs.build" || { echo "startup line not found" >&2; exit 1; }; }
# the build file names its other inputs relative to the image folder
( cd "$REF/.." && mkifs "$W/ifs.build" "$NEW/output/ifs.bin" ) >"$W/mkifs.log" 2>&1 || { tail -20 "$W/mkifs.log" >&2; exit 1; }
ln -sfn "$REF/disk-qemu" "$NEW/output/disk-qemu"; ln -sfn "$REF/options" "$NEW/output/options"
echo "built $NEW/output/ifs.bin ($(stat -c %s "$NEW/output/ifs.bin") bytes); libcrypto: $(strings "$W/libcrypto.so.3" | grep -m1 '^OpenSSL 3')"
