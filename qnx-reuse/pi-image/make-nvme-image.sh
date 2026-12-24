#!/bin/bash
# SSD boot image: the full Sentinel image with the kernel image built for the NVMe drive as the system disk.
#   qnx-reuse/pi-image/make-nvme-image.sh [out.img]        default ~/qnx_tmp/nvme/sentinel-nvme.img
# Write it with write-nvme.sh, which also makes the partition table for the whole SSD.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); OUT=${1:-$HOME/qnx_tmp/nvme/sentinel-nvme.img}
source "$HOME/qnx800/qnxsdp-env.sh" >/dev/null; unset NAME
export MTOOLS_SKIP_CHECK=1
mkdir -p "$(dirname "$OUT")"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
"$HERE/make-full-sd-image.sh" "$OUT" > "$T/full.log" 2>&1 || { tail -20 "$T/full.log"; exit 1; }
D="$OUT@@2048"
"$HERE/make-latest-ifs.sh" ssd "$T/kernel.ifs" > "$T/ifs.log" 2>&1 || { tail -20 "$T/ifs.log"; exit 1; }
mcopy -o -i "$D" "$T/kernel.ifs" ::qnx_sdp.ifs
# the SD driver for file exchange when booted from the SSD (sdcard.sh): this image's disk driver is the NVMe one
mcopy -o -i "$D" "${SQ_BSP:-$HOME/bsp-rpi5}/install/aarch64le/sbin/devb-sdmmc-bcm2712" ::sentinel/bin/devb-sdmmc-bcm2712
echo "wrote $OUT"; mtype -i "$D" ::config.txt | tr -d '\r' | grep -E '^(kernel|force_turbo|dtparam=pciex)' | tr '\n' ' '; echo
