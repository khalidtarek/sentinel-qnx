#!/bin/bash
# Full Sentinel SD image = QNX reference image (desktop, /usr, /var, python, compilers, ssh) with, on the FAT partition, the
# rebuilt kernel image (make-latest-ifs.sh), the newer device trees and overlays (get-firmware.sh) and a Sentinel layer.
#   qnx-reuse/pi-image/make-full-sd-image.sh [out.img]
# The QNX6 partitions are not modified: on the Pi, sh /boot/sentinel/update.sh installs newer packages. The layer is started by the
# reference's own /boot/onboot hook. Needs the unpacked reference image (root read access), mtools, ssh-keygen. No sudo.
# What of the layer has run on a Pi 5 is recorded in docs/decisions.md.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
REF=${SQ_REF_IMG:-$HOME/qnx800/images/rpi5/rpi5/rpi5.img}
OUT=${1:-$HOME/qnx_tmp/sentinel-full-rpi5.img}
KEY=$REPO/keys/pi_ed25519
SBIN=${QNX_TARGET:-$HOME/qnx800/target/qnx}/aarch64le/sbin
FW=${SQ_FIRMWARE_DIR:-$HOME/qnx_tmp/nvme/fw/new}
[ -f "$FW/overlays/README" ] && ls "$FW"/*.dtb > /dev/null 2>&1 || { echo "no firmware set in $FW: run qnx-reuse/pi-image/get-firmware.sh" >&2; exit 1; }
export MTOOLS_SKIP_CHECK=1
# a 12.5 GB image build slows everything else on the laptop: not while someone else holds it
"$HERE/../../original/workflows/pi-lock.sh" check "${SQ_WHO:-$USER}" laptop || { echo "the laptop is busy; SQ_WHO=<your lock name> if it is yours" >&2; exit 1; }
[ -r "$REF" ] || { echo "cannot read $REF" >&2; exit 1; }
# An image must hold the verified state and nothing else: committed sources, the pinned firmware, the recorded packages.
PIN=$(sed -n 's/^REF=\${SQ_FIRMWARE_REF:-\([0-9a-f]*\)}$/\1/p' "$HERE/get-firmware.sh")
[ "$(cat "$FW/REF" 2>/dev/null)" = "$PIN" ] || [ -n "${SQ_FIRMWARE_DIR:-}" ] || { echo "the firmware set in $FW is not the pinned $PIN: run qnx-reuse/pi-image/get-firmware.sh" >&2; exit 1; }
DIRTY=$(git -C "$REPO" status --porcelain -- . ':!docs' ':!*.md' ':!original/tests' 2>/dev/null | grep -v '^??' || true)
[ -z "$DIRTY" ] || [ "${SQ_ALLOW_DIRTY:-0}" = 1 ] || { printf 'uncommitted changes would go into the image (SQ_ALLOW_DIRTY=1 to allow):\n%s\n' "$DIRTY" >&2; exit 1; }
USERLAND=${SQ_USERLAND:-$HOME/qnx_tmp/userland}/apk
if [ "${SQ_PACKAGES:-1}" = 1 ]; then
  [ -f "$USERLAND/SHA256SUMS" ] && (cd "$USERLAND" && sha256sum -c --quiet SHA256SUMS) || { echo "no intact package set in $USERLAND: run qnx-reuse/pi-image/capture-packages.sh against a verified Pi (SQ_PACKAGES=0 builds with QNX's old packages)" >&2; exit 1; }
  # every package file must be the version recorded in the repository
  for f in "$USERLAND"/aarch64/*.apk; do n=${f##*/}; n=${n%.apk}
    awk -v want="$n" '$1 "-" $2 == want {found=1} END {exit !found}' "$HERE/verified-packages.txt" || { echo "$n is not in verified-packages.txt: capture again" >&2; exit 1; }
  done
fi
[ -f "$SBIN/devb-nvme" ] && [ -f "$SBIN/mkqnx6fs" ] || { echo "no devb-nvme/mkqnx6fs in $SBIN" >&2; exit 1; }
mkdir -p "$REPO/keys"; [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C sentinel-pi -f "$KEY"
echo "copying reference image (sparse) ..."
cp --sparse=always "$REF" "$OUT"
RS=$(sfdisk -d "$OUT" | awk -F'[=,: ]+' '/img1/{for(i=1;i<=NF;i++)if($i=="start")print $(i+1)}'); D="$OUT@@$((RS*512))"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mmd -i "$D" ::sentinel ::sentinel/bin
mcopy -i "$D" "$HERE/layer/onboot" ::onboot
mcopy -i "$D" "$HERE/layer/layer.sh" "$HERE/layer/format-nvme.sh" "$HERE/layer/sdcard.sh" "$HERE/layer/wifi.sh" "$HERE/layer/update.sh" ::sentinel/
mcopy -i "$D" "$SBIN/devb-nvme" "$SBIN/mkqnx6fs" ::sentinel/bin/
mcopy -i "$D" "$KEY.pub" ::sentinel/authorized_keys
# Diagnostic fallback, on by default (SQ_CONSOLE=0 leaves it out): /boot/console.log on the card + RP1 header UARTs, started by the
# onboot above in parallel to the layer. A root shell without password is only offered if console.shell exists (SQ_DEBUG_SHELL=1).
if [ "${SQ_CONSOLE:-1}" = 1 ]; then
  mcopy -i "$D" "$HERE/debug-console/console.sh" ::console.sh
  [ "${SQ_DEBUG_SHELL:-0}" = 1 ] && mcopy -i "$D" "$HERE/debug-console/console.shell" ::console.shell
fi
# first boot reads /boot/network only if newer than /data/var/etc/settings/network (it is: that one is from the build)
printf 'HOSTNAME=sentinel-pi\nIP_ADDR=dhcp\nTIME_SERVERS=0.pool.ntp.org\n' > "$T/network"; mcopy -o -i "$D" "$T/network" ::network
mtype -i "$D" ::config.txt > "$T/config.txt"
. "$HERE/boot-config.sh"; sq_boot_config "$T/config.txt"
mcopy -o -i "$D" "$T/config.txt" ::config.txt
mcopy -o -i "$D" "$T/startup.txt" ::startup.txt
# The Sentinel software (the same files deploy.sh sends; no private keys, hsmd makes its own on the Pi). layer.sh installs it
# on a boot that finds no deployment. SQ_PAYLOAD=0 leaves it out.
if [ "${SQ_PAYLOAD:-1}" = 1 ]; then
  mkdir "$T/payload"
  # built here, so that what is packed is the committed code and not an older build
  bash -c 'unset NAME; source "$1" >/dev/null && "$2" aarch64le > /dev/null' _ "${QNX_ENV:-$HOME/qnx800/qnxsdp-env.sh}" "$REPO/original/workflows/build-qnx.sh"
  SQ_STAGE_ONLY="$T/payload" bash -c 'unset NAME; source "$1" >/dev/null && "$2" aarch64le -' _ "${QNX_ENV:-$HOME/qnx800/qnxsdp-env.sh}" "$REPO/original/workflows/deploy.sh"
  chmod -R u=rwX,go=rX "$T/payload"; chmod -R a-x+X "$T/payload/etc" "$T/payload/www" "$T/payload/lib"
  chmod 755 "$T/payload"/bin/* "$T/payload"/scripts/*.sh
  tar -C "$T/payload" --owner=0 --group=0 --numeric-owner -cf "$T/payload.tar" .
  mcopy -i "$D" "$T/payload.tar" ::sentinel/payload.tar
fi
# the kernel image and firmware replace the reference's under the same names: nothing older stays on the boot partition
"$HERE/make-latest-ifs.sh" sd "$T/kernel.ifs" > "$T/ifs.log" 2>&1 || { tail -20 "$T/ifs.log" >&2; exit 1; }
mcopy -o -i "$D" "$T/kernel.ifs" ::qnx_sdp.ifs
mdel -i "$D" '::*.dtb' && mdeltree -i "$D" ::overlays
mcopy -i "$D" "$FW"/*.dtb ::
mcopy -s -i "$D" "$FW/overlays" ::
mdel -i "$D" ::wpa_supplicant.conf.verbose 2>/dev/null || true
if [ "${SQ_PACKAGES:-1}" = 1 ]; then mcopy -s -i "$D" "$USERLAND" ::sentinel/; fi
# what this image was made of
{ echo "commit $(git -C "$REPO" log -1 --format=%H 2>/dev/null)${DIRTY:+ with uncommitted changes}"
  echo "built $(date -u '+%F %T UTC')"; echo "firmware $(cat "$FW/REF")"
  echo "packages $([ "${SQ_PACKAGES:-1}" = 1 ] && sha256sum < "$USERLAND/SHA256SUMS" | cut -c1-16 || echo "QNX image's own")"
} > "$T/manifest.txt"; mcopy -o -i "$D" "$T/manifest.txt" ::sentinel/manifest.txt
echo "wrote $OUT"; mdir -i "$D" :: | grep -i -E 'onboot|sentinel|network'; mdir -i "$D" ::sentinel
