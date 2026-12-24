#!/bin/bash
# Does a running Pi match the verified state recorded in this repository? Prints every difference; exit 1 if there is one.
#   qnx-reuse/pi-image/check-state.sh root@10.0.0.2 [ssh options...]
set -u
TGT=${1:?usage: check-state.sh root@pi [ssh options...]}; shift
cd "$(dirname "$0")/../.." || exit 2
P=qnx-reuse/pi-image; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; n=0
diff_() { echo "  DIFFERS  $*"; n=$((n + 1)); }
ssh "$@" "$TGT" 'cat /lib/apk/db/installed' > "$T/db" || exit 2
ssh "$@" "$TGT" 'uname -v; openssl version 2>&1 | head -1; gawk --version | head -1
  for f in /boot/*.dtb /boot/sentinel/*.sh /boot/console.sh; do [ -f $f ] && sha256sum $f; done
  echo "---"; ls /boot/*.ifs' > "$T/pi" || exit 2
echo "packages"
awk '/^P:/{p=substr($0,3)} /^V:/{print p, substr($0,3)}' "$T/db" | sort > "$T/have"
diff <(sort $P/verified-packages.txt) "$T/have" | grep '^[<>]' | sed -e 's/^</  DIFFERS  recorded:/' -e 's/^>/  DIFFERS  on the Pi:/' | head -30
c=$(diff <(sort $P/verified-packages.txt) "$T/have" | grep -c '^[<>]'); n=$((n + c)); echo "  $(wc -l < "$T/have") packages, $c differences"
echo "kernel and tools"
k=$(sed -n 1p "$T/pi"); case $k in 2026/10/30*) echo "  kernel $k" ;; *) diff_ "kernel $k, recorded 2026/10/30" ;; esac
sed -n 2p "$T/pi" | grep -q '^OpenSSL 3\.6\.3' && echo "  $(sed -n 2p "$T/pi" | cut -c1-14)" || diff_ "openssl: $(sed -n 2p "$T/pi")"
echo "boot partition"
while read -r sum f; do
  name=${f##*/}
  case $f in
    /boot/*.dtb) ref=${SQ_FIRMWARE_DIR:-$HOME/qnx_tmp/nvme/fw/new}/$name ;;
    /boot/console.sh) ref=$P/debug-console/console.sh ;;
    *) ref=$P/layer/$name ;;
  esac
  [ -f "$ref" ] && [ "$(sha256sum < "$ref" | cut -c1-64)" = "$sum" ] || diff_ "$f is not the repository's copy"
done < <(sed -n '4,/^---$/p' "$T/pi" | grep -v '^---')
[ "$(sed -n '/^---$/,$p' "$T/pi" | grep -c ifs)" = 1 ] || diff_ "more than one kernel image on the boot partition"
echo "graphics (kept for other programs, docs/gpu.md)"
ssh "$@" "$TGT" 'pidin -F "%a %N" | awk "\$2 == \"drm-rpi5\" {f=1} END {print f+0}"; [ -e /dev/dri/renderD128 ] && echo 1 || echo 0
  grep -c -E "vk-icds|cl-dlls" /usr/share/screen/graphics-rpi5-hdmi1.conf 2>/dev/null; for f in libvulkan.so.1 libOpenCL.so.1 vulkan_broadcom.so v3d_opencl.so v3d_dri.so; do [ -e /usr/lib/$f ] || echo "missing $f"; done' > "$T/gpu" || exit 2
[ "$(sed -n 1p "$T/gpu")" = 1 ] && echo "  drm-rpi5 running" || diff_ "drm-rpi5 is not running"
[ "$(sed -n 2p "$T/gpu")" = 1 ] && echo "  /dev/dri/renderD128" || diff_ "no render node /dev/dri/renderD128"
[ "$(sed -n 3p "$T/gpu")" = 2 ] && echo "  graphics.conf names Vulkan and OpenCL drivers" || diff_ "graphics-rpi5-hdmi1.conf lacks vk-icds or cl-dlls"
sed -n '4,$p' "$T/gpu" | while read -r l; do echo "  DIFFERS  $l"; done; [ -z "$(sed -n '4,$p' "$T/gpu")" ] || n=$((n + 1))
[ $n = 0 ] && echo "matches the verified state" || echo "$n differences"
[ $n = 0 ]
