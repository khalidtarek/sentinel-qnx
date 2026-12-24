#!/bin/bash
# Are the built images behind the repository? Reads each image's sentinel/manifest.txt. Light: nothing is built.
#   qnx-reuse/pi-image/images-stale.sh [image ...]        default: the two local images
# Exit 1 if any image needs a rebuild (make-full-sd-image.sh / make-nvme-image.sh).
set -u
cd "$(dirname "$0")/../.." || exit 2
export MTOOLS_SKIP_CHECK=1
[ $# -gt 0 ] || set -- "$HOME/qnx_tmp/sentinel-full-rpi5.img" "$HOME/qnx_tmp/nvme/sentinel-nvme.img"
pin=$(sed -n 's/^REF=\${SQ_FIRMWARE_REF:-\([0-9a-f]*\)}$/\1/p' qnx-reuse/pi-image/get-firmware.sh)
pkgs=$(sha256sum < "${SQ_USERLAND:-$HOME/qnx_tmp/userland}/apk/SHA256SUMS" 2>/dev/null | cut -c1-16)
# what goes into an image; documents, tests, benchmarks, simulators and the VM scripts do not
inputs=(. ':!docs' ':!*.md' ':!original/tests' ':!original/bench' ':!original/sim' ':!qnx-reuse/vm')
for t in images-stale.sh check-state.sh capture-packages.sh write-nvme.sh env-report.sh sqfdt.c sqreg.c; do inputs+=(":!qnx-reuse/pi-image/$t"); done   # laptop tools
stale=0
for img in "$@"; do
  m=$(mtype -i "$img@@2048" ::sentinel/manifest.txt 2>/dev/null) || { echo "$img: no manifest (rebuild)"; stale=1; continue; }
  c=$(echo "$m" | awk '$1 == "commit" {print $2}'); why=
  case $m in *"uncommitted changes"*) why="built from uncommitted changes; " ;; esac
  git cat-file -e "$c" 2>/dev/null || why+="commit $c is not in this repository; "
  changed=$( { git diff --name-only "$c" HEAD -- "${inputs[@]}"; git status --porcelain -- "${inputs[@]}" | grep -v '^??' | cut -c4-; } 2>/dev/null | sort -u)
  [ -z "$changed" ] || why+="$(echo "$changed" | wc -l) input files changed since ${c:0:7}; "
  [ "$(echo "$m" | awk '$1 == "firmware" {print $2}')" = "$pin" ] || why+="other firmware set than the pinned one; "
  [ "$(echo "$m" | awk '$1 == "packages" {print $2}')" = "$pkgs" ] || why+="other package set; "
  if [ -z "$why" ]; then echo "$img: current (${c:0:7})"; else echo "$img: STALE: ${why%; }"; [ -z "$changed" ] || echo "$changed" | head -8 | sed 's/^/    /'; stale=1; fi
done
exit $stale
