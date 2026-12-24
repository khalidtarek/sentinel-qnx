#!/bin/bash
# Fetch the Raspberry Pi device trees and overlays the images use. Pi 5 takes nothing else from that
# repository: its own firmware is in the EEPROM.
#   qnx-reuse/pi-image/get-firmware.sh [archive.zip|archive.tar.gz]      default: download the pinned commit
# Env: SQ_FIRMWARE_DIR (default ~/qnx_tmp/nvme/fw/new), SQ_FIRMWARE_REF (default: the commit booted on the Pi 5).
set -eu
REF=${SQ_FIRMWARE_REF:-12eeaa128658}
OUT=${SQ_FIRMWARE_DIR:-$HOME/qnx_tmp/nvme/fw/new}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
A=${1:-}
if [ -z "$A" ]; then
  A=$T/firmware.tar.gz
  echo "downloading raspberrypi/firmware $REF ..."
  curl -fL --retry 3 -o "$A" "https://codeload.github.com/raspberrypi/firmware/tar.gz/$REF"
fi
mkdir -p "$T/out/overlays"
# the archive is downloaded data: only wanted files are taken, each written by its bare name
python3 -I - "$A" "$T/out" <<'PY'
import os, re, sys, tarfile, zipfile
archive, out = sys.argv[1], sys.argv[2]
want = re.compile(r'(?:^|/)boot/(bcm2712[^/]*\.dtb|overlays/[^/]+)$')
def take(name, read):
    m = want.search(name)
    if m:
        rel = m.group(1)
        if rel.split('/')[-1] in ('.', '..'): return
        with open(os.path.join(out, rel), 'wb') as f: f.write(read())
if zipfile.is_zipfile(archive):
    z = zipfile.ZipFile(archive)
    for i in z.infolist():
        if not i.is_dir(): take(i.filename, lambda: z.read(i))
else:
    with tarfile.open(archive) as t:
        for i in t:
            if i.isfile(): take(i.name, lambda: t.extractfile(i).read())
PY
ls "$T/out"/*.dtb > /dev/null 2>&1 && [ -s "$T/out/overlays/README" ] || { echo "that archive holds no Pi 5 device trees and overlays/README" >&2; exit 1; }
mkdir -p "$OUT"; rm -rf "$OUT/overlays" "$OUT"/bcm2712*.dtb; cp -r "$T/out"/. "$OUT"/
# which commit this set is: the image builder refuses a set other than the pinned one
if [ -z "${1:-}" ]; then echo "$REF" > "$OUT/REF"; else echo "local archive" > "$OUT/REF"; fi
echo "$(ls "$OUT"/*.dtb | wc -l) device trees and $(ls "$OUT/overlays" | wc -l) overlay files in $OUT"
