#!/bin/bash
# Record the verified package set from a Pi and fetch the packages that differ from QNX's card image, so that new images can
# install exactly that set, offline, on first boot. Run after a state has been verified on the board.
#   qnx-reuse/pi-image/capture-packages.sh root@10.0.0.2 [ssh options...]
# Writes qnx-reuse/pi-image/verified-packages.txt (commit it) and $SQ_USERLAND/apk/aarch64/ (default ~/qnx_tmp/userland).
set -eu
TGT=${1:?usage: capture-packages.sh root@pi [ssh options...]}; shift
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${SQ_USERLAND:-$HOME/qnx_tmp/userland}
REF=${SQ_REF_IMG:-$HOME/qnx800/images/rpi5/rpi5/rpi5.img}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
python3 -I "$HERE/qnx6read.py" "$REF" 1638404 cat /lib/apk/db/installed > "$T/ref.db" 2>/dev/null
ssh "$@" "$TGT" 'cat /lib/apk/db/installed' > "$T/pi.db"
python3 -I - "$T" "$HERE/verified-packages.txt" <<'PY'
import sys
t, listing = sys.argv[1], sys.argv[2]
def db(p):
    d = {}
    for block in open(p, errors='replace').read().split('\n\n'):
        f = dict(l.split(':', 1) for l in block.split('\n') if l[:2] in ('P:', 'V:'))
        if 'P' in f: d[f['P']] = f['V']
    return d
ref, pi = db(t + '/ref.db'), db(t + '/pi.db')
assert len(ref) > 100 and len(pi) > 100, 'package database not read'
open(listing, 'w').write(''.join('%s %s\n' % (n, pi[n]) for n in sorted(pi)))
# openssl and gawk: same version as the image, but the image overwrote their files and update.sh reinstalls them (apk fix)
open(t + '/changed', 'w').write(''.join('%s=%s\n' % (n, pi[n]) for n in sorted(pi) if ref.get(n) != pi[n] or n in ('openssl', 'gawk')))
open(t + '/removed', 'w').write(''.join(n + '\n' for n in sorted(ref) if n not in pi))
PY
echo "$(wc -l < "$HERE/verified-packages.txt") packages recorded; $(wc -l < "$T/changed") to carry (changed since QNX's image, plus openssl and gawk), $(wc -l < "$T/removed") removed"
# fetched and indexed on the Pi (apk runs there), then copied here
ssh "$@" "$TGT" 'D=/data/var/tmp/sq-apk; rm -rf $D; mkdir -p $D/aarch64 && cd $D/aarch64 || exit 1
  apk update > /dev/null 2>&1; apk fetch -o . $(sed "s/=.*//") > ../fetch.log 2>&1 || { tail -5 ../fetch.log >&2; exit 1; }
  apk index --allow-untrusted -o APKINDEX.tar.gz *.apk > ../index.log 2>&1 || { tail -5 ../index.log >&2; exit 1; }
  echo "fetched $(ls *.apk | wc -l) files, $(du -sk . | cut -f1) KB" >&2' < "$T/changed"
rm -rf "$OUT/apk"; mkdir -p "$OUT/apk"
ssh "$@" "$TGT" 'cd /data/var/tmp/sq-apk && tar -cf - aarch64; rm -rf /data/var/tmp/sq-apk' | tar -xf - -C "$OUT/apk" --no-same-owner
cp "$T/removed" "$OUT/apk/removed"
# the repository may have moved on since the state was verified: every file must be exactly the recorded version
while IFS== read -r n v; do
  [ -f "$OUT/apk/aarch64/$n-$v.apk" ] || { echo "$n $v is not what the repository gave: verify the new versions on the board first" >&2; exit 1; }
done < "$T/changed"
(cd "$OUT/apk" && sha256sum aarch64/* removed > SHA256SUMS)
echo "in $OUT/apk: $(du -sh "$OUT/apk" | cut -f1)"
