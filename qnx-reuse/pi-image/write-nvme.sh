#!/bin/bash
# Write an SSD boot image to the Pi's NVMe drive over SSH, from a Pi that is booted from the SD card. ERASES THE SSD.
#   qnx-reuse/pi-image/write-nvme.sh root@10.0.0.2 <sentinel-nvme.img> --erase-ssd [ssh options...]
# Layout: p1 FAT boot, p2 /usr (178), p3 /data (179, exactly 32000 MiB so QNX's updatefs.sh leaves the table alone), p4 /mydata
# (177, the rest, 1 MiB aligned). /usr and /data are then filled with those of the Pi it runs on. The bootloader is not touched: with the SD card out the Pi 5 tries the SSD by itself.
set -eu
TGT=${1:?usage: write-nvme.sh root@pi <image> --erase-ssd}; IMG=${2:?image}; [ "${3:-}" = --erase-ssd ] || { echo "refusing without --erase-ssd" >&2; exit 2; }
shift 3; SSH=(ssh "$@" "$TGT")
[ -r "$IMG" ] || { echo "cannot read $IMG" >&2; exit 1; }
"$(dirname "$0")/../../original/workflows/pi-lock.sh" check "${SQ_WHO:-$USER}" pi || { echo "the Pi is in use (original/workflows/pi-lock.sh status)" >&2; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
"${SSH[@]}" '[ ! -e /dev/hd0t177 ] || { echo "this Pi is booted from the SSD"; exit 1; }
  [ -e /dev/nvme0 ] || { echo "no /dev/nvme0"; exit 1; }
  command -v gunzip > /dev/null || { echo "no gunzip on the target"; exit 1; }
  if pidin -f aA | grep -q "/[m]ydata/"; then echo "processes still run from /mydata"; exit 1; fi
  if [ -d /mydata ] && mount | grep -q " on /mydata "; then umount /mydata || exit 1; fi'
TOTAL=$("${SSH[@]}" "fdisk /dev/nvme0 info | grep 'Total Sectors'" | grep -oE '[0-9]+' | tail -1)
python3 -I - "$IMG" "$TOTAL" "$T/mbr.bin" <<'PY'
import struct, sys
img, total, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
m = bytearray(open(img, 'rb').read(512))
def part(i):
    e = m[446 + 16 * i:462 + 16 * i]
    return e[4], struct.unpack('<I', e[8:12])[0], struct.unpack('<I', e[12:16])[0]
assert m[510:] == b'\x55\xaa' and part(0)[1:] == (4, 1638400) and part(1) == (178, 1638404, 20971520) and part(2)[:2] == (179, 22609924), 'unexpected image layout'
p3 = 32000 * 2048
p4 = (22609924 + p3 + 2047) // 2048 * 2048
assert total > p4 + 2048 * 1024, 'SSD too small'
m[446 + 32 + 12:446 + 32 + 16] = struct.pack('<I', p3)
m[446 + 48:446 + 64] = bytes([0, 0xfe, 0xff, 0xff, 177, 0xfe, 0xff, 0xff]) + struct.pack('<II', p4, total - p4)
open(out, 'wb').write(m)
print('partitions: p3 %d sectors, p4 start %d sectors %d (%.0f GiB)' % (p3, p4, total - p4, (total - p4) / 2097152))
PY
SIZE=$(stat -c%s "$IMG")
echo "writing $SIZE bytes (compressed on the wire) ..."
gzip -1 -c "$IMG" | "${SSH[@]}" 'gunzip -c | dd of=/dev/nvme0 bs=1024k 2>/dev/null; sync'
echo "reading back ..."
WANT=$(sha256sum "$IMG" | cut -d' ' -f1)
GOT=$("${SSH[@]}" "dd if=/dev/nvme0 bs=1024k count=$((SIZE / 1048576 + 1)) 2>/dev/null | head -c $SIZE | sha256sum | cut -d' ' -f1")
[ "$WANT" = "$GOT" ] || { echo "READ-BACK MISMATCH: $GOT, expected $WANT" >&2; exit 1; }
echo "read-back SHA-256 matches"
"${SSH[@]}" 'dd of=/dev/nvme0 bs=512 count=1 2>/dev/null; sync' < "$T/mbr.bin"
"${SSH[@]}" 'mount -e /dev/nvme0; waitfor /dev/nvme0t177 10 || exit 1
  MK=$(command -v mkqnx6fs || echo /boot/sentinel/bin/mkqnx6fs); $MK -q /dev/nvme0t177 < /dev/null; sync
  fdisk /dev/nvme0 info | grep -E "^ *[0-3]:"; ls /dev/nvme0t*'
# /usr and /data: the image's filesystems are smaller than their partitions and chkqnx6fs -x did not grow them on the SSD
# (2026-12-13), so both are formatted at full size and get this Pi's own files, ACLs included, then checked by hash.
echo "copying this Pi's /usr and /data to the SSD ..."
"${SSH[@]}" 'bash -s' <<'REMOTE'
copy() {  # copy <dir> <SSD partition> <mount point> <directories left out of the hash check>
  mkqnx6fs -q -i 500000 $2 < /dev/null && mount -t qnx6 $2 $3 || return 1
  cd $1 || return 1
  tar -cf - . 2>/dev/shmem/tar1.err | (cd $3 && tar -xpf - 2>/dev/shmem/tar2.err)
  cat /dev/shmem/tar1.err /dev/shmem/tar2.err | grep -vE "socket ignored|in the future" && return 1
  find . -exec ls -ld {} + 2>/dev/null | grep "^..........+" | awk '{print $NF}' | while read p; do
    getfacl $p 2>/dev/null | grep -v "^#" | sed -e "s/[[:space:]]*#.*$//" | grep . | setfacl -n -M - $3/$p; done
  a=$(sum $1 "$4"); b=$(sum $3 "$4"); rm -f /dev/shmem/tar?.err; cd /; sync
  [ ${#a} -ge 64 ] || { echo "$1: no checksum"; return 1; }
  [ "$a" = "$b" ] || { echo "$1 copy DIFFERS"; return 1; }; echo "$1 copy matches"
}
# sha256sum, not openssl: it needs no shared library, and two empty results must never count as a match
sum() { cd $1 && for d in $(ls -A | grep -vxE "$2"); do find $d -type f -exec sha256sum {} +; done | sort -k2 | sha256sum; }
copy /usr /dev/nvme0t178 /nvmeusr none && umount /nvmeusr && copy /data /dev/nvme0t179 /nvmedata var && umount /nvmedata
REMOTE
# QNX's post_startup.sh (system partition) starts a second msix-rp1 server and waits for a third camera: switch both off.
"${SSH[@]}" 'set -e; mount -t qnx6 /dev/nvme0t178 /nvmeusr; f=/nvmeusr/etc/startup/post_startup.sh
  sed -i -e "s/^msix-rp1 --mode=server\$/# Sentinel: SLM already runs the server: &/" -e "/waitfor \/dev\/sensor\/camera3/,/^ *fi *\$/s/^/# /" $f
  grep -nE "Sentinel:|^# +waitfor /dev/sensor/camera3" $f || true; sync; umount /nvmeusr'
echo "done. Shut the Pi down, take the SD card out, power on. Expect 'Boot mode: NVME'."
