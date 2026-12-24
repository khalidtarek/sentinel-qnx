#!/bin/bash
# Host checks for the Pi image scripts (qnx-reuse/pi-image). No Pi and no root. Parts that need the QNX SDP, the reference
# kernel image or cross-built binaries are skipped with a line saying so.   Run: original/tests/test_pi_image.sh   (also in ctest)
set -u
cd "$(dirname "$0")/../.." || exit 1
P=qnx-reuse/pi-image
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0
ok()   { echo "  ok    $1"; }
bad()  { echo "  FAIL  $1"; fails=$((fails + 1)); }
check() { local what=$1; shift; if "$@" > /dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
skip() { echo "  skip  $1"; }

export SQ_LOCK_DIR=$T/locks
echo "syntax"
for f in original/workflows/pi-lock.sh original/workflows/env-report.sh $P/*.sh $P/layer/*.sh $P/layer/onboot original/workflows/deploy.sh; do check "$f" bash -n "$f"; done

echo "boot-config.sh"
ref_config() { printf 'kernel=qnx_sdp.ifs\nkernel_address=0x8000000\ncmdline=startup.txt\ndtparam=audio=on\nauto_initramfs=1\n' > "$T/config.txt"; }
( . $P/boot-config.sh; ref_config; sq_boot_config "$T/config.txt" )
check "load address is 0x80000, once"  test "$(grep -c '^kernel_address=' "$T/config.txt")$(grep -c '^kernel_address=0x80000$' "$T/config.txt")" = 11
for l in force_turbo=1 uart_2ndstage=1 enable_rp1_uart=1 dtparam=pciex1 dtparam=pciex1_gen=3; do check "has $l" grep -qx "$l" "$T/config.txt"; done
check "no audio or initramfs line" test -z "$(grep -E '^(dtparam=audio|auto_initramfs)' "$T/config.txt")"
check "startup.txt written beside it" test -f "$T/startup.txt"
( . $P/boot-config.sh; ref_config; SQ_RP1_UART=0 SQ_PCIE=0 SQ_KADDR=keep sq_boot_config "$T/config.txt" )
check "switches leave UART, PCIe and address alone" test -z "$(grep -E '^(enable_rp1_uart|dtparam=pciex1)' "$T/config.txt")"
check "SQ_KADDR=keep" grep -qx kernel_address=0x8000000 "$T/config.txt"

echo "write-nvme.sh against a fake ssh"
mkdir -p "$T/bin"
cat > "$T/bin/ssh" <<'EOF'
#!/bin/bash
# stands in for the Pi: records each remote command and answers the few that return data
cmd=${*: -1}
printf '%s\n=====\n' "$cmd" >> "$FAKE/commands"
case $cmd in
  *"Total Sectors"*) echo "Total Sectors    : 500118192" ;;
  *"gunzip -c | dd of=/dev/nvme0"*) gunzip -c > "$FAKE/written" ;;
  *"sha256sum | cut"*) [ -n "${FAKE_BADREAD:-}" ] && echo 0000 || sha256sum "$FAKE/written" | cut -d' ' -f1 ;;
  "dd of=/dev/nvme0 bs=512 count=1"*) cat > "$FAKE/mbr" ;;
  "bash -s") cat > "$FAKE/remote.sh" ;;
esac
EOF
chmod +x "$T/bin/ssh"
python3 -I - "$T/img" <<'PY'
import struct, sys
m = bytearray(1 << 20)
for i, (typ, start, size) in enumerate([(12, 4, 1638400), (178, 1638404, 20971520), (179, 22609924, 1914904)]):
    m[446 + 16 * i:462 + 16 * i] = bytes([0, 0, 0, 0, typ, 0, 0, 0]) + struct.pack('<II', start, size)
m[510:512] = b'\x55\xaa'
open(sys.argv[1], 'wb').write(m)
PY
run_writer() { rm -f "$T/commands" "$T/mbr" "$T/remote.sh"; FAKE=$T PATH=$T/bin:$PATH $P/write-nvme.sh root@pi "$T/img" "$@"; }
check "refuses without --erase-ssd" test "$(run_writer > /dev/null 2>&1; echo $?)" = 2
check "no command sent when refusing" test ! -e "$T/commands"
check "runs to the end" run_writer --erase-ssd
python3 -I - "$T/mbr" > "$T/table" 2>/dev/null <<'PY'
import struct, sys
m = open(sys.argv[1], 'rb').read()
for i in range(4):
    e = m[446 + 16 * i:462 + 16 * i]
    print(e[4], *struct.unpack('<II', e[8:16]))
PY
check "partition table for the SSD" test "$(tr '\n' ';' < "$T/table")" = "12 4 1638400;178 1638404 20971520;179 22609924 65536000;177 88147968 411970224;"
check "in-use test cannot match its own command line" test -z "$(sed -n '1,/^=====$/p' "$T/commands" | grep '/mydata/')"
check "in-use test lists command lines, not only process ids" grep -q 'pidin -f aA |' "$T/commands"
check "remote copy script parses" bash -n "$T/remote.sh"
check "copies /usr and /data" test "$(grep -c '^copy /usr .*copy /data ' "$T/remote.sh")" = 1
check "patches post_startup.sh after the copy" test "$(grep -n '^bash -s$' "$T/commands" | cut -d: -f1)" -lt "$(grep -n 'f=/nvmeusr/etc/startup/post_startup.sh' "$T/commands" | head -1 | cut -d: -f1)"
check "stops on a bad read-back, table not written" test "$(FAKE_BADREAD=1 run_writer --erase-ssd > /dev/null 2>&1; echo $?; test -e "$T/mbr" && echo written)" = 1

echo "shared lock"
L=original/workflows/pi-lock.sh
check "take a free Pi" $L take a "testing"
check "another cannot take it" test "$($L take b x > /dev/null 2>&1; echo $?)" = 1
check "another cannot release it" test "$($L release b > /dev/null 2>&1; echo $?)" = 1
check "laptop is separate" $L take b build laptop
rm -f "$T/commands"
check "writer refuses a Pi held by another" test "$(SQ_WHO=b FAKE=$T PATH=$T/bin:$PATH $P/write-nvme.sh root@pi "$T/img" --erase-ssd > /dev/null 2>&1; echo $?; test -e "$T/commands" && echo sent)" = 1
check "writer runs for the holder" env SQ_WHO=a FAKE="$T" PATH="$T/bin:$PATH" $P/write-nvme.sh root@pi "$T/img" --erase-ssd
check "owner releases" $L release a
check "then free" $L check b

echo "firmware fetch from a local archive"
python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    for n in ("x/boot/bcm2712-rpi-5-b.dtb", "x/boot/bcm2711-rpi-4-b.dtb", "x/boot/overlays/README", "x/boot/overlays/a.dtbo", "x/boot/start4.elf", "x/modules/y"):
        z.writestr(n, n)
' "$T/fw.zip"
check "takes it" env SQ_FIRMWARE_DIR="$T/fwout" $P/get-firmware.sh "$T/fw.zip"
check "only the Pi 5 trees and overlays" test "$(cd "$T/fwout" 2>/dev/null && find . -type f | sort | tr '\n' ' ')" = "./REF ./bcm2712-rpi-5-b.dtb ./overlays/README ./overlays/a.dtbo "

echo "kernel image (make-latest-ifs.sh)"
QENV=${QNX_ENV:-$HOME/qnx800/qnxsdp-env.sh}
REFIMG=${SQ_REF_IMG:-$HOME/qnx800/images/rpi5/rpi5/rpi5.img}
if [ -r "$REFIMG" ] && [ -r "$QENV" ] && [ -x "${SQ_BSP:-$HOME/bsp-rpi5}/install/aarch64le/sbin/devb-sdmmc-bcm2712" ]; then
  check "builds for the SSD, libcrypto matching the userland" $P/make-latest-ifs.sh ssd "$T/ssd.ifs"
  args=$(grep -a -o '<SLM:args>[^<]*disk name=hd</SLM:args>' "$T/ssd.ifs" 2>/dev/null | head -1)
  check "SSD driver line has no SD options" test -n "$args" -a -z "$(echo "$args" | grep -E 'sdio|user=|cam')"
  check "refuses an unknown disk mode" test "$($P/make-latest-ifs.sh usb "$T/x.ifs" > /dev/null 2>&1; echo $?)" = 2
else
  skip "no reference image, SDP or built BSP"
fi

echo "image builders pin the verified state"
rm -rf "$SQ_LOCK_DIR"          # the lock cases above left the laptop held
check "a package record is committed" test "$(wc -l < $P/verified-packages.txt)" -gt 100
if [ -r "${SQ_REF_IMG:-$HOME/qnx800/images/rpi5/rpi5/rpi5.img}" ]; then
  refused() { local out; out=$(env SQ_ALLOW_DIRTY=1 "$@" $P/make-full-sd-image.sh "$T/refused.img" 2>&1) && return 1; [ ! -e "$T/refused.img" ] && echo "$out"; }
  check "no package set: refuses before writing" bash -c 'echo "$1" | grep -q "package set"' _ "$(refused SQ_USERLAND="$T/none")"
  H=$T/home; mkdir -p "$H/qnx_tmp/nvme/fw/new/overlays"; touch "$H/qnx_tmp/nvme/fw/new/x.dtb" "$H/qnx_tmp/nvme/fw/new/overlays/README"
  echo other > "$H/qnx_tmp/nvme/fw/new/REF"
  check "firmware other than the pinned set: refuses" bash -c 'echo "$1" | grep -q "not the pinned"' _ \
    "$(refused HOME="$H" QNX_TARGET="${QNX_TARGET:-$HOME/qnx800/target/qnx}" SQ_REF_IMG="${SQ_REF_IMG:-$HOME/qnx800/images/rpi5/rpi5/rpi5.img}" SQ_USERLAND="$T/none")"
else
  skip "no reference image"
fi

echo "newer firmware set"
FW=${SQ_FIRMWARE_DIR:-$HOME/qnx_tmp/nvme/fw/new}
if ls "$FW"/*.dtb > /dev/null 2>&1; then
  check "overlays/README present (else os_prefix skips the overlays)" test -s "$FW/overlays/README"
else
  skip "no firmware files in $FW"
fi

echo "software carried by the image (deploy.sh stage only)"
if [ -x build-qnx-aarch64le/hsmd ] && [ -r "$QENV" ] && [ -f keys/ota_vendor.pub ] && [ -f keys/backend_kem.pub ]; then
  mkdir "$T/stage"
  check "stages without touching a target" env PATH="$T/bin:$PATH" FAKE="$T/stage-ssh" SQ_STAGE_ONLY="$T/stage" \
    bash -c 'unset NAME; source "$1" > /dev/null && original/workflows/deploy.sh aarch64le -' _ "$QENV"
  for f in bin/hsmd bin/sentineld etc/gate-catalog.json scripts/start-vehicle.sh www/index.html; do check "has $f" test -s "$T/stage/$f"; done
  check "no private keys" test -z "$(find "$T/stage" -name '*.key' -o -path '*/hsm/*')"
else
  skip "no QNX build, SDP or public keys"
fi

[ $fails = 0 ] && echo "PASS" || echo "$fails FAILED"
exit $((fails > 0))
