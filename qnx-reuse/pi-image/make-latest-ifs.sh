#!/bin/bash
# The kernel image (IFS) every Pi image boots: QNX's own build file, rebuilt with the installed SDP and BSP.
#   qnx-reuse/pi-image/make-latest-ifs.sh ssd|sd [out]     ssd: the NVMe driver is the system disk; sd: the SD card is
# Build file and scripts come from the reference image (proc/boot/build/ifs.build). Also taken from it, because the SDP's
# copies are older or lack what the system needs: msix-rp1 (--mode server), pci_hw-bcm2712-rpi5.so, and libcrypto.so.3: the
# image's userland is built against OpenSSL 3.6, the SDP's libcrypto.so.3 is 3.0 and, being searched first, broke openssl
# and wpa_supplicant. Changes against QNX's build file: uname added; slogger2 starts before slm; ssd: devb-nvme drives hd.
# VERIFY-ON-TARGET after any change here: boot it, then check that no program fails ldd (docs/troubleshooting.md).
set -eu
MODE=${1:?usage: make-latest-ifs.sh ssd|sd [out]}; case $MODE in ssd|sd) ;; *) echo "mode is ssd or sd" >&2; exit 2 ;; esac
shift
OUT=$(realpath -m "${1:-$HOME/qnx_tmp/qnx-$MODE.ifs}")
REF=${SQ_REF_IMG:-$HOME/qnx800/images/rpi5/rpi5/rpi5.img}
BSP=${SQ_BSP:-$HOME/bsp-rpi5}/install/aarch64le
source "$HOME/qnx800/qnxsdp-env.sh" >/dev/null; unset NAME
export MTOOLS_SKIP_CHECK=1
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mcopy -i "$REF@@2048" ::qnx_sdp.ifs "$W/ref.ifs"
mkdir -p "$W/x" "$W/st/output/build" "$W/st/output/inc" "$W/st/local/misc_files" "$W/st/bin" "$W/st/lib/dll/pci"
(cd "$W/x" && dumpifs -x "$W/ref.ifs" > /dev/null 2>&1) || true
P=$W/x/proc/boot
cp "$P"/{mount_fs.sh,expandfs.sh,updatefs.sh,slm.cfg,build.date} "$W/st/output/build/"
cp "$P"/build/{ifs.build,system.build,data.build} "$W/st/output/build/"
cp "$P/build/options" "$W/st/local/options"; cp "$P/build/options.inc" "$W/st/output/inc/options.inc"
cp "$P/qtd_public_key.pem" "$W/st/local/misc_files/"
cp "$P/msix-rp1" "$W/st/bin/msix-rp1"
cp "$P/pci_hw-bcm2712-rpi5.so.3.0" "$W/st/lib/dll/pci/pci_hw-bcm2712-rpi5.so"
mkdir -p "$W/st/usr/lib"; CRYPTO=${SQ_LIBCRYPTO:-$P/libcrypto.so.3}      # set it to the userland's copy if an update moved OpenSSL on
cp "$CRYPTO" "$W/st/lib/libcrypto.so.3"; cp "$CRYPTO" "$W/st/usr/lib/libcrypto.so.3"
chmod -R u+w "$W/st"      # files extracted from the image are read-only
chmod a+x "$W/st/bin/msix-rp1"
find "$BSP/bin" "$BSP/sbin" -type f ! -perm -u+x -exec chmod a+x {} +
python3 -I - "$P/build/ifs.build" "$W/latest.build" "$W/st/output/build/slm.cfg" "$W/st:$BSP:$BSP/boot/sys:$QNX_TARGET/aarch64le:$QNX_TARGET/aarch64le/boot/sys:$QNX_TARGET" "$MODE" <<'PY'
import os, re, sys
src, out, slm, search, mode = sys.argv[1:6]
s = open(src).read()
def sub1(pat, rep, s, flags=0):
    assert len(re.findall(pat, s, flags)) == 1, pat
    return re.sub(pat, lambda m: rep, s, count=1, flags=flags)
s = sub1(r'\[search=[^\n]*\]\n', '[search=' + search + ']\n', s)
s = sub1(r'\[\+optional\]\n', '', s)
# a scheduling cluster for the models (cores 1 to 3): without it QNX 8 refuses the runmask and only priority separates
# them from the detector on core 0. SQ_AI_CPUS=0 builds without it.
mask = os.environ.get("SQ_AI_CPUS", "0xe")
if int(mask, 0):
    s = sub1(r'startup-bcm2712-rpi5 ', 'startup-bcm2712-rpi5 -c sq_ai:%s ' % mask, s)
s = sub1(r'\[perms=555\] \S+/updatefs\.sh\n', '[perms=555] output/build/updatefs.sh\n', s)
s = sub1(r'\n     slm -Vvv /proc/boot/slm\.cfg -n /dev/slm-init &\n',
         '\n     slogger2 -U 21:21\n     waitfor /dev/slog\n     slm -Vvv /proc/boot/slm.cfg -n /dev/slm-init &\n', s)
s = sub1(r'\nsbin/devb-sdmmc-bcm2712\n', '\nsbin/devb-sdmmc-bcm2712\nsbin/devb-nvme\n', s)
s = sub1(r'\n\[type=link\] sleep=toybox\n', '\n[type=link] sleep=toybox\n[type=link] uname=toybox\n', s)
open(out, 'w').write(s)
c = open(slm).read()
def block(name):
    a = c.index('<SLM:component name="%s">' % name); b = c.index('</SLM:component>', a); return a, b
if mode == 'ssd':
    a, b = block('devb'); k = c[a:b]
    k = sub1(r'<SLM:command>devb-sdmmc-bcm2712</SLM:command>', '<SLM:command>devb-nvme</SLM:command>', k)
    k = sub1(r'cam cam user=20:20 ', '', k); k = sub1(r' sdio addr=0x1000fff000,irq=305', '', k)
    c = c[:a] + k + c[b:]
a, b = block('slog2'); k = c[a:b]
k = sub1(r'<SLM:command>[^<]*</SLM:command>', '<SLM:command>waitfor</SLM:command>', k)
k = sub1(r'<SLM:args>[^<]*</SLM:args>', '<SLM:args>/dev/slog</SLM:args>', k)
k = sub1(r'<SLM:waitfor wait="pathname">/dev/slog</SLM:waitfor>', '<SLM:waitfor wait="exits" />', k)
c = c[:a] + k + c[b:]
open(slm, 'w').write(c)
PY
cp "$W/latest.build" "$W/st/output/build/ifs.build"
mkdir -p "$(dirname "$OUT")"
(cd "$W" && mkifs latest.build "$OUT.new") > "$W/mkifs.log" 2>&1 || { tail -20 "$W/mkifs.log"; exit 1; }
if grep -qi 'not available\|not found' "$W/mkifs.log"; then grep -i 'not available\|not found' "$W/mkifs.log"; exit 1; fi
# check the result: the pieces that matter are present, and every program is executable
dumpifs "$OUT.new" > "$W/new.lst"
for f in devb-nvme devb-sdmmc-bcm2712 msix-rp1 uname slm.cfg mount_fs.sh pci-server procnto-smp-instr; do
  grep -qE " proc/boot/$f( ->|$)" "$W/new.lst" || { echo "MISSING from the image: $f"; exit 1; }
done
mkdir "$W/y"; (cd "$W/y" && dumpifs -x "$OUT.new" > /dev/null 2>&1) || true
cmp -s "$P/msix-rp1" "$W/y/proc/boot/msix-rp1" || echo "note: msix-rp1 was rewritten by mkifs (size $(stat -c%s "$W/y/proc/boot/msix-rp1") vs $(stat -c%s "$P/msix-rp1"))"
ssl() { strings -a "$1" | grep -m1 -oE '^OpenSSL [0-9]+\.[0-9]+\.[0-9]+'; }
[ -n "$(ssl "$CRYPTO")" ] && [ "$(ssl "$W/y/proc/boot/libcrypto.so.3")" = "$(ssl "$CRYPTO")" ] \
  || { echo "libcrypto in the new image is $(ssl "$W/y/proc/boot/libcrypto.so.3"), the userland needs $(ssl "$CRYPTO")"; exit 1; }
echo "files only in the reference: $(comm -23 <(cd "$P" && ls | sort) <(cd "$W/y/proc/boot" && ls | sort) | tr '\n' ' ')"
echo "files only in the new one:   $(comm -13 <(cd "$P" && ls | sort) <(cd "$W/y/proc/boot" && ls | sort) | tr '\n' ' ')"
mv "$OUT.new" "$OUT"
echo "ok: $OUT ($MODE, $(stat -c%s "$OUT") bytes, $(ssl "$W/y/proc/boot/libcrypto.so.3")), kernel $(strings "$QNX_TARGET/aarch64le/boot/sys/procnto-smp-instr" | grep -m1 ^DATE= | cut -c6-15)"
