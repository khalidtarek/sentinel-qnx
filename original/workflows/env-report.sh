#!/bin/bash
# What this machine has and, with a target, what the target runs. Use it to set up a new machine (each missing line says
# how to get the item) and to compare two environments (docs/environment.md).
#   original/workflows/env-report.sh [user@host [ssh options...]]
cd "$(dirname "$0")/../.." || exit 1
missing=0
have() { printf '  ok       %-28s %s\n' "$1" "$2"; }
miss() { printf '  MISSING  %-28s %s\n' "$1" "$2"; missing=$((missing + 1)); }
file() { if [ -e "$2" ]; then have "$1" "$2"; else miss "$1" "$3"; fi; }
tool() { if command -v "$1" > /dev/null 2>&1; then have "$1" "$($1 --version 2>&1 | head -1)"; else miss "$1" "sudo apt install $2"; fi; }
S=${SQ_SDP:-$HOME/qnx800}; B=${SQ_BSP:-$HOME/bsp-rpi5}
echo "host"
have system "$( (. /etc/os-release && echo "$PRETTY_NAME") 2>/dev/null)"
tool cmake cmake; tool ninja ninja-build; tool python3 python3; tool git git; tool curl curl; tool mtype mtools; tool sfdisk fdisk
tool qemu-system-x86_64 qemu-system-x86
echo "QNX"
file "SDP 8.0" "$S/qnxsdp-env.sh" "install with QNX Software Center (Linux) into $S"
if [ -e "$S/qnxsdp-env.sh" ]; then have qcc "$(bash -c 'source "$1" >/dev/null && qcc --version 2>/dev/null | tr "\n" " " | cut -c1-40; qcc -V 2>&1 | grep -c gcc_nto' _ "$S/qnxsdp-env.sh" | tr '\n' ' ') targets"; fi
file "Pi 5 reference image" "$S/images/rpi5/rpi5/rpi5.img" "QSC package quickstart.rpi5, then run unpack_rpi5_image.sh in $S/images/rpi5"
file "QEMU image" "$S/images/qemu" "QSC package quickstart.qemu (docs/setup-qemu.md)"
file "Pi 5 BSP, built" "$B/install/aarch64le/sbin/devb-sdmmc-bcm2712" "unpack the raspberrypi_bcm2712_rpi5 BSP into $B and run make"
echo "project builds"
file "host OpenSSL 3.5" "$HOME/openssl-3.5" "PREFIX=\$HOME/openssl-3.5 qnx-reuse/openssl/build-host-openssl.sh"
file "host build (sq-keygen)" build/sq-keygen "cmake -B build && cmake --build build -j"
file "QNX build for the Pi" build-qnx-aarch64le/hsmd "original/workflows/build-qnx.sh aarch64le"
file "llama.cpp for the Pi" build-llama-aarch64le/bin/llama-server "ports/llama.cpp/build.sh aarch64le (only for model scenarios)"
file "firmware set for the SSD" "${SQ_FIRMWARE_DIR:-$HOME/qnx_tmp/nvme/fw/new}/overlays/README" "qnx-reuse/pi-image/get-firmware.sh"
file "Pi SSH key" keys/pi_ed25519 "made by the first image build"
echo "  sources at $(git log -1 --format='%h %ad' --date=iso 2>/dev/null)$(git status --porcelain 2>/dev/null | grep -qv '^??' && echo ', with uncommitted changes')"
if [ $# -ge 1 ]; then
  T=$1; shift
  echo "target $T"
  ssh "$@" -o ConnectTimeout=8 "$T" 'echo "  kernel   $(uname -v)  $(uname -m)"
    if [ -e /boot/config.txt ]; then echo "  boot     $(grep -E "^(kernel|os_prefix)=" /boot/config.txt | tr "\n" " ")"; fi
    echo "  disks    $(mount | grep -E " on /(boot|usr|data|mydata) " | sed -e "s/ type .*//" | tr "\n" ";")"
    echo "  clock    $(date -u)"' 2>/dev/null || { echo "  not reachable"; missing=$((missing + 1)); }
fi
echo "$missing missing"
[ $missing = 0 ]
