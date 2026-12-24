#!/bin/bash
# Boot a QNX x86_64 QEMU image (mkqnximage output or the QNX QSTI reference image) in WSL2 with KVM.
#   qnx-reuse/vm/run-qemu.sh <image output dir> [--persist | --ref]
#     (default)  snapshot mode: nothing written back to the image
#     --persist  write to the image
#     --ref      copy-on-write overlay ~/.sq-vm/<name>.qcow2 over the image: changes survive reboots,
#                the image itself stays pristine (use for the QNX reference image)
# Env: SQ_VM_NET=user (default; host ports below) | bridge (virbr0, needs /etc/qemu/bridge.conf; see docs/setup-qemu.md)
#      SQ_VM_NIC2=1: a second network card on 10.0.3.0/24 (host seen as 10.0.3.2): a second source address for the
#      attacker (udp 30510 -> guest 30509). SQ_VM_MONITOR=<socket>: QEMU monitor, e.g. "set_link net0 off" (cable pull).
#      SQ_VM_DISK2 (raw qnx6 image attached as a second IDE disk, e.g. models), SQ_VM_BIND (127.0.0.1), SQ_VM_CPUS (4), SQ_VM_RAM (4G), SQ_VM_SERIAL (unix socket path; default stdio)
# Host ports (user mode): ssh 2222->22, dashboard 8088, IDS UDP 30509. Guest sees the host as 10.0.2.2.
set -euo pipefail
OUT=${1:?image output dir (has ifs.bin and disk-qemu)}; MODE=${2:-snapshot}
H=${SQ_VM_BIND:-127.0.0.1}
KVM=(-cpu max); [ -w /dev/kvm ] && KVM=(-enable-kvm -cpu host)
case $MODE in
  --persist) DISK=(-drive "file=$OUT/disk-qemu,format=raw,if=ide,id=drv0") ;;
  --ref)     mkdir -p ~/.sq-vm; OV=~/.sq-vm/$(basename "$(dirname "$OUT")").qcow2
             [ -f "$OV" ] || qemu-img create -q -f qcow2 -b "$(realpath "$OUT/disk-qemu")" -F raw "$OV"
             # no-flush: ignore guest flushes; direct: keep the host page cache out (a model file would be held twice and
             # Windows cannot take that cache back quickly: it ran out of memory on 2026-12-14). Flushes: The overlay is disposable, and honouring every guest fsync
             # saturated a laptop HDD and stalled the whole host (2026-12-11). Delete the overlay after a host crash.
             DISK=(-drive "file=$OV,format=qcow2,if=ide,id=drv0,cache.direct=on,cache.no-flush=on") ;;
  *)         DISK=(-drive "file=$OUT/disk-qemu,format=raw,if=ide,id=drv0,snapshot=on") ;;
esac
MAC=$(sed -n "s/^OPT_MACADDR='\(.*\)'/\1/p" "$OUT/options" 2>/dev/null); MAC=${MAC:-52:54:00:91:01:ea}
if [ "${SQ_VM_NET:-user}" = bridge ]; then
  NET=(-netdev bridge,br=virbr0,id=net0)
else
  NET=(-netdev "user,id=net0,hostfwd=tcp:$H:2222-:22,hostfwd=tcp:$H:8088-:8088,hostfwd=udp:$H:30509-:30509")
fi
SER=(-serial mon:stdio); [ -n "${SQ_VM_SERIAL:-}" ] && SER=(-serial "unix:$SQ_VM_SERIAL,server=on,wait=off")
D2=(); [ -n "${SQ_VM_DISK2:-}" ] && D2=(-drive "file=$SQ_VM_DISK2,format=raw,if=ide,id=drv1,snapshot=on")
N2=(); [ -n "${SQ_VM_NIC2:-}" ] && N2=(-netdev "user,id=net1,net=10.0.3.0/24,host=10.0.3.2,hostfwd=udp:$H:30510-10.0.3.15:30509" -device virtio-net-pci,netdev=net1,mac=52:54:00:91:01:eb)
MON=(); [ -n "${SQ_VM_MONITOR:-}" ] && MON=(-monitor "unix:$SQ_VM_MONITOR,server=on,wait=off")
exec qemu-system-x86_64 "${KVM[@]}" -smp "${SQ_VM_CPUS:-4}" -m "${SQ_VM_RAM:-4G}" -nographic "${SER[@]}" \
  -kernel "$OUT/ifs.bin" "${DISK[@]}" "${D2[@]}" "${NET[@]}" "${N2[@]}" "${MON[@]}" -device "virtio-net-pci,netdev=net0,mac=$MAC" \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -pidfile "${SQ_VM_PID:-/tmp/sq-qemu.pid}"
