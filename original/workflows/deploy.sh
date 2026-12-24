#!/bin/bash
# Deploy Sentinel-QNX to a QNX target. Run from WSL/Linux on the laptop.
#   original/workflows/deploy.sh <arch> <ssh-target> [ssh options...]
#   original/workflows/deploy.sh aarch64le root@10.0.0.2
#   original/workflows/deploy.sh x86_64 root@localhost -p 2222 -i vm/keys/id_ed25519
# Copies binaries, configs, the web UI and PUBLIC keys to /mydata/sentinel/{bin,etc,www,scripts}.
# Private keys stay on the laptop in keys/ (git-ignored); hsmd makes its own keys on the target.
# SQ_STAGE_ONLY=<empty dir> with target "-": put the same files there and stop (the image builder packs them).
set -euo pipefail
cd "$(dirname "$0")/../.."
ARCH=${1:?usage: deploy.sh aarch64le|x86_64 user@host [ssh opts]}; TGT=${2:?target}; shift 2
SSH_OPTS=("$@")
B=build-qnx-$ARCH
D=/mydata/sentinel
BINS="hsmd hsmctl sentineld gated actd gatectl pfband memwatchd sandbox-run dashd sq-dashtool intcheck collectord otad uplinkd advisor pqc-inventory detectd modeld"
for b in $BINS; do [ -x "$B/$b" ] || { echo "missing $B/$b: run original/workflows/build-qnx.sh $ARCH" >&2; exit 1; }; done

# laptop-held keys (vendor OTA signing key, backend KEM key); only .pub goes to the vehicle
mkdir -p keys
HOSTB=${HOST_BUILD:-$PWD/build}
[ -f keys/ota_vendor.pub ]  || "$HOSTB/sq-keygen" sig keys/ota_vendor
[ -f keys/backend_kem.pub ] || "$HOSTB/sq-keygen" kem keys/backend_kem

# a Pi 5 has no battery clock: after boot it reads 1970 or an old date, which would spoil every record and signature time
if [ -z "${SQ_STAGE_ONLY:-}" ]; then
[ "$(ssh "${SSH_OPTS[@]}" "$TGT" 'toybox date -u +%Y%m%d' 2>/dev/null)" = "$(date -u +%Y%m%d)" ] \
    || ssh "${SSH_OPTS[@]}" "$TGT" "toybox date -u $(date -u +%m%d%H%M%Y.%S) >/dev/null" && echo "target clock: $(ssh "${SSH_OPTS[@]}" "$TGT" 'toybox date -u')"
fi
STAGE=$(mktemp -d "$PWD/.deploy.XXXXXX"); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/bin" "$STAGE/etc" "$STAGE/scripts" "$STAGE/lib"
for b in $BINS; do cp "$B/$b" "$STAGE/bin/"; done
# strip: the VM's /data is 61 MB, and symbols are not needed on target (keep the unstripped build for gdb)
STRIP=nto${ARCH%le}-strip; command -v "$STRIP" >/dev/null || { echo "$STRIP not found: source ~/qnx800/qnxsdp-env.sh" >&2; exit 2; }
"$STRIP" "$STAGE"/bin/* && du -sh "$STAGE/bin"
LL=build-llama-$ARCH/bin; for b in llama-server llama-cli; do [ -x "$LL/$b" ] && cp "$LL/$b" "$STAGE/bin/"; done
[ -x "$STAGE/bin/llama-server" ] || echo "WARNING: $LL/llama-server not found: the deployment has NO model server (advisor and pipeline fall back to canned text)" >&2
# sandbox-run needs libsecpol.so.1, which minimal images may lack; start-vehicle.sh adds lib/ to LD_LIBRARY_PATH
QT=${QNX_TARGET:-$HOME/qnx800/target/qnx}
cp "$QT/$ARCH/lib/libsecpol.so.1" "$STAGE/lib/" 2>/dev/null || echo "warning: libsecpol.so.1 not found in $QT/$ARCH/lib"
cp original/config/* "$STAGE/etc/"
[ ! -f "$B/secpol.bin" ] || cp "$B/secpol.bin" "$STAGE/etc/"      # the compiled security policy
cp keys/ota_vendor.pub keys/backend_kem.pub "$STAGE/etc/"
cp -r original/apps/dashboard/www "$STAGE/www"
cp original/workflows/start-vehicle.sh original/workflows/target-check.sh original/workflows/secctl.sh "$STAGE/scripts/"
# QNX6 encryption tools (not on the reference image); without them `start-vehicle.sh unlock` reports the failure
for f in sbin/fsencrypt sbin/mkqnx6fs; do cp "$QT/$ARCH/$f" "$STAGE/bin/" 2>/dev/null || echo "warning: $f not in the SDP"; done
cp "$QT/$ARCH/usr/lib/libfscrypto.so.1" "$STAGE/lib/" 2>/dev/null || echo "warning: libfscrypto.so.1 not in the SDP"
if [ -n "${SQ_STAGE_ONLY:-}" ]; then cp -r "$STAGE"/. "$SQ_STAGE_ONLY/"; echo "staged in $SQ_STAGE_ONLY"; exit 0; fi
# Modes are normalised on the target: files staged on a Windows drive are 0777 and chmod there is a
# no-op, which put world-writable config on the target (seen 2026-12-11).
# The Pi has /mydata on NVMe. The VM image only has /data: map it with a process-manager link (not persistent).
# Stream the tar (no temp copy on a small target disk); old binaries go first, state in run/ is kept.
ssh "${SSH_OPTS[@]}" "$TGT" "[ -d /mydata ] || ln -sP /data /mydata; mkdir -p $D /mydata/ota/inbox /mydata/models; rm -rf $D/bin $D/lib $D/www $D/baseline /tmp/sentinel.tar"   # old baseline no longer matches: operator runs start-vehicle.sh rebaseline after start
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner -cf - . | ssh "${SSH_OPTS[@]}" "$TGT" "cd $D && tar -xf - && chmod 755 $D && chmod -R u=rwX,go=rX bin etc lib www scripts && chmod -R a-x etc www lib && chmod -R a+X etc www lib && chmod 755 bin/* scripts/*.sh && echo \$(ls bin); df -h /mydata/. | tail -1"
echo "deployed to $TGT:$D. Start with (then 'rebaseline' to sign the new integrity baseline): ssh $TGT $D/scripts/start-vehicle.sh"
