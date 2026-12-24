#!/bin/sh
# On-target checks. Runs ON the QNX target as root, from the deployed tree:
#   ssh root@target /mydata/sentinel/scripts/target-check.sh > target-check.md
# Prints a markdown table (a record of the run). Uses a scratch state dir and stops what it starts.
R=${SQ_ROOT:-/mydata/sentinel}; B=$R/bin; E=$R/etc
export LD_LIBRARY_PATH=$R/lib:${LD_LIBRARY_PATH:-/proc/boot:/system/lib} PATH=$B:$PATH
# Images differ in which toybox applets are linked (the QEMU reference image has no `date`, the stock Pi 5 build has no `tr`):
# any missing one runs as `toybox <applet>`.
for c in tr cut sed grep date mktemp chgrp readlink; do command -v $c >/dev/null 2>&1 || eval "$c() { toybox $c \"\$@\"; }"; done
T=$(mktemp -d "${TMPDIR:-/tmp}/sqchk.XXXXXX") || exit 1
chmod 711 "$T"    # mktemp gives 0700; uid-dropped checks reach files by name but cannot list or write
mkdir -p "$T/state" "$T/hsm"; export SQ_STATE_DIR=$T/state
PIDS=
row() { printf '| %s | %s | %s |\n' "$1" "$2" "$(echo "$3" | tr '\n|' ' /' | cut -c1-220)"; }
ok() { [ "$1" = 0 ] && echo PASS || echo FAIL; }
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT

NOW=$(date -u '+%Y-%m-%d %H:%M UTC' 2>/dev/null || toybox date -u '+%Y-%m-%d %H:%M UTC')   # reference image: no date link
echo "## On-target check, $(uname -a), $NOW"
echo
echo "| Check | Result | Evidence |"
echo "|---|---|---|"

# 1. platform
row "pidin info: CPUs and RAM" PASS "$(pidin info | sed -n '1p;3p')"
[ -e /proc/$$/ctl ] && r=0 || r=1
row "/proc/<pid>/ctl exists (procmem devctl path)" "$(ok $r)" "$(ls -l /proc/$$/ctl 2>&1)"

# with a security policy, the programs that sign run in their own types (the policy grants the key's ability to the type)
UT=; IT=
if [ -f "$E/secpol.bin" ] && [ -f /dev/shmem/sq_secpol.sum ]; then export SQ_SECPOL=$E/secpol.bin; UT="-T sq_uplinkd_t"; IT="-T sq_intcheck_t"; fi

# 2. hsmd with custom abilities (no -A): resmgr_attach, ability create, EPERM without ability
# with a security policy, only the key vault's own type may serve /dev/hsm: a vault started without it must be refused
TYPE=
if [ -f "$E/secpol.bin" ] && [ -f /dev/shmem/sq_secpol.sum ]; then
  export SQ_SECPOL=$E/secpol.bin; TYPE="sandbox-run -T sq_hsmd_t --"
  hsmd -k "$T/hsm" -s "$T/state" > "$T/untyped.log" 2>&1 & U=$!; PIDS="$PIDS $U"; sleep 3 2>/dev/null || toybox sleep 3
  grep -q "resmgr_attach /dev/hsm: Permission denied" "$T/untyped.log" && r=PASS || r=FAIL
  row "security policy: a root process outside the key vault's type cannot serve /dev/hsm" $r "$(grep -E "resmgr_attach|serving" "$T/untyped.log")"
  kill $U 2>/dev/null
fi
$TYPE hsmd -k "$T/hsm" -s "$T/state" > "$T/hsmd.log" 2>&1 & PIDS="$PIDS $!"
sleep 2
log=$(grep -E "serving|ability" "$T/hsmd.log")
echo "$log" | grep -q "custom abilities" && r=0 || r=1
row "hsmd: resmgr_attach /dev/hsm, procmgr_ability_create >= 0" "$(ok $r)" "$log"
echo test > "$T/msg"
out=$(sandbox-run -u 1110 -g 1110 -- hsmctl sign vehicle "$T/msg" 2>&1); echo "$out" | grep -q "not permitted" && r=0 || r=1
row "hsmd: uid 1110 without ability -> EPERM" "$(ok $r)" "$out"
out=$(sandbox-run $UT -G hsm/sign-uplink -u 1101 -g 1101 -- hsmctl sign vehicle "$T/msg" 2>&1); echo "$out" | grep -q "^signed" && r=0 || r=1
row "hsmd: uid 1101 granted hsm/sign-uplink by sandbox-run -G -> signs" "$(ok $r)" "$out"
out=$(hsmctl sign vehicle "$T/msg" 2>&1)
row "hsmd: root without explicit grant (info: default domain of a custom ability)" INFO "$out"

# 3. sandbox-run
out=$(sandbox-run -S -- /bin/sh -c 'echo STARTED; ls / > /dev/null && echo SPAWNED' 2>&1)
echo "$out" | grep -q STARTED && ! echo "$out" | grep -q SPAWNED && r=0 || r=1
row "sandbox-run -S: program starts, but cannot spawn/fork" "$(ok $r)" "$out"
out=$(sandbox-run -S -u 1110 -g 1110 -- /bin/sh -c 'echo uid=$(id -u)' 2>&1)
row "sandbox-run -S -u 1110: uid applied to the held child (expect no uid line: id needs spawn)" INFO "$out"
sandbox-run -C 1 -- sleep 6 > /dev/null 2>&1 & sp=$!; PIDS="$PIDS $sp"; sleep 1
out=$(pidin -p "$sp" rmasks 2>&1); echo "$out" | grep -q "Runmask *: 0x00000002" && r=0 || r=1
row "sandbox-run -C 1: runmask 0x2 (and inherit mask) in pidin rmasks" "$(ok $r)" "$out"
sandbox-run -p 40 -- sleep 6 > /dev/null 2>&1 & sp=$!; PIDS="$PIDS $sp"; sleep 1
out=$(pidin -p "$sp" 2>&1 | tail -1); echo "$out" | grep -q " 40r " && r=0 || r=1
row "sandbox-run -p 40: SCHED_RR priority 40" "$(ok $r)" "$out"
out=$(sandbox-run -m 64 -- advisor --attempt-escapes -s "$T/state" -K "$T/hsm/none.key" 2>&1 | grep -iE "memory|malloc|mem ")
echo "$out" | grep -qiE "contained|denied|ENOMEM|Not enough" && r=0 || r=1
row "sandbox-run -m 64: RLIMIT_AS stops a malloc bomb" "$(ok $r)" "$out"

# 4. pf
out=$(pfctl -f "$E/pf.conf" 2>&1 && pfctl -e 2>&1; pfctl -t sentinel_ban -T add 203.0.113.7 2>&1; pfctl -t sentinel_ban -T show 2>&1)
echo "$out" | grep -q "203.0.113.7" && r=0 || r=1
row "pf: load pf.conf, enable, table add/show" "$(ok $r)" "$out; interfaces: $(ifconfig -l)"
pfctl -t sentinel_ban -T delete 203.0.113.7 > /dev/null 2>&1

# 5. slog2 (make one failed login first: ssh -o PubkeyAuthentication=no attacker@target)
out=$(slog2info 2>/dev/null | grep -i sshd | grep -iE "fail|invalid" | tail -2)
[ -n "$out" ] && r=PASS || r="INFO (none retained)"
row "slog2: sshd failures with source address (buffers of exited sshd may be gone; live follow is E5)" "$r" "$out"
out=$(slog2info -b hsmd 2>/dev/null | tail -1)
[ -n "$out" ] && r=0 || r=1
row "slog2: our daemons register a buffer (hsmd)" "$(ok $r)" "$out"

v=$(slog2info -b hsmd 2>/dev/null | grep -o 'OpenSSL 3\.[0-9]*\.[0-9]*' | tail -1)
[ "$v" = "OpenSSL 3.5.10" ] && r=0 || r=1
row "hsmd runs the pinned static OpenSSL (qnx-reuse/openssl/VERSION)" "$(ok $r)" "$v"

# 6. crypto self-test through the real binary: hybrid sign + verify done by intcheck init/verify
printf '%s\n' "$E/pf.conf" > "$T/list"
mkdir -p "$T/ic/state" && chown -R 1102:1102 "$T/ic"   # only uid 1102's own subdir is writable
out=$(sandbox-run $IT -G hsm/sign-integrity -u 1102 -g 1102 -- intcheck init -l "$T/list" -o "$T/ic/base" -s "$T/ic/state" 2>&1 &&
      intcheck verify -l "$T/list" -o "$T/ic/base" -s "$T/ic/state" 2>&1); r=$?
row "OpenSSL 3.5 static: hybrid sign (hsmd) + verify on target (intcheck init, verify)" "$(ok $r)" "$out"

# 7. secpol and pathtrust
out=$(ls /proc/boot 2>/dev/null | grep -i secpol; sandbox-run -T sq_ai_t -- /bin/true 2>&1 | grep -i secpol)
row "secpol: policy loaded? (ENOTSUP = no policy in this image)" INFO "$out"
out=$(pidin -p 1 arg 2>/dev/null | tail -1)
echo "$out" | grep -q -- "-qt" && r=PASS || r="NOT IN IMAGE"
row "pathtrust: procnto started with -qt" "$r" "$out"

# the vehicle's services and their security types (needs the stack running and a loaded policy)
if [ -f "$E/secpol.bin" ]; then
  bad=; seen=0
  for n in hsmd pfband sentineld gated memwatchd collectord otad intcheck dashd uplinkd detectd modeld actd logfeed; do
    p=$(cat "$R/run/$n.pid" 2>/dev/null)
    if ! kill -0 "${p:-0}" 2>/dev/null || [ -z "$p" ]; then
      case $n in detectd|modeld) ;; *) bad="$bad $n=not-running" ;; esac      # the pipeline services only run with SQ_PIPELINE=1
      continue
    fi
    t=$(pidin -f a_n 2>/dev/null | while read -r a b c; do [ "$a" = "$p" ] && { echo "$b"; break; }; done)
    # pidin names the type only when the policy is in /proc/boot; otherwise it prints its number, the order in secpol.policy
    case $n in hsmd) id=1 ;; pfband) id=2 ;; sentineld) id=3 ;; gated) id=4 ;; memwatchd) id=5 ;; collectord) id=6 ;; otad) id=7 ;; intcheck) id=8 ;; uplinkd) id=9 ;; dashd) id=10 ;; detectd) id=11 ;; modeld) id=12 ;; actd) id=13 ;; logfeed) id=14 ;; esac
    seen=$((seen + 1)); [ "$t" = "sq_${n}_t" ] || [ "$t" = "$id" ] || bad="$bad $n=$t"
  done
  r=FAIL; [ -z "$bad" ] && [ $seen -gt 0 ] && r=PASS
  row "security types: each running service is in its own type" $r "$seen checked${bad:+; not in their type:$bad}"
fi

# 7b. sentineld parses frames from the network: it must not run as root (SQ_SENTINEL_UID=0 is the opt-out)
if [ -d /proc/1 ] && [ -f "$R/run/sentineld.pid" ]; then
  p=$(cat "$R/run/sentineld.pid" 2>/dev/null); u=$(ls -ldn "/proc/$p" 2>/dev/null | awk '{print $3}')
  if [ -n "$u" ]; then r=PASS; [ "$u" = 0 ] && r=FAIL; row "sentineld, which parses frames from the network, does not run as root" $r "uid $u"; fi
fi

# 7c. detectd reads log lines an attacker can shape: not root either
if [ -d /proc/1 ] && [ -f "$R/run/detectd.pid" ]; then
  p=$(cat "$R/run/detectd.pid" 2>/dev/null); u=$(ls -ldn "/proc/$p" 2>/dev/null | awk '{print $3}')
  if [ -n "$u" ] && kill -0 "$p" 2>/dev/null; then r=PASS; [ "$u" = 0 ] && r=FAIL; row "detectd, which reads attacker-shaped log lines, does not run as root" $r "uid $u"; fi
fi

# 7d. the other daemons have their own users as well (2026-12-21). Expected owners; a variable <NAME>_UID=0 opts out in start-vehicle.sh
if [ -d /proc/1 ]; then
  for pair in hsmd:1112 gated:1113 pfband:1111 memwatchd:1106 collectord:1108 otad:1107 intcheck:1102 modeld:1109; do
    n=${pair%%:*}; want=${pair##*:}; [ -f "$R/run/$n.pid" ] || continue
    # the pid file names the sandbox-run launcher; the service is the process of that name (pidin prints base names)
    # a program started without -S is the pid in the file itself; with -S it is a child of that launcher. Other processes of the
    # same name (a version check run by this very script, as root) do not count: any one running as the right user is enough.
    u=; for p in $(pidin -F "%a %N" 2>/dev/null | awk -v n="$n" '$2 == n {print $1}'); do
      o=$(ls -ldn "/proc/$p" 2>/dev/null | awk '{print $3}'); [ -n "$o" ] || continue
      [ "$o" = "$want" ] && { u=$o; break; }; [ -n "$u" ] || u=$o
    done; [ -n "$u" ] || continue
    r=FAIL; [ "$u" = "$want" ] && r=PASS; row "$n runs as its own user ($want), not root" $r "uid $u"
  done
fi

# 7e. The GPU stack stays in the image for other programs (docs/gpu.md): the graphics driver runs, the render node exists, the
# Vulkan and OpenCL loaders and the V3D drivers named in the graphics configuration are there. Pi only.
if [ -e /usr/share/screen/graphics-rpi5-hdmi1.conf ]; then
  miss=
  pidin -F "%a %N" 2>/dev/null | awk '$2 == "drm-rpi5" {f=1} END {exit !f}' || miss="$miss drm-rpi5-not-running"
  [ -e /dev/dri/renderD128 ] || miss="$miss no-render-node"
  for f in /usr/lib/libvulkan.so.1 /usr/lib/libOpenCL.so.1 /usr/lib/vulkan_broadcom.so /usr/lib/v3d_opencl.so /usr/lib/v3d_dri.so; do [ -e "$f" ] || miss="$miss missing:${f##*/}"; done
  grep -q 'vk-icds' /usr/share/screen/graphics-rpi5-hdmi1.conf && grep -q 'cl-dlls' /usr/share/screen/graphics-rpi5-hdmi1.conf || miss="$miss graphics.conf-lacks-vk-or-cl"
  r=PASS; [ -n "$miss" ] && r=FAIL; row "GPU stack kept: drm-rpi5 running, /dev/dri/renderD128, Vulkan, OpenCL and V3D drivers present" $r "${miss:-V3D, group 36 may use it}"
fi

# 8. Pi only
command -v mbox-bcm > /dev/null && row "mbox-bcm temperature" INFO "$(mbox-bcm temperature 2>&1)" || row "mbox-bcm" "N/A" "not in this image (Pi 5 BSP only)"
