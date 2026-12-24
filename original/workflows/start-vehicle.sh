#!/bin/sh
# Start the Sentinel-QNX vehicle stack on QNX (Pi 5 or the QEMU VM).
#   /mydata/sentinel/scripts/start-vehicle.sh [start|stop|status|advise|escape]
#   advise: run the advisor once (LLM if llama-server is up, else canned); escape: the advisor's escape attempts
# Least privilege (verified on QNX 2026-12-11, docs/findings.md):
#   hsmd uses custom abilities; each service gets only its own grant through sandbox-run -G.
#   uplinkd (uid 1101) and intcheck (uid 1102) write state through group SQ_STATE_GID (1100).
#   The advisor (uid 1110) cannot write run/state at all: it writes run/advisor/, linked into the
#   dashboard as advisor.json and advisor_wall.jsonl (its own reports, shown as self-reported).
# Order: hsmd, pfband, sentineld (core 0, prio 40), gated, memwatchd, collectord, otad,
# uplinkd, dashd, then llama-server + advisor inside sandbox-run (cores 1-3, 4 GB, no spawn).
# Environment overrides: SQ_RULES (IDS rules file), SQ_ROOT, SQ_LAPTOP, SQ_UPLINK, SQ_LLM_MODEL, SQ_ADVISOR_UID, SQ_NO_LLM=1, SQ_DRY_PF=1,
#   SQ_PIPELINE=1 runs the watcher and the analyst (both stay loaded, the analyst one priority lower) unless SQ_PAIR says otherwise:
#   SQ_PAIR=1: the watcher and the specialist only; SQ_PAIR=0: all three, swapping the deeper two
# symlink() through a QNX prefix link (the QEMU image's `ln -sP /data /mydata`) fails with ENOSYS, so every
# `ln -s` and otad's slot flip must use the physical path. On the Pi /mydata is a real mount and this is a no-op.
phys() { realpath "$1" 2>/dev/null || toybox realpath "$1" 2>/dev/null || echo "$1"; }
MYDATA=$(phys /mydata)
SQ_ROOT=$(phys "${SQ_ROOT:-/mydata/sentinel}")
BIN=$SQ_ROOT/bin; ETC=$SQ_ROOT/etc; RUN=$SQ_ROOT/run
STATE=$RUN/state
LAPTOP=${SQ_LAPTOP:-10.0.0.10}
UPLINK=${SQ_UPLINK:-$LAPTOP:7443}
MODEL=${SQ_LLM_MODEL:-/mydata/models/gemma-4-E2B_q4_0-it.gguf}
LLM_MEM=${SQ_LLM_MEM:-4096}            # RLIMIT_AS in MB for llama-server: 4096 fits 1B/3B/4B at -c 2048, an 8B model needs 8192
MANIFEST=${SQ_MODELS_SHA256:-$ETC/models.sha256}   # lines: <sha256>  <file name>; written by original/workflows/models-manifest.sh
ADV_UID=${SQ_ADVISOR_UID:-1110}
SQG=${SQ_STATE_GID:-1100}
# sentineld parses frames from the network: its own user (1104) and the shared service group. SQ_SENTINEL_UID=0 keeps root.
SENTUID=${SQ_SENTINEL_UID:-1104}
# detectd reads log lines that an attacker can shape (user names, paths): its own user too. SQ_DETECT_UID=0 keeps root.
DETUID=${SQ_DETECT_UID:-1105}
# The other daemons used to run as root; each has its own user now (SQ_<NAME>_UID=0 keeps root for that one). Each user owns
# what it writes. Only hsmd's key folder, pf's device and the root-only files that intcheck hashes need preparing here.
MWUID=${SQ_MEMWATCH_UID:-1106}; OTAUID=${SQ_OTA_UID:-1107}; COLUID=${SQ_COLLECTOR_UID:-1108}; MODUID=${SQ_MODELD_UID:-1109}
INTUID=${SQ_INTCHECK_UID:-1102}; PFUID=${SQ_PFBAND_UID:-1111}; HSMUID=${SQ_HSM_UID:-1112}; GATUID=${SQ_GATE_UID:-1113}
ADVD=$RUN/advisor
export SQ_RUN=$RUN SQ_STATE_DIR=$STATE PATH=$BIN:$PATH LD_LIBRARY_PATH=$SQ_ROOT/lib:${LD_LIBRARY_PATH:-/proc/boot:/system/lib}

pidfile() { echo "$RUN/$1.pid"; }
# sandbox-run switches for a service's own user, nothing for root
who() { [ "$1" = 0 ] || echo "-u $1 -g $SQG"; }
# snapshot files are replaced by rename and the state folder is sticky: the service's user must own them. own <uid> <file>...
own() { u=$1; shift; [ "$u" = 0 ] && return 0; for f in "$@"; do touch "$f"; chown "$u:$SQG" "$f"; chmod 644 "$f"; done; }
# The event pipeline (SQ_PIPELINE=1): detectd, modeld with the model roster, a pipeline pass every 30 s
MODELS_DIR=${SQ_MODELS_DIR:-/mydata/models}
# The line-up of the pipeline (measured on the Pi, docs/kpis.md section 10): two models, the watcher and the analyst, both
# loaded. SQ_PAIR=1: the watcher and the specialist; SQ_PAIR=0: the three of them, with swaps.
[ -z "${SQ_PIPELINE:-}" ] || SQ_PAIR=${SQ_PAIR:-analyst}
WATCHER=${SQ_WATCHER:-$MODEL}
ANALYST=${SQ_ANALYST:-$MODELS_DIR/gemma-4-E4B_q4_0-it.gguf}
SPECIALIST=${SQ_SPECIALIST:-$MODELS_DIR/foundation-sec-1.1-8b-instruct-q4_k_m.gguf}
EMBED=${SQ_EMBED:-$MODELS_DIR/bge-small-en-v1.5-q8_0.gguf}
SECIMG=$SQ_ROOT/secure.img           # encrypted volume mounted over run/ (plan: encrypted data partition, keys at rest)
# Images differ in which toybox applets are linked (QEMU reference image: no `date`; stock Pi 5 build: no `tr`).
for c in tr cut sed grep date mktemp chgrp readlink touch; do command -v $c >/dev/null 2>&1 || eval "$c() { toybox $c \"\$@\"; }"; done
utc() { date -u "$1"; }
# C16: the model file must match the pinned hash, else llama-server is not started (advisor falls back to canned text).
model_ok() {
    [ -f "$MANIFEST" ] || { echo "no model manifest ($MANIFEST): model not verified"; return 0; }
    b=${1##*/}; want=$(grep " $b\$" "$MANIFEST" | cut -d' ' -f1)
    [ -n "$want" ] || { echo "model $b is not in the manifest"; return 1; }
    got=$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1); [ -n "$got" ] || got=$(openssl dgst -sha256 -r "$1" | cut -d' ' -f1)
    [ "$got" = "$want" ] && return 0
    echo "MODEL HASH MISMATCH for $b: llama-server not started"
    printf '{"src":"start-vehicle","kind":"model_hash_mismatch","sev":"high","msg":"%s does not match the pinned SHA-256","ts":"%s"}\n' "$b" "$(utc +%Y-%m-%dT%H:%M:%SZ)" >>"$STATE/incidents.jsonl"
    return 1
}
start1() {   # start1 <name> <cmd...>
    n=$1; shift
    # with a security policy loaded (SQ_TYPES): each service runs in its own type, sq_<name>_t,
    # and then has only the abilities that policy lists for it, whoever its user is
    typed=0; case ${SQ_TYPES:-0} in 0) ;; 1) typed=1 ;; *) case " $SQ_TYPES " in *" $n "*) typed=1 ;; esac ;; esac
    case $n in llama*) typed=0 ;; esac                      # the model servers are unprivileged and sandboxed already
    case " $* " in *" -T "*) typed=0 ;; esac                 # already names its type (intcheck): a second switch is refused
    [ $typed = 0 ] || set -- "$BIN/sandbox-run" -T "sq_${n}_t" -- "$@"
    "$@" >>"$RUN/$n.log" 2>&1 &
    echo $! >"$(pidfile "$n")"
    echo "started $n (pid $!)"
}

# A security policy (etc/secpol.bin, from config/secpol.policy): loaded before any service starts, and each service then
# runs in its own type, with only the abilities listed for that type. SQ_TYPES=0 switches
# it off; SQ_TYPES="name name" types only those services.
SECPOL=${SQ_SECPOL:-$ETC/secpol.bin}
[ -f "$SECPOL" ] && SQ_TYPES=${SQ_TYPES:-1}
# the programs that sign have their own type, also when run by hand (rebaseline): the policy grants the key's ability to
# the type, not to whoever launches them
ICT=
if [ -f "$SECPOL" ] && [ -f /dev/shmem/sq_secpol.sum ] && [ "${SQ_TYPES:-0}" != 0 ]; then export SQ_SECPOL=$SECPOL; ICT="-T sq_intcheck_t"; fi
if [ "$INTUID" = 0 ]; then ICW="-g $SQG"; else ICW="-u $INTUID -g $SQG"; fi
IC="$BIN/sandbox-run $ICT -G hsm/sign-integrity -S $ICW -- $BIN/intcheck"
# intcheck is unprivileged: the root-only files it hashes (ssh keys and shell start files in root's home) are opened to its
# group for reading, the baseline folder and its snapshot belong to it. The files only list public keys and start-up commands.
intcheck_prepare() {
    [ "$INTUID" = 0 ] && return 0
    chown -R "$INTUID:$SQG" "$SQ_ROOT/baseline"; chmod 755 "$SQ_ROOT/baseline"; own "$INTUID" "$STATE/integrity.json"
    # intcheck's group is the shared service group (it appends to the shared event logs), so that is the group that gets read
    # access: traverse for root's home and .ssh, read for the three files (public keys and start-up commands, no secrets)
    for d in /data/home/root /data/home/root/.ssh; do [ -d "$d" ] && { chgrp "$SQG" "$d"; chmod g+x "$d"; setfacl -m group::--x "$d" 2>/dev/null; }; done   # the folders carry an ACL: its group entry is what counts
    for f in /data/home/root/.ssh/authorized_keys /data/home/root/.profile /data/home/root/.kshrc; do [ -f "$f" ] && { chgrp "$SQG" "$f"; chmod g+r "$f"; }; done
    # the dashboard's certificate and password hash are watched too (readable to the group); its private key is not (see dashauth)
    for f in "$ETC/dash.crt" "$ETC/dash.auth"; do [ -f "$f" ] && { chgrp "$SQG" "$f"; chmod 640 "$f"; }; done
    return 0
}
start_intcheck() { intcheck_prepare; start1 intcheck $IC verify -l "$ETC/intcheck.list" -o "$SQ_ROOT/baseline" -i 30 -s "$STATE"; }
# Explicit operator step after an authorised deploy: sign a new baseline (via hsmd) and (re)start verify.
do_rebaseline() {
    [ -f "$(pidfile hsmd)" ] && kill -0 "$(cat "$(pidfile hsmd)")" 2>/dev/null || { echo "hsmd not running: start first"; exit 1; }
    [ -f "$(pidfile intcheck)" ] && { kill "$(cat "$(pidfile intcheck)")" 2>/dev/null; rm -f "$(pidfile intcheck)"; }
    rm -f "$STATE/anomaly.samples"                                   # a new baseline forgets the anomaly samples too
    intcheck_prepare
    $IC init -l "$ETC/intcheck.list" -o "$SQ_ROOT/baseline" -s "$STATE" || exit 1
    start_intcheck
}

PF=; [ -n "$SQ_DRY_PF" ] && PF=-n
ACL=; [ -n "$SQ_HSM_ACL" ] && ACL="-A $ETC/hsm-acl.conf"     # uid ACL only as a fallback
st_hsmd()       { d=$SQ_ROOT/hsm; [ -f "$OPEN" ] && d=$ENC/hsm
    [ "$HSMUID" = 0 ] || { chown -R "$HSMUID:$HSMUID" "$d"; chmod 700 "$d"; own "$HSMUID" "$STATE/hsm.json"; }   # the keys belong to the vault's own user
    start1 hsmd "$BIN/sandbox-run" $(who "$HSMUID") -- "$BIN/hsmd" -k "$d" $ACL -s "$STATE"; }
# pfband is unprivileged and the system log only shows a program the buffers of its own user, so a root-owned reader feeds it:
# QNX's own slog2info -w, in a type with no abilities, writing into a pipe that only pfband can read. Nothing else.
st_logfeed()    { [ "$PFUID" = 0 ] && return 0; rm -f "$RUN/slog.fifo"; mkfifo "$RUN/slog.fifo"; chown "$PFUID:$SQG" "$RUN/slog.fifo"; chmod 400 "$RUN/slog.fifo"
    start1 logfeed /bin/sh -c 'exec 3<>"$1"; exec slog2info -w >&3' sh "$RUN/slog.fifo"; }
st_pfband()     { SENTW=; [ "$SENTUID" = 0 ] || SENTW="-W $SQG"; FOLLOW="slog2info -w"; KN="$SQ_ROOT/baseline/known_logins"
    if [ "$PFUID" != 0 ]; then       # its own user: the ban pipe, the known-login list and pf's device belong to it
        own "$PFUID" "$STATE/pfban.json"; mkdir -p "$SQ_ROOT/pfband"; KN="$SQ_ROOT/pfband/known_logins"
        [ -f "$KN" ] || { [ -f "$SQ_ROOT/baseline/known_logins" ] && cp -p "$SQ_ROOT/baseline/known_logins" "$KN"; }
        chown -R "$PFUID:$SQG" "$SQ_ROOT/pfband"; chmod 750 "$SQ_ROOT/pfband"
        rm -f "$RUN/pfban.fifo"; mkfifo "$RUN/pfban.fifo"; chown "$PFUID:$SQG" "$RUN/pfban.fifo"; chmod 620 "$RUN/pfban.fifo"
        [ -e /dev/pf ] && { chown "$PFUID" /dev/pf; chmod 600 /dev/pf; }
        FOLLOW="cat $RUN/slog.fifo"
    fi
    start1 pfband     "$BIN/sandbox-run" $(who "$PFUID") -- "$BIN/pfband" -f "$RUN/pfban.fifo" $SENTW $PF -L "$FOLLOW" -a "$LAPTOP" -s "$STATE" -K "$KN" -Q "${SQ_QUIET_HOURS:-0-5}"; }
# sentineld: deterministic IDS, pinned to core 0 at priority 40 (sandbox-run sets runmask + SCHED_RR)
st_sentineld()  { SENTWHO=
    if [ "$SENTUID" != 0 ]; then       # the snapshot is replaced by rename: its owner must be the service (the folder is sticky)
        touch "$STATE/sentinel.json"; chown "$SENTUID:$SQG" "$STATE/sentinel.json"; chmod 644 "$STATE/sentinel.json"
        SENTWHO="-u $SENTUID -g $SQG"
    fi
    start1 sentineld  "$BIN/sandbox-run" -C 0 -p 40 $SENTWHO -- "$BIN/sentineld" -c "${SQ_RULES:-$ETC/sentinel-rules.json}" -b "$RUN/pfban.fifo" -s "$STATE"; }
# gated signs the head of its audit log with the evidence key: that needs its own HSM ability. It runs as its own user (1113);
# the three responses that need root (stop a service, quarantine a file, revoke an ssh key) are done by actd, a small root
# program that only the gate can ask (SQ_GATE_UID=0 puts the gate back to root, doing them itself is not possible: actd stays).
st_actd()       { start1 actd "$BIN/actd" -f "$RUN/actd.fifo" -u "$GATUID" -r "$RUN" -s "$STATE"; }
st_gated()      { GD="$RUN/gate"; mkdir -p "$GD"
    if [ "$GATUID" != 0 ]; then       # the gate's folder: sockets, the audit chain and its signature, the switches
        for f in "$RUN"/audit.jsonl*; do [ -f "$f" ] && [ ! -L "$f" ] && mv "$f" "$GD/"; done
        chown -R "$GATUID:$SQG" "$GD"; chmod 755 "$GD"
        [ -n "${SQ_AUDIT_DIR:-}" ] && { chown -R "$GATUID:$SQG" "$SQ_AUDIT_DIR"; chmod 700 "$SQ_AUDIT_DIR"; }
        for f in gate audit_head cloud_outbox; do own "$GATUID" "$STATE/$f.json"; done
        touch "$STATE/actions.jsonl" "$STATE/actd_results.jsonl"; chgrp "$SQG" "$STATE/actions.jsonl"; chmod 664 "$STATE/actions.jsonl"; chmod 644 "$STATE/actd_results.jsonl"
        [ -n "${SQ_AUDIT_DIR:-}" ] || for f in audit.jsonl audit.jsonl.sig audit.jsonl.head; do ln -sfn "gate/$f" "$RUN/$f"; done   # the old place, for the tools that read it
    fi
    start1 gated "$BIN/sandbox-run" -G hsm/sign-evidence $(who "$GATUID") -- "$BIN/gated" -g "$ADV_UID" -c "$ETC/gate-catalog.json" -s "$STATE"; }
st_memwatchd()  { own "$MWUID" "$STATE/memwatch.json"; start1 memwatchd "$BIN/sandbox-run" -S $(who "$MWUID") -- "$BIN/memwatchd" -c "$ETC/memwatch.json" -s "$STATE"; }
st_collectord() { peers=""; for a in "$LAPTOP" "${UPLINK%:*}" ${SQ_ALLOWED_PEERS:-}; do peers="$peers -a $a"; done
    own "$COLUID" "$STATE/health.json"
    start1 collectord "$BIN/sandbox-run" $(who "$COLUID") -- "$BIN/collectord" -c "$ETC/collector.json" -s "$STATE" $peers -t "$BIN/"; }
st_otad()       { [ "$OTAUID" = 0 ] || { chown -R "$OTAUID:$SQG" "$MYDATA/ota" "$MYDATA/slots"; own "$OTAUID" "$STATE/ota.json"; }
    start1 otad "$BIN/sandbox-run" $(who "$OTAUID") -- "$BIN/otad" -k "$ETC/ota_vendor.pub" -i "$MYDATA/ota/inbox" -S "$MYDATA/slots" -s "$STATE"; }
# SQ_DASH_TLS=1: HTTPS and a login (make them once with: start-vehicle.sh dashauth). Without the files it does NOT start the dashboard.
st_dashd()      { DT=
    if [ "${SQ_DASH_TLS:-0}" != 0 ]; then
        if [ -s "$ETC/dash.crt" ] && [ -s "$SQ_ROOT/dash/dash.key" ] && [ -s "$ETC/dash.auth" ]; then DT="-T $ETC/dash.crt,$SQ_ROOT/dash/dash.key -A $ETC/dash.auth"
        else echo "dashboard: SQ_DASH_TLS=1 but no certificate or password: run '$0 dashauth'. The dashboard is NOT started."; return 0; fi
    fi
    start1 dashd      "$BIN/sandbox-run" -S -u 1103 -g 1103 -- "$BIN/dashd" -l "${SQ_DASH_LISTEN:-0.0.0.0:8088}" -w "$SQ_ROOT/www" -s "$STATE" $DT; }
# the dashboard's certificate (once) and its password (password on stdin; user SQ_DASH_USER, default operator)
do_dashauth() {
    [ -x "$BIN/sq-dashtool" ] || { echo "no sq-dashtool in $BIN"; return 1; }
    U=${SQ_DASH_USER:-operator}
    mkdir -p "$SQ_ROOT/dash"; chown 1103:1103 "$SQ_ROOT/dash"; chmod 700 "$SQ_ROOT/dash"
    [ -s "$ETC/dash.crt" ] || "$BIN/sq-dashtool" cert "${SQ_DASH_CN:-sentinel-qnx}" 825 "$ETC/dash.crt" "$SQ_ROOT/dash/dash.key" "${SQ_DASH_SAN:-DNS:sentinel-qnx,DNS:localhost,IP:127.0.0.1,IP:${SQ_DASH_IP:-10.0.0.2}}" || return 1
    "$BIN/sq-dashtool" hash "$U" > "$ETC/dash.auth.new" || { rm -f "$ETC/dash.auth.new"; return 1; }
    mv "$ETC/dash.auth.new" "$ETC/dash.auth"
    chown 1103:1103 "$SQ_ROOT/dash/dash.key" "$ETC/dash.auth"; chmod 600 "$SQ_ROOT/dash/dash.key"; chmod 640 "$ETC/dash.auth"; chgrp "$SQG" "$ETC/dash.auth"; chmod 644 "$ETC/dash.crt"
    echo "user '$U' set. Next: '$0 rebaseline' (the signed file list changed), then start with SQ_DASH_TLS=1 and open https://<this host>:8088/"
    echo "The certificate is self-signed: the first visit shows a warning; compare its fingerprint with: openssl x509 -in $ETC/dash.crt -noout -fingerprint -sha256"
}
# continuous telemetry (-n 0). When the backend goes away uplinkd reconnects with a new key exchange, so an AES-GCM
# nonce is never reused under the same key.
st_uplinkd()    { start1 uplinkd "$BIN/sandbox-run" -G hsm/sign-uplink -u 1101 -g "$SQG" -- "$BIN/uplinkd" -n 0 --peer "$UPLINK" --peer-kem "$ETC/backend_kem.pub" -s "$STATE"; }
SUPERVISED="hsmd logfeed pfband sentineld actd gated memwatchd collectord otad dashd uplinkd"
QUIET="uplinkd"      # a dropped backend link is normal: restarted without an alarm
# R4: restart a supervised daemon that died and say so on the incident feed (alarm). Stopped on `stop` (pid file removed first).
do_supervise() {
    while :; do
        for n in $SUPERVISED; do
            f=$(pidfile $n); [ -f "$f" ] || continue
            kill -0 "$(cat "$f")" 2>/dev/null && continue
            # give up after 3 restarts in 30 s (bad config or binary): one alarm, no restart storm
            now=$SECONDS; eval "t0=\${rt_$n:-0} c=\${rc_$n:-0}"
            [ $((now - t0)) -gt 30 ] && { t0=$now; c=0; }
            c=$((c + 1)); eval "rt_$n=$t0 rc_$n=$c"
            if [ $c -gt 3 ]; then
                rm -f "$f"; echo "supervisor: $n keeps dying, giving up" >>"$RUN/supervisor.log"
                printf '{"src":"supervisor","kind":"service_failed","sev":"critical","msg":"%s died %s times in 30 s and is left stopped","ts":"%s"}\n' "$n" "$c" "$(utc +%Y-%m-%dT%H:%M:%SZ)" >>"$STATE/incidents.jsonl"
                continue
            fi
            echo "supervisor: $n died, restarting" >>"$RUN/supervisor.log"
            "st_$n" >>"$RUN/supervisor.log" 2>&1
            case " $QUIET " in *" $n "*) continue ;; esac
            printf '{"src":"supervisor","kind":"service_restarted","sev":"high","msg":"%s died and was restarted","ts":"%s"}\n' "$n" "$(utc +%Y-%m-%dT%H:%M:%SZ)" >>"$STATE/incidents.jsonl"
        done
        sleep 1
    done
}

# Encryption at rest (QNX6 file-based encryption). The passphrase comes on stdin from the operator and is never stored.
#   printf '%s\n' "$PASS" | start-vehicle.sh unlock      then start as usual;  lock = stop, lock the domain, unmount
# What is encrypted: the HSM keys, the event state and the audit log, in a directory on a volume held in secure.img.
# QNX6 encrypts a DIRECTORY: setting a domain on a volume's root does nothing and reports nothing (seen 2026-12-13),
# so a new volume is tested (lock, try to read, unlock) before anything is put on it. File names are not encrypted.
VAULT=$SQ_ROOT/vault; ENC=$VAULT/enc; OPEN=/dev/shmem/sq.secure       # the marker lives in RAM: a reboot means locked
# stop only the loopback driver that holds our image, by pid
stop_loop() { for p in $(pidin -F "%a %A" 2>/dev/null | grep "[p]refix=sqsec" | while read -r a _; do echo "$a"; done); do kill "$p"; done; }
close_vault() { umount "$VAULT" 2>/dev/null; stop_loop; }
do_unlock() {
    [ -f "$OPEN" ] && { echo "already unlocked"; return 0; }
    for f in "$RUN"/*.pid; do [ -f "$f" ] && kill -0 "$(cat "$f")" 2>/dev/null && { echo "stop the services first"; return 1; }; done
    keyf=/dev/shmem/sq.unlock; new=0; [ -f "$SECIMG" ] || new=1
    "$BIN/hsmctl" derive-key "$SQ_ROOT/secure.salt" "$keyf" || { rm -f "$keyf"; return 1; }
    [ $new = 1 ] && dd if=/dev/zero of="$SECIMG" bs=1024k count="${SQ_SECURE_MB:-128}" 2>/dev/null
    devb-loopback loopback fd="$SECIMG",prefix=sqsec >/dev/null 2>&1 &
    waitfor /dev/sqsec0 10 || { echo "loopback device did not appear"; rm -f "$keyf"; return 1; }
    [ $new = 1 ] && { "$BIN/mkqnx6fs" -q /dev/sqsec0 || { rm -f "$keyf"; stop_loop; return 1; }; }
    mkdir -p "$VAULT"; mount -t qnx6 -o crypto=enable /dev/sqsec0 "$VAULT" || { echo "mount failed"; rm -f "$keyf"; stop_loop; return 1; }
    F="$BIN/fsencrypt -p $VAULT"; rc=0
    if [ $new = 1 ]; then
        mkdir -p "$ENC"; $F -c enable >/dev/null 2>&1; $F -c create -d 10 -t 1 -k @"$keyf" >/dev/null 2>&1; "$BIN/fsencrypt" -p "$ENC" -c set -d 10 >/dev/null 2>&1
        echo probe >"$ENC/.probe"; $F -c lock -d 10 >/dev/null 2>&1
        [ "$(cat "$ENC/.probe" 2>/dev/null)" = probe ] && rc=2                  # readable while locked: not encrypted
        $F -c unlock -d 10 -k @"$keyf" >/dev/null 2>&1
        [ "$(cat "$ENC/.probe" 2>/dev/null)" = probe ] || rc=3
        rm -f "$ENC/.probe"
    else
        $F -c unlock -d 10 -k @"$keyf" >/dev/null 2>&1; [ -d "$ENC/state" ] && cat "$ENC/.check" >/dev/null 2>&1 || rc=1
    fi
    rm -f "$keyf"
    if [ $rc != 0 ]; then
        case $rc in 1) echo "unlock failed (wrong passphrase?)" ;; *) echo "encryption did not take effect on this system (code $rc): nothing stored" ;; esac
        close_vault; [ $new = 1 ] && rm -f "$SECIMG" "$SQ_ROOT/secure.salt"; return 1
    fi
    mkdir -p "$ENC/hsm" "$ENC/state" "$ENC/audit" "$RUN"; chmod 755 "$VAULT" "$ENC"; chmod 700 "$ENC/hsm" "$ENC/audit"
    echo ok >"$ENC/.check"
    # anything written before encryption was switched on moves in; its old blocks on the disk are not wiped
    [ -n "$(ls "$SQ_ROOT/hsm" 2>/dev/null)" ] && cp -p "$SQ_ROOT/hsm/"* "$ENC/hsm/" && rm -f "$SQ_ROOT/hsm/"*
    if [ -d "$RUN/state" ] && [ ! -L "$RUN/state" ]; then cp -Rp "$RUN/state/." "$ENC/state/" 2>/dev/null; rm -rf "$RUN/state"; fi
    for f in "$RUN"/audit.jsonl*; do [ -f "$f" ] && cp -p "$f" "$ENC/audit/" && rm -f "$f"; done
    ln -sfn "$ENC/state" "$RUN/state"
    : >"$OPEN"
    echo "unlocked: keys, event state and audit log are on the encrypted volume"
}
do_lock() {
    do_stop
    [ -f "$OPEN" ] || { echo "not unlocked"; return 0; }
    "$BIN/fsencrypt" -p "$VAULT" -c lock -d 10 >/dev/null 2>&1
    close_vault; rm -f "$RUN/state" "$OPEN"; mkdir -p "$RUN/state"
    echo "locked"
}

# the pipeline services (only with SQ_PIPELINE=1)
do_modeld_config() {
    m() { printf '"%s":{"file":"%s","port":%s,"mem_mb":%s,"need_mb":%s,"ctx":%s%s}' "$1" "$2" "$3" "$4" "$5" "$6" "$7"; }
    bg=0; [ "${SQ_PAIR:-0}" != analyst ] || bg=1
    printf '{"manifest":"%s","uid":%s,"min_free_mb":%s,"idle_unload_s":%s,"min_swap_gap_s":%s,"analyst_background":%s,"models":{%s,%s,%s,%s}}\n' \
        "$MANIFEST" "$ADV_UID" "${SQ_MIN_FREE_MB:-1500}" "${SQ_IDLE_UNLOAD_S:-600}" "${SQ_SWAP_GAP_S:-300}" "$bg" \
        "$(m watcher "$WATCHER" 8080 8192 "${SQ_WATCHER_NEED:-4000}" 4096 '')" "$(m analyst "$ANALYST" 8081 9000 "${SQ_ANALYST_NEED:-6000}" "${SQ_ANALYST_CTX:-8192}" '')" \
        "$(m specialist "$SPECIALIST" 8081 9000 "${SQ_SPECIALIST_NEED:-5600}" 4096 '')" "$(m embed "$EMBED" 8082 1024 200 512 ',"embedding":true')" >"$RUN/modeld.json"
}
# SQ_BASELINE_KEEP=1 keeps the anomaly samples across restarts, for a learning period of hours or days (up to 720 samples:
# SQ_VECTOR_S seconds each, SQ_BASELINE_N of them). Off by default; rebaseline forgets them.
st_detectd() {
    keep=; case ${SQ_BASELINE_KEEP:-0} in 0) ;; *) keep="-k $STATE/anomaly.samples" ;; esac
    DETWHO=
    if [ "$DETUID" != 0 ]; then        # the shared streams are group-writable; its two snapshots are replaced by rename, so it must own them
        for f in queue notify; do touch "$STATE/$f.jsonl"; chgrp "$SQG" "$STATE/$f.jsonl"; chmod 664 "$STATE/$f.jsonl"; done
        for f in detect.json queue.json ${keep:+anomaly.samples}; do touch "$STATE/$f"; chown "$DETUID:$SQG" "$STATE/$f"; chmod 644 "$STATE/$f"; done
        DETWHO="-u $DETUID -g $SQG"
    fi
    start1 detectd "$BIN/sandbox-run" $DETWHO -- "$BIN/detectd" -s "$STATE" -t "${SQ_TEMPLATE_LEARN_S:-300}" -v "${SQ_VECTOR_S:-10}" -n "${SQ_BASELINE_N:-30}" $keep
}
st_modeld()  {
    if [ "$MODUID" != 0 ]; then      # its own user: the control pipe (the gate may write to it), the server logs and its snapshot
        rm -f "$RUN/modeld.fifo"; mkfifo "$RUN/modeld.fifo"; chown "$MODUID:$SQG" "$RUN/modeld.fifo"; chmod 620 "$RUN/modeld.fifo"
        for r in watcher analyst specialist embed; do touch "$RUN/llama-$r.log"; chown "$MODUID:$SQG" "$RUN/llama-$r.log"; chmod 644 "$RUN/llama-$r.log"; done
        own "$MODUID" "$STATE/models.json"
    fi
    start1 modeld "$BIN/sandbox-run" $(who "$MODUID") -- "$BIN/modeld" -c "$RUN/modeld.json" -b "$BIN" -s "$STATE" -r "$RUN"; }
# what the review jobs read is collected here, as root, so the advisor's user needs no wider access: copies of watched
# files that changed (text, size-capped by intcheck) and, when the operator supplies advisories, the package list.
pipeline_inputs() {
    if [ -d "$STATE/changed" ]; then
        mkdir -p "$ADVD/changed"
        for f in "$STATE/changed"/*  "$STATE/changed"/.[!.]*; do [ -f "$f" ] && [ ! -L "$f" ] && mv "$f" "$ADVD/changed/"; done
        chown -R "$ADV_UID:$ADV_UID" "$ADVD/changed"; chmod 700 "$ADVD/changed"
    fi
    adv=${SQ_ADVISORIES:-$ETC/advisories.txt}
    if [ -f "$adv" ] && { [ ! -f "$RUN/advisories.done" ] || [ "$adv" -nt "$RUN/advisories.done" ]; }; then
        { apk info -v 2>/dev/null | head -c 3000; echo "--- advisories"; head -c 3000 "$adv"; } >"$ADVD/advisories.in"
        chown "$ADV_UID:$ADV_UID" "$ADVD/advisories.in"; touch "$RUN/advisories.done"
    fi
}
st_pipeline() {
    # the outer redirect matters: without it the loop's subshell keeps the caller's output open and `start` never returns over ssh.
    # sleep in the background + wait: a shell waiting on a foreground child acts on `stop`'s signal only when the child ends.
    ( ( trap 'kill $nap 2>/dev/null; exit 0' TERM
        while :; do sleep "${SQ_PIPELINE_S:-30}" & nap=$!; wait $nap
            pipeline_inputs
            "$BIN/sandbox-run" -C 1-3 -p 5 -m 512 -S -u "$ADV_UID" -g "$ADV_UID" -- "$BIN/advisor" --pipeline --etc "$ETC" -s "$ADVD"
        done ) >>"$RUN/pipeline.log" 2>&1 &
      echo $! >"$(pidfile pipeline)" ) >/dev/null 2>&1
    echo "started pipeline (every ${SQ_PIPELINE_S:-30} s)"
}

# the specialist's background work, in its own loop so that triage never waits for it: queued specialist jobs, otherwise a
# second look at the events triage dismissed. SQ_AUDIT_S is the pause between two rounds; 0 switches it off.
st_auditor() {
    [ "${SQ_AUDIT_S:-120}" = 0 ] && return 0
    ( ( trap 'kill $nap 2>/dev/null; exit 0' TERM
        while :; do sleep "${SQ_AUDIT_S:-120}" & nap=$!; wait $nap
            "$BIN/sandbox-run" -C 1-3 -p 3 -m 512 -S -u "$ADV_UID" -g "$ADV_UID" -- "$BIN/advisor" --audit --etc "$ETC" -s "$ADVD"
        done ) >>"$RUN/auditor.log" 2>&1 &
      echo $! >"$(pidfile auditor)" ) >/dev/null 2>&1
    echo "started background check (every ${SQ_AUDIT_S:-120} s)"
}

# key and channel inventory for the dashboard (R16): which of them survive a simulated Q-day
do_inventory() {
    "$BIN/pqc-inventory" -k "$ETC/ota_vendor.pub" -s "$STATE" --json >"$STATE/.inventory.tmp" 2>>"$RUN/inventory.log" && mv "$STATE/.inventory.tmp" "$STATE/inventory.json" && chmod 644 "$STATE/inventory.json"
}

# The reference image starts qconn (anyone on the network can run commands as root), VNC with a default password and
# mDNS. A vehicle must not: stop them and load pf. SQ_KEEP_DEBUG=1 keeps the services (their ports stay closed by pf),
# SQ_DRY_PF=1 leaves pf alone (host runs).
do_harden() {
    if [ -z "$SQ_KEEP_DEBUG" ] && command -v slay >/dev/null 2>&1; then
        # qconn is an slm component (slm restarts it after a kill) and ignores SIGTERM: stop the component, then SIGKILL
        for i in /dev/slm-init /dev/slm; do [ -e "$i" ] && slmctl -n "$i" "stop qconn" >/dev/null 2>&1; done
        slay -f -s SIGKILL qconn >/dev/null 2>&1
        for p in vncserv mdnsd; do slay -f "$p" >/dev/null 2>&1; done
    fi
    if [ -z "$SQ_DRY_PF" ] && command -v pfctl >/dev/null 2>&1; then
        # pfctl exits non-zero on QNX just because /etc/pf.os is missing: check the result, not the exit code
        pfctl -D "operator=$LAPTOP" -f "${SQ_PF_CONF:-$ETC/pf.conf}" >>"$RUN/pf.log" 2>&1
        pfctl -e >>"$RUN/pf.log" 2>&1
        if pfctl -s rules 2>/dev/null | grep -q sentinel_ban && pfctl -s info 2>/dev/null | grep -q Enabled; then echo "pf: rules loaded and enabled"
        else echo "WARNING: pf is not filtering (see $RUN/pf.log): bans will not block"; fi
    fi
}

do_start() {
    case ${SQ_TYPES:-0} in 0) ;; *)
        # a policy is loaded once per boot; a second push is refused. The checksum of the one in the kernel is noted in
        # shared memory (gone at reboot): a file that has changed since then needs a reboot
        sum=$(sha256sum <"$SECPOL" | cut -d' ' -f1); was=$(cat /dev/shmem/sq_secpol.sum 2>/dev/null)
        if [ -z "$was" ] && secpolpush "$SECPOL" >"$RUN/secpol.log" 2>&1; then
            echo "$sum" >/dev/shmem/sq_secpol.sum; export SQ_SECPOL=$SECPOL; echo "security policy loaded: services start in their own types"
        elif [ "$was" = "$sum" ]; then export SQ_SECPOL=$SECPOL; echo "security policy already loaded: services start in their own types"
        else echo "WARNING: security policy not loaded (another one is, or it failed; a reboot loads the new one): services run untyped"; SQ_TYPES=0; fi ;;
    esac
    # a volume exists but is locked: starting now would write keys and records in the clear, so refuse
    if [ -f "$SECIMG" ]; then
        [ -f "$OPEN" ] || { echo "locked: run 'start-vehicle.sh unlock' first (passphrase on stdin)"; return 1; }
        export SQ_AUDIT_DIR=$ENC/audit
    fi
    umask 002
    # with the pipeline on, detectd's log templates replace pfband's simpler new-line check (one report, not two)
    [ -n "$SQ_PIPELINE" ] && export SQ_LNV_LEARN_S=2000000000
    mkdir -p "$STATE" "$SQ_ROOT/hsm" "$SQ_ROOT/baseline" "$MYDATA/ota/inbox" "$MYDATA/slots" "$ADVD"
    [ -e "$MYDATA/slots/active" ] || { mkdir -p "$MYDATA/slots/A"; ln -s A "$MYDATA/slots/active" || echo "WARNING: cannot create slots/active link"; }
    chgrp "$SQG" "$STATE" && chmod 3775 "$STATE"   # setgid + sticky: service uids cannot replace root-owned files
    for f in incidents crypto containment diag; do
        touch "$STATE/$f.jsonl"; chgrp "$SQG" "$STATE/$f.jsonl"; chmod 664 "$STATE/$f.jsonl"
    done
    chown "$ADV_UID:$ADV_UID" "$ADVD"; chmod 755 "$ADVD"
    for f in advisor.json advisor_wall.jsonl jobs.jsonl pipeline.json closed.jsonl; do ln -sf "$ADVD/$f" "$STATE/$f" || echo "WARNING: cannot link $STATE/$f"; done
    for f in incidents.jsonl diag.jsonl queue.jsonl models.json; do ln -sf "$STATE/$f" "$ADVD/$f" || echo "WARNING: cannot link $ADVD/$f"; done
    chmod 755 "$SQ_ROOT/baseline"
    do_harden
    st_hsmd
    st_logfeed
    st_pfband
    sleep 1
    st_sentineld
    st_actd
    st_gated
    st_memwatchd
    st_collectord
    st_otad
    if [ -f "$SQ_ROOT/baseline/baseline.sig" ]; then start_intcheck
    else   # never re-baseline silently: that would bless whatever is on disk now
        echo "WARNING: no signed integrity baseline; run '$0 rebaseline' after an authorised deploy"
        printf '{"src":"start-vehicle","kind":"baseline_missing","sev":"high","msg":"no signed integrity baseline; intcheck not running until an operator runs rebaseline","ts":"%s"}\n' \
            "$(utc +%Y-%m-%dT%H:%M:%SZ)" >>"$STATE/incidents.jsonl"
    fi
    st_dashd
    if [ -n "$SQ_PIPELINE" ]; then
        SQ_NO_LLM=1                              # modeld owns the model servers
        # two-model line-up: the advisor reads this flag, however it was started (pipeline loop, secctl, a test)
        rm -f "$ADVD/pair"; case ${SQ_PAIR:-0} in
            0) ;;
            analyst) echo analyst >"$ADVD/pair"; echo "two-model line-up: the watcher sorts and reviews, the analyst writes and does the background jobs" ;;
            *) : >"$ADVD/pair"; echo "two-model line-up: the watcher writes incidents, the specialist reviews" ;; esac
        do_modeld_config; st_detectd; st_modeld; st_pipeline; st_auditor
    fi
    if [ -f "$ETC/backend_kem.pub" ]; then
        st_uplinkd
    fi
    if [ -z "$SQ_NO_LLM" ] && [ -x "$BIN/llama-server" ] && [ -f "$MODEL" ] && model_ok "$MODEL"; then
        # untrusted AI: cores 1-3, 4 GB address space, no spawn, unprivileged uid, no hsm abilities
        start1 llama-server "$BIN/sandbox-run" -C 1-3 -p "${SQ_LLM_PRIO:-5}" -m "$LLM_MEM" -S -u "$ADV_UID" -- \
            "$BIN/llama-server" -m "$MODEL" -lm none -fit off -np 1 -t 3 -c 2048 --host 127.0.0.1 --port 8080
    else
        echo "llama-server not started (missing binary/model or SQ_NO_LLM): advisor uses --canned"
    fi
    ( do_supervise & echo $! >"$(pidfile supervisor)" ) >/dev/null 2>&1
    # optional second reviewer (Foundation-sec): a second llama-server on 8081, batch use only (about 5 tok/s on a laptop)
    if [ -n "$SQ_LLM2_MODEL" ] && [ -x "$BIN/llama-server" ] && [ -f "$SQ_LLM2_MODEL" ] && model_ok "$SQ_LLM2_MODEL"; then
        start1 llama2 "$BIN/sandbox-run" -C 1-3 -p "${SQ_LLM_PRIO:-5}" -m "${SQ_LLM2_MEM:-8192}" -S -u "$ADV_UID" -- \
            "$BIN/llama-server" -m "$SQ_LLM2_MODEL" -lm none -fit off -np 1 -t 3 -c 2048 --host 127.0.0.1 --port 8081
    fi
    ( sleep 8; do_inventory ) >/dev/null 2>&1 &     # after hsmd is serving and uplinkd has published its channel
    if [ "${SQ_DASH_TLS:-0}" != 0 ]; then echo "dashboard: https://<this host>:8088 (login required)"; else echo "dashboard: http://<this host>:8088"; fi
}

do_stop() {
    f=$(pidfile supervisor); [ -f "$f" ] && { kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; }
    for n in auditor pipeline modeld detectd llama2 llama-server uplinkd dashd intcheck otad collectord memwatchd gated actd sentineld pfband logfeed hsmd; do
        f=$(pidfile $n); [ -f "$f" ] || continue
        pid=$(cat "$f"); kill "$pid" 2>/dev/null && echo "stopped $n"; rm -f "$f"
        # llama-server needs seconds to free a multi-GB model: wait, or the next start collides on port 8080
        i=0; while kill -0 "$pid" 2>/dev/null && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done
    done
    # a model server that is still loading ignores SIGTERM until the load ends: make sure none survives
    if command -v slay >/dev/null 2>&1; then slay -f -s SIGKILL llama-server >/dev/null 2>&1; fi
}

do_status() {
    for n in hsmd logfeed pfband sentineld actd gated memwatchd collectord otad intcheck dashd uplinkd llama-server detectd modeld pipeline auditor; do
        f=$(pidfile $n)
        if [ -f "$f" ] && kill -0 "$(cat "$f")" 2>/dev/null; then echo "up    $n"; else echo "down  $n"; fi
    done
}

# the advisor: untrusted, uid ADV_UID, cores 1-3, 512 MB, no spawn, writes only run/advisor
adv() { "$BIN/sandbox-run" -C 1-3 -m 512 -S -u "$ADV_UID" -g "$ADV_UID" -- "$BIN/advisor" "$@" -s "$ADVD"; }

mkdir -p "$RUN"
case ${1:-start} in
    start) do_start ;; supervise) do_supervise ;; stop) do_stop ;; status) do_status ;; rebaseline) do_rebaseline ;;
    inventory) do_inventory; cat "$STATE/inventory.json" ;;
    unlock) do_unlock ;; lock) do_lock ;; dashauth) do_dashauth ;;
    advise2) adv --second-opinion ;;
    advise) # with the pipeline on, the watcher that modeld keeps on the same port answers; no answer still gives canned text
        if [ -f "$(pidfile llama-server)" ] || [ -f "$(pidfile modeld)" ]; then adv --once; else adv --canned; fi ;;
    escape) adv --attempt-escapes -K "$SQ_ROOT/hsm/vehicle.key" ;;
    *) echo "usage: $0 [start|stop|status|rebaseline|advise|advise2|inventory|unlock|lock|dashauth|escape]"; exit 2 ;;
esac
