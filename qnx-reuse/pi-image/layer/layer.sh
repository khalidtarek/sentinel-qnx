# Sentinel-QNX layer, runs once per boot in the background (ran on the Pi 5 from 2026-12-13; the ssh and pf hardening
# was checked there on 2026-12-14).
# 1. ssh by key only, pf loaded  2. 10.0.0.2 alias on cgem0  3. NVMe SSD on /mydata  4. install the Sentinel software if absent.
export PATH=$PATH:/usr/bin:/usr/sbin:/sbin:/bin:/proc/boot
n=0; while [ ! -e /usr/etc/build.date ] || [ ! -d /data/var ]; do sleep 2; n=$((n+1)); [ $n -gt 90 ] && exit 1; done
LOG=/data/var/sentinel-layer.log
S=/boot/sentinel
boot_state() {
  if (: > /boot/.rw-test) 2> /dev/null; then rm -f /boot/.rw-test; echo "boot: WARNING: /boot is still writable by every account"
  else echo "boot: /boot is read-only"; fi
}
{
echo "== layer start"
# 1. ssh: keys only from anywhere but the direct cable; on the cable (10.0.0.0/24 to 10.0.0.2) passwords work too, for
#    easier access (a deliberate choice). root is key-only everywhere, forwarding is for root only. A 00- drop-in wins
#    because sshd uses the first value it reads. The stock accounts keep known passwords until the owner changes them.
H=/data/home/root
mkdir -p $H/.ssh
if [ -f $S/authorized_keys ]; then
  cat $S/authorized_keys > $H/.ssh/authorized_keys
  chmod 700 $H/.ssh; chmod 600 $H/.ssh/authorized_keys; chown -R 0:0 $H/.ssh
fi
C=/usr/etc/ssh/sshd_config.d/00-sentinel.conf
ssh_full() {
  printf '%s\n' "PermitRootLogin prohibit-password" "PasswordAuthentication no" "KbdInteractiveAuthentication no" \
    "AllowTcpForwarding no" "AllowAgentForwarding no" "X11Forwarding no" \
    "Match Address 10.0.0.0/24 LocalAddress 10.0.0.2" "    PasswordAuthentication yes" \
    "Match User root" "    AllowTcpForwarding yes" > $C
}
SSHD=$(command -v sshd)
ssh_full
if $SSHD -t > /dev/null 2>&1; then
  echo "ssh: keys only, passwords accepted on the direct cable only"
else
  # refused: find out whether the settings are at fault, or sshd cannot be checked yet (no host keys on a first boot)
  echo "PermitRootLogin prohibit-password" > $C
  if $SSHD -t > /dev/null 2>&1; then
    echo "ssh: WARNING: sshd refuses the hardened settings; PASSWORD LOGIN IS STILL ON"
  else
    ssh_full
    echo "ssh: settings written; sshd could not check them yet"
  fi
fi
# sshd may not be running yet at this point; it reads the drop-in when it starts
if [ -f /var/run/sshd.pid ]; then kill -HUP $(cat /var/run/sshd.pid) 2>/dev/null; else
  for p in $(pidin -f an | sed -n 's|^ *\([0-9][0-9]*\)  *\([^ ]*/\)\{0,1\}sshd *$|\1|p'); do kill -HUP $p; done; fi
# the reference image starts qconn (unauthenticated root agent) and VNC with a default password: stop them unless
# /boot/sentinel/keep-debug exists (start-vehicle.sh does the same). In the background, so that pf below is not held up.
if [ ! -e $S/keep-debug ]; then (
  sleep 20   # let the system start them first
  for i in /dev/slm-init /dev/slm; do [ -e $i ] && slmctl -n $i "stop qconn"; done   # slm restarts a killed qconn
  slay -f -s SIGKILL qconn
  slay -f vncserv
  echo "debug services stopped (qconn, vncserv)"
) &
fi
# 2. fixed address next to DHCP, for the direct laptop cable (10.0.0.10)
n=0; while ! ifconfig cgem0 > /dev/null 2>&1; do sleep 1; n=$((n+1)); [ $n -gt 60 ] && break; done
ifconfig cgem0 alias 10.0.0.2 netmask 255.255.255.0 && echo "net: cgem0 alias 10.0.0.2/24"
# 3. NVMe SSD on /mydata. Two cases, and only ONE driver may ever touch the SSD:
#  - booted from the SSD: QNX's own driver already runs it as hd0; its data partition for us is type 177.
#  - booted from the SD card: start a driver as nvme0. A bootable SSD (has a FAT partition, t12) keeps its t178/t179 untouched.
if [ -e /dev/hd0t177 ]; then
  mount -t qnx6 -o sync=optional /dev/hd0t177 /mydata && echo "nvme: booted from SSD, /mydata on hd0t177"
  # The SD card is only for copying files now: its own driver, never "hd". sdcard.sh also serves a card inserted later.
  if [ -f $S/sdcard.sh ]; then ksh $S/sdcard.sh; fi
else
  # devb-nvme and mkqnx6fs come from the SDP and are not in the image
  for b in devb-nvme mkqnx6fs; do
    [ -e /usr/bin/$b ] || { cp $S/bin/$b /usr/bin/$b && chmod 755 /usr/bin/$b; }
  done
  export PCI_CAP_MODULE_DIR=/proc/boot
  # without an SSD these two print driver errors; our own line says it instead (details stay in slog2info)
  devb-nvme disk name=nvme > /dev/null 2>&1
  waitfor /dev/nvme0 10 > /dev/null 2>&1
  if [ ! -e /dev/nvme0 ]; then
    echo "nvme: no SSD found"
  else
    mount -e /dev/nvme0
    if [ -e /dev/nvme0t177 ]; then
      mount -t qnx6 -o sync=optional /dev/nvme0t177 /mydata && echo "nvme: /mydata on nvme0t177 (booted from SD)"
    elif [ -e /dev/nvme0t179 ] && [ ! -e /dev/nvme0t12 ]; then
      mount -t qnx6 -o sync=optional /dev/nvme0t179 /mydata && echo "nvme: /mydata mounted"
    else
      echo "nvme: no data partition yet; run: ksh /boot/sentinel/format-nvme.sh   (erases the SSD)"
    fi
  fi
fi
D=/data/sentinel; mount | grep -q ' on /mydata ' && D=/mydata/sentinel
# 4. The Sentinel software the image carries (no private keys). Installed once, never over an existing deployment:
#    deploy.sh stays the way to update a running Pi.
if [ -f $S/payload.tar ]; then
  if [ ! -e $D/bin/hsmd ]; then
    # the clock is not set yet at this point, so tar would warn "in the future" for every file: keep its other messages
    mkdir -p $D && { err=$(tar -xpf $S/payload.tar -C $D 2>&1); rc=$?; echo "$err" | grep -v "in the future"; [ $rc = 0 ]; } \
      && chmod 755 $D && echo "sentinel: installed in $D"
    [ $D = /mydata/sentinel ] && mkdir -p /mydata/ota/inbox /mydata/models
  fi
fi
# The firewall of the installed software, from boot on and not only once start-vehicle.sh runs (which loads the same
# file). What it lets in is decided in that file alone (original/config/pf.conf).
if [ -f $D/etc/pf.conf ]; then
  pfctl -f $D/etc/pf.conf > /data/var/sentinel-pf.log 2>&1
  pfctl -e >> /data/var/sentinel-pf.log 2>&1
  # pfctl exits non-zero just because /etc/pf.os is missing: look at the result
  if pfctl -s rules 2> /dev/null | grep -q sentinel_ban && pfctl -s info 2> /dev/null | grep -q Enabled; then
    echo "pf: rules loaded and enabled"
  else
    echo "pf: WARNING: not filtering, see /data/var/sentinel-pf.log"
  fi
fi
# 5. The Pi has no clock battery: set the time once a time server answers (in the background: Wi-Fi takes a while)
t=$(sed -n 's/^TIME_SERVERS=\([^: ]*\).*/\1/p' /data/var/etc/settings/network 2>/dev/null)
( n=0; while [ $n -lt 30 ]; do ntpdate -u ${t:-pool.ntp.org} > /dev/null 2>&1 && break; n=$((n + 1)); sleep 10; done ) &
# 6. Packages: the verified set carried on the card, installed once per set (QNX's image has older ones). No network.
if [ -f $S/apk/SHA256SUMS ]; then
  want=$(sha256sum < $S/apk/SHA256SUMS | cut -c1-16)
  if [ "$(cat /data/var/sq-packages 2>/dev/null)" != "$want" ]; then
    echo "packages: installing the set on this card (some minutes) ..."
    if sh $S/update.sh offline > /data/var/sentinel-update.log 2>&1; then
      echo $want > /data/var/sq-packages; echo "packages: installed; reboot once so that running services use them"
    else
      echo "packages: FAILED, see /data/var/sentinel-update.log"
    fi
  fi
fi
# 7. QNX's image lets qnxuser become root without a password (group abuild). Nothing here needs that. After step 6,
#    which would put the file back.
A=/usr/etc/sudoers.d/01-abuild
if [ -f $A ] && grep -q NOPASSWD $A; then echo "# removed by the Sentinel layer" > $A && echo "sudo: password-less rule for abuild removed"; fi
# 8. /boot is FAT: every account can write it, and this script runs from there as root at the next boot. Read-only closes
#    that. console.sh still logs there for some minutes and does it itself; without console.sh it is done here.
#    To change a boot file on a running Pi: mount -uw /boot
[ -f /boot/console.sh ] || [ -e /boot/sentinel/keep-debug ] || { mount -ur /boot; boot_state; }
echo "== layer done"
} >> $LOG 2>&1
