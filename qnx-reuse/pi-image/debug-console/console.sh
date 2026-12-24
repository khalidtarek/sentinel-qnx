# Sentinel-QNX debug console (ran on the Pi 5, 2026-12-13: a shell on each of the three UARTs).
# Started from /boot/onboot by mount_fs.sh, so it runs before /usr and /data are mounted: only /proc/boot tools exist at first.
# It does three things, so a boot that never answers on the network still tells us something:
#   1. writes /boot/console.log on the FAT card (read it on the laptop after the test),
#   2. starts the RP1 header UARTs and prints a marker + status on each,
#   3. offers a password login on pins 8/10; with /boot/console.shell, a shell without password on all three (debugging only).
# Header pins (3.3 V, GND = pin 6, 9 or 14). Pi TX goes to the adapter RX:
#   UART0: GPIO14 = pin 8 (TX), GPIO15 = pin 10 (RX)    /dev/ser1   alt function a4 from memory of Linux 'pinctrl'; base address
#          0x1f00030000 is the one the Pi bootloader release notes give for earlycon. Seen working 2026-12-13
#   UART2: GPIO4  = pin 7 (TX), GPIO5  = pin 29 (RX)    /dev/ser2   from the QNX BSP uart2_console.sh
#   UART4: GPIO12 = pin 32 (TX), GPIO13 = pin 33 (RX)   /dev/ser4   from the QNX BSP uart4_console.sh
export PATH=/proc/boot:/system/bin:$PATH
# "sync" lives on the system partition: a no-op until /usr is mounted (the disk driver flushes by itself after a few seconds)
flush() { sync 2>/dev/null; }
L=/boot/console.log
say() { echo "$*" >> $L; for p in 1 2 4; do [ -e /dev/ser$p ] && echo "$*" > /dev/ser$p; done; [ -e /dev/ser10 ] && echo "$*" > /dev/ser10; flush; }
[ -f $L ] && cat $L > /boot/console.old   # keep the previous boot's log
echo "== Sentinel console.sh reached" > $L
# RP1 interrupts: msix-rp1 table index 25 = UART0, 43 = UART2, 45 = UART4 (read from the reference msix-rp1 binary). The server
# (msix-rp1 --mode=server) is started by SLM at the same time as mount_fs.sh, so retry until it is up.
n=0; while [ $n -lt 60 ]; do msix-rp1 --mode=config 25,43,45 >> $L 2>&1 && break; n=$((n+1)); sleep 1; done
echo "msix-rp1 config tries: $n" >> $L
gpio-rp1 set 14 a4 pn; gpio-rp1 set 15 a4 pu
gpio-rp1 set 4 a2 pn;  gpio-rp1 set 5 a2 pu
gpio-rp1 set 12 a2 pn; gpio-rp1 set 13 a2 pu
devc-serpl011-rpi5 -b115200 -c50000000 -e -F -u1 0x1f00030000,0xb9 >> /dev/shmem/serpl.log 2>&1 &
devc-serpl011-rpi5 -b115200 -c50000000 -e -F -u2 0x1f00038000,0xcb >> /dev/shmem/serpl.log 2>&1 &
devc-serpl011-rpi5 -b115200 -c50000000 -e -F -u4 0x1f00040000,0xcd >> /dev/shmem/serpl.log 2>&1 &
for p in 1 2 4; do waitfor /dev/ser$p 10; done
cat /dev/shmem/serpl.log >> $L 2> /dev/null
say "== Sentinel onboot reached: QNX booted this far (uart0/2/4 header ports = ser1/2/4 and debug port)"
if [ -e /boot/console.shell ]; then
  for p in 1 2 4; do [ -e /dev/ser$p ] && on -t /dev/ser$p /bin/sh & done
else
  # a password login on pins 8 (Pi TX) and 10 (Pi RX), restarted after a logout. Not QNX's tty-login.sh: its "login" is the
  # shell's builtin, which replaces the script, so nothing came back. /usr is not mounted yet: wait for login.
  ( n=0; while [ ! -x /system/bin/login ] && [ $n -lt 150 ]; do sleep 2; n=$((n+1)); done
    [ -x /system/bin/login ] || exit 1
    echo 'while :; do /system/bin/login; sleep 3; done' > /dev/shmem/login-ser1.sh
    on -t /dev/ser1 /bin/sh /dev/shmem/login-ser1.sh ) &
fi
# status snapshots while the rest of boot (expandfs, layer, NVMe) runs. Appended to the log, so a hang shows where it stopped.
snap() {
  { echo "== status after $1 s"; echo "-- network"; ifconfig cgem0 | grep -E "inet |status|media"; netstat -rn -f inet | grep default
    echo "-- dhcp messages"; slog2info 2>&1 | grep -i dhcpcd | tail -10; ifconfig -a; echo "-- netstat"; netstat -rn; echo "-- layer log"; tail -30 /data/var/sentinel-layer.log
    echo "-- slog2info"; slog2info 2>&1 | tail -40; echo "-- pidin ar"; pidin ar; echo "-- mounts"; mount; } > /dev/shmem/st.txt 2>&1
  cat /dev/shmem/st.txt >> $L
  for p in 1 2 4; do [ -e /dev/ser$p ] && head -c 3000 /dev/shmem/st.txt > /dev/ser$p; done
  flush
}
sleep 40;  snap 40
sleep 140; snap 180
echo "== console.sh done" >> $L
flush
# /boot is FAT, writable by every account, and root runs scripts from it at boot: read-only from here (mount -uw /boot undoes it)
if [ ! -e /boot/sentinel/keep-debug ]; then
  mount -ur /boot
  if (: > /boot/.rw-test) 2> /dev/null; then rm -f /boot/.rw-test; say "boot: WARNING: /boot is still writable by every account"; fi
fi
