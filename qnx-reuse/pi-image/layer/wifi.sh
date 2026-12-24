#!/bin/sh
# Join a Wi-Fi network from the Pi's own console:   sh /boot/sentinel/wifi.sh
#                 start the saved network again:      sh /boot/sentinel/wifi.sh up      (QNX does this at boot)
# You type the password here; it is stored hashed in /data (not on the boot partition) and never shown.
# No country setting: the driver rejects it and wpa_supplicant then quits (seen on the Pi 5).
C=/data/var/etc/settings/wpa_supplicant.conf
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
if [ "${1:-}" != up ]; then
printf 'Wi-Fi name (SSID): '; read -r SSID
printf 'Password (not shown): '; stty -echo; read -r PASS; stty echo; echo
# a router that shares one name between 2.4 and 5 GHz: the board picks the 2.4 GHz one (nearly the same signal level), and
# the Pi's 2.4 GHz link lost 70 to 98 % of its packets (2026-12-21); SQ_WIFI_5GHZ=1 or answering y prefers 5 GHz and falls back to any band
if [ -z "${SQ_WIFI_5GHZ:-}" ]; then printf 'Only use 5 GHz (needs a 5 GHz network of this name) [y/N]: '; read -r B5; case $B5 in y|Y) SQ_WIFI_5GHZ=1 ;; *) SQ_WIFI_5GHZ=0 ;; esac; fi
FREQ=; [ "$SQ_WIFI_5GHZ" = 1 ] && FREQ='    freq_list=5180 5200 5220 5240 5745 5765 5785 5805 5825
'
[ -n "$SSID" ] && [ ${#PASS} -ge 8 ] || { echo "need a name and a password of at least 8 characters"; exit 1; }
case $SSID in *'"'*) echo 'a name containing a quote is not supported'; exit 1 ;; esac
PSK=$(printf '%s' "$PASS" | python3 -c 'import sys,hashlib
print(hashlib.pbkdf2_hmac("sha1", sys.stdin.buffer.read(), sys.argv[1].encode(), 4096, 32).hex())' "$SSID" 2>/dev/null)
[ ${#PSK} = 64 ] || PSK="\"$PASS\""
unset PASS
[ -f $C.orig ] || cp -p $C $C.orig
umask 027
{ printf 'ctrl_interface=/var/run/wpa_supplicant\neapol_version=1\nap_scan=1\nfast_reauth=1\n'
  if [ -n "$FREQ" ]; then   # 5 GHz preferred (priority 2); the same network on any band as a fallback (priority 1), e.g. after the router changed channel
    printf 'network={\n    ssid="%s"\n    scan_ssid=1\n    priority=2\n    key_mgmt=WPA-PSK\n%s    psk=%s\n}\n' "$SSID" "$FREQ" "$PSK"
    printf 'network={\n    ssid="%s"\n    scan_ssid=1\n    priority=1\n    key_mgmt=WPA-PSK\n    psk=%s\n}\n' "$SSID" "$PSK"
  else
    printf 'network={\n    ssid="%s"\n    scan_ssid=1\n    key_mgmt=WPA-PSK\n    psk=%s\n}\n' "$SSID" "$PSK"
  fi
} > $C.new && mv $C.new $C && chmod 640 $C
# at boot a newer /boot/wpa_supplicant.conf replaces this file, and the Pi's clock may read 1970 here: date it ahead
touch -d 2035-01-01T00:00:00 $C
fi
slay -f wpa_supplicant-2.11 > /dev/null 2>&1; sleep 1
ifconfig bcm0 up
nohup wpa_supplicant-2.11 -Dqwdi -t -Z100 -i bcm0 -c $C \
  > /data/var/tmp/wpa.log 2>&1 < /dev/null &
echo "connecting (up to 80 seconds) ..."
n=0; a=
while [ $n -lt 40 ]; do
  a=$(ifconfig bcm0 | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | grep -v '^169\.254' | head -1)
  [ -n "$a" ] && break
  sleep 2; n=$((n + 1))
done
if [ -n "$a" ]; then
  echo "connected: address $a"
  ping -c 2 -t 8 8.8.8.8 > /dev/null 2>&1 && echo "internet: reachable" || echo "internet: no reply from 8.8.8.8"
else
  echo "no address. Wrong name or password, or the router offers WPA3 only. Details:"
  ifconfig bcm0 | grep status; slog2info | grep licant | grep -iE 'fail|reject|associat|CTRL-EVENT' | tail -12
fi
