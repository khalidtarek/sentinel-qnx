#!/bin/sh
# Bring a Pi's packages up to date. The images carry QNX's 2026-09-02 userland.
#   sh /boot/sentinel/update.sh offline   the verified set carried on this card (no network; the boot layer runs it once)
#   sh /boot/sentinel/update.sh           the newest packages from QNX's repositories (needs internet: wifi.sh or a router)
S=/boot/sentinel
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
# the image's offline package copy is a snapshot of the old release
sed -i "\|^file:///data/share/packages|d" /etc/apk/repositories
rm -rf /data/share/packages /data/var/data
if [ "${1:-}" = offline ]; then
  [ -f $S/apk/aarch64/APKINDEX.tar.gz ] || { echo "no packages on this card (the image was built without a captured set)"; exit 1; }
  (cd $S/apk && sha256sum -c SHA256SUMS > /dev/null) || { echo "the packages on the card are damaged"; exit 1; }
  set -- --no-network --repositories-file /dev/null --repository $S/apk --allow-untrusted
else
  ping -c 1 -t 8 8.8.8.8 > /dev/null 2>&1 || { echo "no internet: run sh /boot/sentinel/wifi.sh first"; exit 1; }
  ntpdate -u pool.ntp.org > /dev/null 2>&1       # a clock in 1970 fails every certificate check
  set --
  apk update || exit 1
fi
apk upgrade "$@" || exit 1
# QNX's image build overwrote these two tools with older copies (openssl 3.0 over the 3.6 package, gawk 3.1 over 5.3): put
# the packages' own files back. Its other replacements (file, patch, bc, strings as toybox links, the loader) are deliberate.
apk fix "$@" openssl gawk || exit 1
# owned by no package and needs a library that is no longer shipped
for f in /usr/bin/bsdtar /system/bin/bsdtar; do [ -f $f ] && ldd $f 2>&1 | grep -q FATAL && rm -f $f; done
sync
echo "programs that do not load (should be none):"
for f in /system/bin/* /system/sbin/* /usr/bin/* /usr/sbin/*; do
  [ -f "$f" ] && head -c 4 "$f" | grep -q ELF || continue
  ldd "$f" 2>&1 | grep -q FATAL && echo "  $f"
done 2>/dev/null
openssl version 2>&1 | grep -q '^OpenSSL' || echo "openssl no longer loads: the update moved OpenSSL on; rebuild the kernel image with SQ_LIBCRYPTO (docs/troubleshooting.md)"
echo "update done"
