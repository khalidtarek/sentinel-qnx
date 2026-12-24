#!/bin/ksh
# Pi booted from the SSD: the SD card is only for copying files. Its driver exits when no card is present, so run this after
# inserting one.    ksh /boot/sentinel/sdcard.sh            mounts its boot partition on /sdcard
#                   ksh /boot/sentinel/sdcard.sh eject      writes out and unmounts, then the card can be taken out
S=/boot/sentinel
[ -e /dev/hd0t177 ] || { echo "not booted from the SSD: the card is the system disk (/boot)"; exit 1; }
if [ "${1:-}" = eject ]; then
  sync; umount /sdcard && echo "sdcard: unmounted, safe to remove"; exit
fi
if [ ! -e /dev/sd0 ]; then
  [ -e /usr/bin/devb-sdcard ] || { cp $S/bin/devb-sdmmc-bcm2712 /usr/bin/devb-sdcard && chmod 755 /usr/bin/devb-sdcard; } || exit 1
  devb-sdcard sdio addr=0x1000fff000,irq=305 disk name=sd > /dev/null 2>&1
  waitfor /dev/sd0 5 > /dev/null 2>&1
fi
[ -e /dev/sd0 ] || { echo "sdcard: none inserted"; exit 1; }
mount -e /dev/sd0
waitfor /dev/sd0t12 5 > /dev/null 2>&1
[ -e /dev/sd0t12 ] || { echo "sdcard: no FAT partition found"; exit 1; }
mount -t dos /dev/sd0t12 /sdcard && echo "sdcard: mounted on /sdcard"
