# ERASES /dev/nvme0. Run once as root on the Pi:  ksh /boot/sentinel/format-nvme.sh
export PCI_CAP_MODULE_DIR=/proc/boot
[ -e /dev/hd0t177 ] && { echo "this system boots from the SSD: refusing"; exit 1; }
[ -e /dev/nvme0 ] || { echo "no /dev/nvme0"; exit 1; }
mount -e /dev/nvme0
[ -e /dev/nvme0t12 ] && { echo "the SSD is a boot disk (it has a FAT partition): refusing. To erase it anyway: fdisk /dev/nvme0 delete -a"; exit 1; }
fdisk /dev/nvme0 delete -a 2>/dev/null
fdisk /dev/nvme0 add -t 179
mount -e /dev/nvme0
waitfor /dev/nvme0t179 10 || exit 1
mkqnx6fs -q /dev/nvme0t179
mount -t qnx6 -o sync=optional /dev/nvme0t179 /mydata && df -h /mydata
