# Raspberry Pi 5 images

What the images hold and how they are built. Start-to-finish steps and versions: [environment.md](environment.md). Why each choice was made: [decisions.md](decisions.md). When it does not work: [troubleshooting.md](troubleshooting.md). Earlier bring-up variants (diagnostic, LED and minimal images) were removed.

## One kernel image, one firmware set

Every image is QNX's quickstart card image with these replaced or added on the boot partition. The `/usr` and `/data` partitions are QNX's, unmodified.

| Item | Source |
|---|---|
| `qnx_sdp.ifs` | rebuilt by `make-latest-ifs.sh` from QNX's own build file with the installed SDP and BSP 738 (kernel 2026/10/30) |
| device trees and `overlays/` | raspberrypi/firmware, pinned commit, `get-firmware.sh` |
| `config.txt` | QNX's, changed by `boot-config.sh` (load address `0x80000`, `force_turbo`, UARTs, PCIe x1 Gen 3) |
| `sentinel/` | boot layer (`layer.sh`), `wifi.sh`, `update.sh`, `sdcard.sh`, `format-nvme.sh`, drivers from the SDP and BSP, `payload.tar` (the Sentinel software, no private keys) |
| `onboot`, `console.sh` | QNX's boot hook: header-pin log and password login, then the layer |
| `network` | hostname `sentinel-pi`, DHCP |

Taken from QNX's image into the rebuilt kernel image because the SDP's copies do not fit: `msix-rp1` (server mode), `pci_hw-bcm2712-rpi5.so`, and `libcrypto.so.3` (the userland uses OpenSSL 3.6; the SDP's `libcrypto.so.3` is 3.0 and broke `openssl` and Wi-Fi).

## Builders (`qnx-reuse/pi-image/`)

| Command | Result |
|---|---|
| `get-firmware.sh` | the firmware set in `~/qnx_tmp/nvme/fw/new` |
| `make-full-sd-image.sh [out]` | SD card image, `~/qnx_tmp/sentinel-full-rpi5.img` (12.5 GB) |
| `make-nvme-image.sh [out]` | SSD image: the same, with the kernel image built to run the NVMe drive |
| `write-nvme.sh root@<pi> <img> --erase-ssd` | writes the SSD from a Pi booted from SD and copies that Pi's `/usr` and `/data`. **Erases the SSD** |
| `make-latest-ifs.sh ssd|sd [out]` | the kernel image alone |

Rebuild the software first (`original/workflows/build-qnx.sh aarch64le`). Switches: `SQ_CONSOLE=0` (no header console), `SQ_DEBUG_SHELL=1` (**root shell without a password** on the header pins), `SQ_PAYLOAD=0`, `SQ_RP1_UART=0`, `SQ_PCIE=0`, `SQ_KADDR`.

## The verified state, and keeping images equal to it

QNX's image has September's packages. An image must hold what was verified on the board instead:

| Step | Command |
|---|---|
| after verifying a new state on the Pi, record it | `qnx-reuse/pi-image/capture-packages.sh root@<pi>`: writes `verified-packages.txt` (commit it) and fetches the changed packages to `~/qnx_tmp/userland` |
| build images | the builders put those packages on the card (`sentinel/apk/`); the first boot installs them without a network. Reboot once afterwards |
| compare a running Pi with the record | `qnx-reuse/pi-image/check-state.sh root@<pi>`: packages, kernel, openssl, boot files |

`qnx-reuse/pi-image/images-stale.sh` says whether the built images are behind the latest commit, and which files changed: run it after committing, and rebuild at the next checkpoint if it says STALE.

The builders refuse to build from uncommitted sources (`SQ_ALLOW_DIRTY=1`), from a firmware set other than the pinned one, or without an intact package set (`SQ_PACKAGES=0` for QNX's packages). They rebuild the Sentinel binaries themselves and write what went in to `sentinel/manifest.txt`. Passwords and SSH host keys are never copied from a Pi: `/usr` holds them, so images start with QNX's defaults.

## After flashing

First boot installs the package set (some minutes; `/data/var/sentinel-update.log`), then reboot once. Set up Wi-Fi with `sh /boot/sentinel/wifi.sh` (it asks whether to use only 5 GHz: on a router that shares one name between the bands the board otherwise picks 2.4 GHz and loses most packets, [troubleshooting.md](troubleshooting.md)) and do the first-boot checklist below. `sh /boot/sentinel/update.sh` moves to newer packages from QNX when wanted; record the state again afterwards.

### First-boot checklist

The stock accounts of QNX's image have known default passwords. Do this on the serial or header-pin console before the Pi joins any shared network:

1. `passwd root`, `passwd qnxuser`, and `passwd user1` to `passwd user6` (the header-pin login asks for these).
2. `grep -E "ssh:|pf:" /data/var/sentinel-layer.log` shows `key login only` and `rules loaded and enabled`.
3. From the laptop, `ssh -o PubkeyAuthentication=no root@10.0.0.2` is refused with `Permission denied`.
4. `/boot` is read-only about 3 minutes after boot (`touch /boot/x` fails). Before changing a boot file on a running Pi: `mount -uw /boot`. A card mounted on `/sdcard` stays writable by every account and, being first in the boot order, boots next time: take it out on the vehicle.
5. An SD card from the earlier recovery image still has the default passwords and a console without login: keep it off networks or rewrite it.

ssh takes keys only and forwards ports for root only. `pf` is loaded at boot from the installed `etc/pf.conf`; what it lets in is decided in [original/config/pf.conf](../original/config/pf.conf). The layer also removes QNX's password-less sudo rule for `qnxuser` (group `abuild`). The ssh, `pf`, sudo and read-only `/boot` steps were checked on the Pi on 2026-12-14.

## Partitions on the SSD

| Partition | Mount | Size |
|---|---|---|
| 1, FAT | `/boot` | 800 MB |
| 2, QNX6 (178) | `/usr` | 10 GB |
| 3, QNX6 (179) | `/data` | 32000 MiB (QNX rewrites the table if it differs) |
| 4, QNX6 (177) | `/mydata` | the rest |
