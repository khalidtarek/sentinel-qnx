# The environment, and how to mirror it

`original/workflows/env-report.sh` lists what a machine has and, for each missing item, how to get it. `original/workflows/env-report.sh root@10.0.0.2 -i keys/pi_ed25519` adds what the board runs. Anyone copying the setup compares against this page.

## Versions in use (2026-12-14)

| Part | Version | Where it comes from |
|---|---|---|
| Host | Windows 11, WSL2 Ubuntu 26.04, CMake 4.2, Python 3.14, QEMU 10.2, mtools 4.0.49 | `apt` ([reproduce.md](reproduce.md)) |
| QNX SDP | 8.0, QCC 12.2.0; Software Center listed no updates | QNX Software Center, Linux |
| Pi 5 BSP | `raspberrypi_bcm2712_rpi5` 0.5.0.00738 (202610301506L) | QSC, then `make` in `~/bsp-rpi5` |
| Pi 5 reference image | `qnx_sdp8.0_rpi5_quickstart_20260902` (kernel 2026/06/05) | QSC `quickstart.rpi5` |
| **Pi 5 running** | **kernel 2026/10/30**, device trees and overlays from raspberrypi/firmware `12eeaa128658`, all QNX packages current (`apk upgrade`, 81 packages on 2026-12-13) | `make-latest-ifs.sh`, `get-firmware.sh`, `update.sh` |
| Pi 5 bootloader (EEPROM) | 2026/12/02 | Raspberry Pi OS, `rpi-eeprom-update` |
| **QEMU VM** | **kernel 2026/10/30** (boot image rebuilt by `qnx-reuse/vm/make-kernel.sh`), packages per `qnx-reuse/vm/packages.lock` | QSC `quickstart.qemu` of 2026-09-02, then `upgrade.sh` |
| OpenSSL | 3.5.10, static, official sources at `938b2b4` with the qnx-ports QNX targets | `qnx-reuse/openssl/build-qnx-openssl-wsl.sh` |
| llama.cpp | commit `2fff9e6` | `ports/llama.cpp/build.sh` |

**The VM and the board run the same kernel level**, but not every package version (QNX's x86_64 repository is behind on some). A pass on QEMU is still not a pass on the board: repeat on the Pi before claiming it.

## From a new machine to a Pi that boots from its SSD

Parts and cabling: [setup-pi5.md](setup-pi5.md). Source, host build and QNX builds: [reproduce.md](reproduce.md), sections 2 and 3. Then:

```bash
cd ~/qnx800/images/rpi5 && ./unpack_rpi5_image.sh     # QNX's reference card image
cd ~/qnx_demo
source ~/qnx800/qnxsdp-env.sh; unset NAME    # WSL exports NAME, which breaks QNX makefiles
original/workflows/env-report.sh                        # fix every MISSING line first
original/workflows/build-qnx.sh aarch64le               # the software the images carry
qnx-reuse/pi-image/get-firmware.sh             # the pinned device trees and overlays
# the verified package set: from a verified Pi (qnx-reuse/pi-image/capture-packages.sh root@<pi>), or SQ_PACKAGES=0
qnx-reuse/pi-image/make-full-sd-image.sh       # ~/qnx_tmp/sentinel-full-rpi5.img  -> flash to a 16 GB or larger card
```

1. Flash the card (Raspberry Pi Imager, "Use custom", **no OS customisation**), put it in the Pi, connect the cable, power on. SSH: `ssh -i keys/pi_ed25519 root@10.0.0.2`.
2. Build the SSD image and write it from that running Pi. **This erases the SSD.**
   ```bash
   qnx-reuse/pi-image/make-nvme-image.sh
   qnx-reuse/pi-image/write-nvme.sh root@10.0.0.2 ~/qnx_tmp/nvme/sentinel-nvme.img --erase-ssd -i keys/pi_ed25519
   ```
3. When it prints `done`: power off, **take the SD card out**, power on. The serial console says `Boot mode: NVME`.
4. Check: `original/workflows/env-report.sh root@10.0.0.2 -i keys/pi_ed25519` shows the 2026/10/30 kernel and four SSD partitions.
5. The first boot installs the package set carried by the image; reboot once, then `qnx-reuse/pi-image/check-state.sh root@10.0.0.2 -i keys/pi_ed25519` compares the Pi with the record.
6. Change the passwords (`passwd`, `passwd qnxuser`) **before the Pi joins a shared network**: images carry QNX's defaults.

If a step fails: [troubleshooting.md](troubleshooting.md). The card boots first whenever it is inserted, so it is the way back.

Not yet tried from a clean machine as written: these commands were run on the development laptop, some of the SSD steps by hand.

## Network

| Where the cable goes | Pi's address | Laptop |
|---|---|---|
| Straight to the laptop | `10.0.0.2` | `10.0.0.10/24` on the Ethernet port |
| A router | the router's DHCP lease (the Pi also keeps `10.0.0.2`, not reachable through the router) | same network |

On another network, give the scripts the Pi's address and start the vehicle with `SQ_LAPTOP=<laptop address>`, or `pfband` may ban the laptop after failed logins.
