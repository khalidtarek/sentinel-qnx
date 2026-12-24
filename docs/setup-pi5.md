# Raspberry Pi 5 environment, from parts to a running vehicle

Prerequisites and builds: [reproduce.md](reproduce.md). Bring-up problems and their causes: [troubleshooting.md](troubleshooting.md).

## 1. Parts

| Part | Used here | Needed? |
|---|---|---|
| Raspberry Pi 5 | 16 GB | yes; less memory will not hold the watcher and the analyst together |
| Power supply | official 27 W (5 V 5 A) | yes; a weaker one showed up as `max-current 3000` |
| Active cooler | fan fitted | yes for model work |
| microSD card | 32 GB | yes, 16 GB at least |
| SD card reader | | to write the card |
| Ethernet cable | direct, Pi to laptop | yes; no router or internet needed |
| NVMe SSD on an M.2 HAT | Freenove M.2 HAT | optional: models and data; much faster than the card |
| USB serial adapter, 3.3 V | on header pins 8/10 | optional, but the fastest way to see why a board does not boot |

The laptop is the operator, the telemetry backend, the ECU simulator and the attacker. A separate second computer is optional (section 5).

## 2. Once per board: the bootloader

Boot Raspberry Pi OS once and update the EEPROM (`sudo rpi-eeprom-update -a`, then reboot). This was done on the board before QNX. Do not change the boot order.

## 3. Build the card image

The whole path, with versions and a checklist for a new machine, is in [environment.md](environment.md).

```bash
cd ~/qnx800/images/rpi5 && ./unpack_rpi5_image.sh          # delivered by the quickstart.rpi5 package -> rpi5/rpi5.img
cd ~/qnx_demo && source ~/qnx800/qnxsdp-env.sh
original/workflows/env-report.sh                                      # says what is missing and how to get it
original/workflows/build-qnx.sh aarch64le                             # the software the image carries
qnx-reuse/pi-image/make-full-sd-image.sh                     # -> ~/qnx_tmp/sentinel-full-rpi5.img (12.5 GB)
```

The image is QNX's reference image with its partitions unchanged, plus a layer on the boot partition: root SSH by the key `keys/pi_ed25519` (created on first run), the address `10.0.0.2/24`, the NVMe driver, the Sentinel software (without private keys, installed when none is there), the debug agent and VNC server stopped ([image-details.md](image-details.md)).

Write it with Raspberry Pi Imager: "Use custom", choose the file, **no OS customisation**. From Windows the file is under `\\wsl$\<distro>\home\<you>\qnx_tmp\`; copy it to a Windows folder first.

`SQ_CONSOLE=0` leaves out the diagnostic console log. **Do not use `SQ_DEBUG_SHELL=1` on a board that will be shown or connected: it adds a root shell without a password on the header pins.**

## 4. Laptop network

On the Ethernet adapter set `10.0.0.10`, mask `255.255.255.0`, no gateway (PowerShell as administrator):

```powershell
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.0.0.10 -PrefixLength 24
```

Put the card in the Pi, connect the cable, power on. The first boot takes a few minutes. Then, from the repository root:

```bash
ssh -i keys/pi_ed25519 root@10.0.0.2 'uname -a; pidin info | head -3'
```

Change the default passwords of `root` and `qnxuser` (`passwd`, `passwd qnxuser`) before the board is shown anywhere.

## 5. Second device and attacker addresses

The default rules allow the ECU from `10.0.0.20` and the diagnostic gateway from `10.0.0.21`; the attacker uses `10.0.0.66`. WSL hides its own addresses behind `10.0.0.10`, which is protected and never banned. Choose one:

- **Windows aliases** (what the scripts expect), PowerShell as administrator: `original\workflows\windows\demo-net.ps1` (add), `-Remove` to take them away. The simulators then run with Windows Python, which needs no packages.
- **A second computer** on a small switch with address `10.0.0.66`, running `original/sim/attacker.py`.

The Pi cannot open connections into WSL. For telemetry the scripts use a reverse tunnel (`ssh -R`), shown in [scenarios.md](scenarios.md).

## 6. Storage: the SSD

**Boot from the SSD (what the project runs; the card is then only for file exchange).** Needs the BSP package and the firmware set. **It erases the SSD.** With the Pi booted from the card:

```bash
qnx-reuse/pi-image/get-firmware.sh
qnx-reuse/pi-image/make-nvme-image.sh
qnx-reuse/pi-image/write-nvme.sh root@10.0.0.2 ~/qnx_tmp/nvme/sentinel-nvme.img --erase-ssd -i keys/pi_ed25519
```

When it says `done`, power off, take the card out, power on. The card boots first whenever it is inserted, so keep it as the way back. To copy files by card on a running Pi: `ksh /boot/sentinel/sdcard.sh`, and `... eject` before pulling it (not yet tried with a card). Details and recovery: [troubleshooting.md, section 8](troubleshooting.md).

**Data only (the card boots).** Also **erases the SSD**:

```bash
ssh -i keys/pi_ed25519 root@10.0.0.2 'ksh /boot/sentinel/format-nvme.sh'
ssh -i keys/pi_ed25519 root@10.0.0.2 'df -k /mydata'        # /dev/nvme0t179 mounted
```

Without an SSD, deploy links `/mydata` to `/data` on the card. It works; model loading is slow, and the link is lost at reboot.

## 7. Deploy, models, start

One command does all of it and runs every check (about two hours with benchmarks):

```bash
original/workflows/get-models.sh pipeline
original/workflows/pi_bringup.sh
```

Or step by step:

```bash
source ~/qnx800/qnxsdp-env.sh
O="-i $PWD/keys/pi_ed25519"
original/workflows/deploy.sh aarch64le root@10.0.0.2 $O                # also sets the clock: the board has none
original/workflows/pi_bringup.sh models                               # copies to /mydata/models and checks the hashes
S=/mydata/sentinel
ssh $O root@10.0.0.2 $S/scripts/start-vehicle.sh start
ssh $O root@10.0.0.2 $S/scripts/start-vehicle.sh rebaseline   # sign the file baseline after every deploy
ssh $O root@10.0.0.2 $S/scripts/target-check.sh
```

Dashboard: <http://10.0.0.2:8088>. ssh over the cable takes a key or a password; from any other network a key only ([security.md](security.md)). Services do not start by themselves after a reboot.

With a model: add `SQ_LLM_MODEL=/mydata/models/gemma-4-E2B_q4_0-it.gguf SQ_LLM_MEM=8192` to `start`. With the event pipeline: `SQ_PIPELINE=1` (Gemma E2B and E4B, both loaded; `SQ_PAIR` selects the other line-ups).

With encryption at rest, unlock **before the first start** so no key is ever written in the clear:

```bash
printf '%s\n' "$PASSPHRASE" | ssh $O root@10.0.0.2 $S/scripts/start-vehicle.sh unlock
```

## 8. Stop, reset, safety

| To | Do |
|---|---|
| stop the vehicle | `start-vehicle.sh stop` (or `lock` with encryption) |
| shut down | stop first, then `shutdown` on the board, then remove power |
| start over | write the card again; `/mydata` keeps its data until reformatted |

Keep the fan connected. Read the temperature with `cat /dev/thermal`; the system eases off the model at 80 °C.
