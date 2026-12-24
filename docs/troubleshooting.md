# Raspberry Pi 5 troubleshooting

Board: Pi 5, 16 GB, BCM2712 D0, bootloader 2026/12/02, QNX SDP 8.0. Setup: [environment.md](environment.md). Why the images are built this way: [decisions.md](decisions.md). Lessons: [findings.md](findings.md).

## 1. Get the serial log before guessing

| Where | Wiring (3.3 V, 115200 8N1) | Shows |
|---|---|---|
| **TP35** under the board, or the 3-pin connector between the HDMI ports | adapter RX to TP35, GND to pin 6 | everything: firmware, QNX startup, kernel, boot scripts, `login:` |
| **Header pins** 8 (Pi TX), 10 (Pi RX), 6 (GND) | adapter RX/TX/GND | firmware messages, then our console and a password login once `/usr` is mounted. Not QNX's startup or kernel messages |

Save captures in `rpi5_logs/` (ignored by git: they hold the board serial number). Without a network, `original/workflows/windows/serial-run.ps1` runs commands in a shell already logged in on a serial port.

## 2. Find the last step that worked

| Step | Expected | If it is missing |
|---|---|---|
| 1 | `RPi: BOOTSYS release ...` | power, wire or terminal settings |
| 2 | `Boot mode: NVME` (no card) or `SD`, then `Read config.txt` | card seating; an SSD that was never written has no FAT partition (section 5) |
| 3 | `Loading 'qnx_sdp.ifs' to 0x00000000 offset 0x80000` | the offset must be `0x80000` (`kernel_address`) |
| 4 | QNX startup lines | wrong offset or a damaged kernel image |
| 5 | `---> Mounting file systems`, `Running onboot script` | disk driver or partitions |
| 6 | `login:` | a later component; the last `--->` line names it |
| 7 | `ping 10.0.0.2` from the laptop | section 4 |
| 8 | `cat /data/var/sentinel-layer.log`, `cat /boot/console.log` | our layer, not the boot |

The SD card boots first whenever it is inserted: it is the way back from a broken SSD boot.

## 3. Symptoms, causes, fixes

| Symptom | Cause | Fix |
|---|---|---|
| Black screen, no network, firmware loads files | `kernel_address` other than `0x80000` (QNX's image ships `0x8000000`) | `boot-config.sh` sets it |
| `unknown symbol: ... referenced from libssl.so.3`; `openssl` or `wpa_supplicant` do not run | the kernel image's `/proc/boot/libcrypto.so.3` is older than the userland's `libssl` | build the kernel image with `make-latest-ifs.sh` (takes QNX's copy). If an update moved OpenSSL on: `SQ_LIBCRYPTO=<the Pi's /usr/lib/libcrypto.so.3>` |
| Wi-Fi: `Failed to set country`, `Failed to add interface bcm0` | the driver rejects a `country=` line | leave it out (`wifi.sh` does) |
| Driver `cannot execute` although it is in the image | BSP `install` files without execute permission | `make-latest-ifs.sh` sets it |
| `/usr` or `/data` on the SSD is small, "No space left on device" | the image's filesystems are smaller than their partitions and `chkqnx6fs -x` did not grow them | `write-nvme.sh` formats and copies them |
| Cores at 1500 MHz | no `force_turbo` | `force_turbo=1` (needs the fan) |
| `max-current 3000` with a 5 A supply | seen once, cause unknown | unplug 10 s; it limits USB current |
| After a deploy, `start-vehicle.sh` warns "security policy not loaded" and `hsmd`, the gate and telemetry stay down | a policy loads once per boot, and the deployed one differs from the loaded one | reboot, then start |
| Wrong date after power-on | no clock battery | the boot layer sets it from a time server; on a direct cable `deploy.sh` does |

### Messages that are harmless

`autoboot.txt`, `pieeprom.upd`, `armstub8-2712.bin` not found (**do not create them**: each changes how the board boots), `Failed to get FDT PSCI`, `ERRATA_SB_TR NOT APPLIED`, `slog2_api: cannot connect` early in boot, `iousb0: IOUSB rw connect failed`, `sd_map_dma: DMA_ALLOC failed` (Wi-Fi), `couldn't find display hdmi` (no monitor), `snd-swmix-pro.so` not found, `/dev/sensor/camera*` errors (no camera), `dhd_send_ioctl ... Not Associated` (Wi-Fi not set up). Zero values that are correct: `Customer key hash 000...` (no secure-boot key; leave it), `rtc 00000000` and `arm_local_timer 00000000` (power-on), `MBR ... type: 0x00` (unused slot).

## 4. Network

| Way | Pi | Check |
|---|---|---|
| Direct cable | `10.0.0.2`; laptop `10.0.0.10/24`, no gateway | ping fails with the link up: a VPN may route `10.0.0.2` elsewhere (`Find-NetRoute -RemoteIPAddress 10.0.0.2`) |
| Router | DHCP lease | see below |
| Wi-Fi | `sh /boot/sentinel/wifi.sh` on the Pi (WPA2, hidden networks work; password hashed in `/data`; it asks whether to use only 5 GHz, answer yes when the router shares one name between 2.4 and 5 GHz, see below) | `slog2info \| grep licant` |

**Link up, no address from the router** (`status: active`, only `10.0.0.2` and `169.254`): find out what the port leads to.

```sh
ifconfig cgem0 alias 192.168.1.250 netmask 255.255.255.0    # a free address in the router's range
ping -c 3 192.168.1.1; arp -an                             # "(incomplete)": the router is not on this wire
tcpdump -lnei cgem0 -c 40                                  # a home network is busy; a single talker is not one
```

Seen 2026-12-13: the cable was in a second router with no uplink.

**Wi-Fi: associated, has an address, but ping and ssh fail or crawl** (seen and fixed 2026-12-21). Two separate causes:

1. **The Pi could not even ping the router** (70 to 98 % loss). The router shares one name (the home network's) between 2.4 GHz and
   5 GHz, and the board joined the 2.4 GHz one (channel 4, -65 dBm; the 5 GHz one, channel 36, was -66 dBm, so the signal
   rule saw no difference). Firewall excluded: `tcpdump -n -i bcm0 icmp` shows every request leave and the replies missing,
   before `pf`; the firmware also logs `dhd_os_check_hang: Did FW hang?`. Bouncing the interface did not help.
   **Fix: keep the board on 5 GHz.** `freq_list=5180 5200 5220 5240 5745 5765 5785 5805 5825` in the network block of
   `/data/var/etc/settings/wpa_supplicant.conf` (the setup script now asks: `sh /boot/sentinel/wifi.sh`, or
   `SQ_WIFI_5GHZ=1`), then `sh /boot/sentinel/wifi.sh up`. Result: 0 of 700 pings lost, 1 to 4 ms, internet reachable. (From 12-22 the saved configuration has two blocks, 5 GHz only with priority 2 and any band with priority 1: when the router's 5 GHz network is not visible to the board, for example after the router changed channel, it falls back to 2.4 GHz instead of staying without a network.)
   To look at the radio without `wpa_cli`, talk to the control socket (`/var/run/wpa_supplicant/bcm0`) with a few lines of
   Python: `SCAN` (a plain scan: a scan limited to some channels is refused), then `SCAN_RESULTS`.
2. **The laptop could not reach the Pi over Wi-Fi although both were fine** (afternoon of 2026-12-21). With the Pi and the laptop on
   the same 5 GHz radio (same access point) the laptop's ARP request reached the Pi and was answered, but nothing unicast from the
   laptop arrived (no ping, no TCP SYN; Windows kept asking ARP again); with the Pi on 2.4 GHz and the laptop on 5 GHz a ping and one
   TCP handshake did arrive. That points to **client isolation on the router** between stations of the same radio. A few hours
   later ssh with the key from WSL worked five times out of five (nothing was changed on the Pi; the router's setting was
   probably changed, not confirmed). If it returns: turn "AP isolation" / "client isolation" / "wireless isolation" off in the
   router, or use the cable (`10.0.0.2`), which is not affected.
   By design `pf` drops pings from the LAN to the Pi (ICMP is let in only from 10.0.0.0/24); ssh (port 22) is allowed from anywhere.

## Heat and the fan

**This board's fan has two wires** (5 V and ground): it runs at full speed whenever the Pi has power, and there is no speed control and no speed reading. QNX's `fan-rpi5` and `rpi_thermal` still run and set the PWM pin of the `FAN` socket by temperature, for a four-wire fan such as the official Active Cooler. **That path is NOT TESTED**: no four-wire fan has been connected.

| With a four-wire fan in the `FAN` socket (not tested) | |
|---|---|
| speed asked for | `cat /dev/fan` (0 to 255), `cat /dev/thermal_ext` |
| override for a moment | `echo 255 > /dev/fan` (`rpi_thermal` sets it again within seconds) |
| measured speed | RP1 PWM1 register `0x1f0009c03c`, the device tree's `rpm-offset`: `qnx-reuse/pi-image/sqreg.c`. Read 0 here, as expected with a two-wire fan |

Temperature: `cat /dev/thermal`. Under continuous model generation the board reached 80 C in about 5 minutes with this fan in its first position ([findings.md](findings.md)). After the developer moved the fan (2026-12-13), a 30 minute soak peaked at 67 C, so check the fan's position first when the board runs hot. **Decision (owner, 2026-12-13): the processor stays at its maximum speed** (`force_turbo=1`, 2400 MHz); do not lower it to manage heat. A larger cooler is the way to get more headroom.

## 5. NVMe SSD

```sh
qnx-reuse/pi-image/make-nvme-image.sh
qnx-reuse/pi-image/write-nvme.sh root@10.0.0.2 ~/qnx_tmp/nvme/sentinel-nvme.img --erase-ssd -i keys/pi_ed25519   # ERASES THE SSD
```

Remove the card **only after** it prints `done`. A Pi whose SSD was never written loops SD, NVMe, USB with `Unable to read partition as FAT`; nothing is damaged. Do not change the bootloader order.

| Check on the Pi | Expected |
|---|---|
| `mount` | `hd0t12` `/boot`, `hd0t178` `/usr`, `hd0t179` `/data`, `hd0t177` `/mydata` |
| `slog2info \| grep -i nvme` | PCIe 8.0 GT/s, 1 lane |
| `ksh /boot/sentinel/sdcard.sh` (`... eject`) | a card inserted now, on `/sdcard` (not yet tried with a card) |

`format-nvme.sh` sets the SSD up as data only, for a Pi that boots from the card (**erases it**).

## 6. Before a run

No `console.shell` on the boot partition, default `root` and `qnxuser` passwords changed, `qconn` and VNC stopped.

## Lessons

Serial first. "The file is in the image" is not "the file can run": run `ldd` over every program after changing the kernel image. Verify your own checks (an empty checksum matches an empty checksum). Keep a known-good card. Change one thing per boot. Say so before rebooting a board someone else is using.
