# The images

Build steps, hardware notes and the comparison with QNX's reference image: [pi-image.md](pi-image.md). This page says which images exist, what is in each, and what is ours.

## 1. What runs where

| Image | Base | What we add | Has run |
|---|---|---|---|
| QEMU x86_64 | QNX 8.0 quickstart image for QEMU, unchanged on disk; a copy-on-write overlay keeps changes | boot image rebuilt with the SDP's newer kernel (`vm/make-kernel.sh`); packages upgraded in the overlay; `deploy.sh` copies our software after boot | yes, all VM tests |
| Pi 5 SD card and SSD | QNX 8.0 quickstart image for Raspberry Pi 5 | one kernel image (2026/10/30), pinned firmware, the verified package set, our boot layer and software | booted from the SSD with our software: target checks, end-to-end and encryption tests passed |

The QNX images, drivers and tools are QNX's and are not in this repository.

## 2. The Pi 5 images

What each partition holds, the builders, and how an image is kept equal to the verified board: [pi-image.md](pi-image.md). Model files are not in any image; copy them to `/mydata/models`.

## 3. Differences from a production image

| Reference image behaviour | What we do | Still open |
|---|---|---|
| starts `qconn` (debug agent without authentication) and a VNC server with a default password | `start-vehicle.sh` stops them and `pf` blocks their ports | they are exposed between boot and start |
| no CPU cluster defined | our boot image defines one (`make-latest-ifs.sh`), so the models stay off the detector's core | on the reference boot image itself it is priority only |
| `pathtrust` off, no security policy | `start-vehicle.sh` loads our policy, one security type per service ([security.md](security.md)) | the policy is in force only once the vehicle has started; `pathtrust` is off |
| no real-time clock driver on the Pi | the clock must be set after boot | timestamps are wrong until then |
