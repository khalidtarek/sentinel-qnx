# qnx-reuse/: QNX utilities and existing QNX projects, used or adapted

## Existing QNX projects, adapted

| Project | Where | What we changed |
|---|---|---|
| QNX 8.0 quickstart image for Raspberry Pi 5, and the Pi 5 BSP | `pi-image/` | a layer on the boot partition (root SSH by key only, direct-cable address, NVMe driver and `/mydata`, current kernel image and firmware, package set pinned). Details: [docs/pi-image.md](../docs/pi-image.md) |
| QNX 8.0 quickstart image for QEMU | `vm/` | image left unchanged; a copy-on-write overlay. `make-kernel.sh` rebuilds its boot image with the SDP's newer kernel and the image's own libcrypto; `upgrade.sh` and `packages.lock` bring its packages to the verified level; `check-state.sh` compares |
| qnx-ports OpenSSL | `openssl/` | its QNX build targets (`50-qnx.conf`, unchanged, Apache-2.0) applied to the newer official OpenSSL release named in `VERSION`; static `libcrypto` and `libssl` (the dashboard's TLS) |
| QNX security policy tools | `secpol/` | `sentinel.secpol` is the first, minimal policy (four types, one attach rule; it showed that a policy can be loaded). The policy in use is `original/config/secpol.policy`: fourteen types, one per service, with their abilities; the switch into a type (`sandbox-run -T`) works ([docs/security.md](../docs/security.md) section 5) |

## QNX utilities and mechanisms used as they are

| Utility or mechanism | Used by | For |
|---|---|---|
| resource manager framework | `hsmd` | `/dev/hsm` |
| custom abilities (`procmgr_ability_*`) | `sandbox-run`, `hsmd` | one ability per key; spawn and fork denied to the models |
| priorities, `ThreadCtl`, `setrlimit` | `sentineld`, `sandbox-run` | detector first, memory caps |
| io-sock `pf`, `pfctl` | `pfband`, `original/config/pf.conf` | firewall and bans |
| `slog2`, `slog2info` | every daemon, `pfband`, `detectd` | system log, failed and successful logins |
| OpenSSH `sshd` | `pfband` | its log lines are the login detector's input |
| QNX6 encryption (`fsencrypt`, `mkqnx6fs`, `devb-loopback`) | `start-vehicle.sh`, `hsmctl derive-key` | encrypted volume for keys, state and audit log |
| `netstat`, `/proc` | `collectord` | listeners, connections, processes |
| `rpi_thermal`, `fan-rpi5` (`/dev/thermal`) | `collectord`, `modeld` | temperature; load reduced when hot |
| `slm` | `start-vehicle.sh` | stops the unauthenticated `qconn` debug agent of the reference image |
| `mkifs`, `dumpifs`, `mkqnx6fs`, `apk` | `pi-image/`, `vm/` | building and updating images |

QNX also provides tools we chose not to use (`ham`, Trusted Disk, PKCS#11, `vsomeip`); why is in
[docs/provenance.md](../docs/provenance.md) section 6.
