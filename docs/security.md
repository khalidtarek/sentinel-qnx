# Security: what protects the vehicle computer, and what does not

Audited on 2026-12-13/14 and re-checked on 2026-12-21/22 on the Raspberry Pi 5 and the QEMU VM (failure and detection drills D1 to D18 pass on the
board, the services kept working with the network cable pulled and after a power cut, and an automated scan found nothing open that should be closed, section 7), against the QNX SDP 8.0 System Security Guide
checklists for [integrators](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/integrator_checklist.html)
and [developers](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/developer_checklist.html)
and common practice. **No part of the demo is left open on purpose.**

## 1. Threat model

| Attacker | What they can do | Main defence |
|---|---|---|
| Somebody on another network (Wi-Fi, internet) | connect to any open port | firewall refuses everything inbound that a rule does not allow; ssh by key only off the cable |
| Somebody on the vehicle bus | send any frame | allow-list detector with freshness, timing and interlocks; ban on `pf` |
| Text planted in a message, log or file | try to instruct a model | input guard, schema and evidence checks, gate, sandbox |
| A hijacked model or a compromised service | act with that service's rights | unprivileged users, no spawn, no HSM ability, no outbound connections, gate catalog |
| Somebody who records traffic today | decrypt it with a future quantum computer | hybrid key exchange and signatures |
| Somebody who altered files | persist across boots | signed file-integrity baseline |
| Somebody holding the board | read storage, use the console | encrypted volume for keys and records; see residual risks |

## 2. Network surface

| Port | Who may reach it | Why it is open |
|---|---|---|
| 22 ssh | anyone who can reach the board, rate limited | administration. **Keys only**, except on the direct cable, where passwords are also accepted (a deliberate choice, for easier access). `root` is key-only everywhere |
| 8088 dashboard | the operator address only | read-only view, optionally over HTTPS with a login ([user-manual.md](user-manual.md) section 7) |
| 30509 UDP, SOME/IP | the cable segment | the vehicle bus; like CAN it has no authentication, so the detector judges every frame |
| 68 UDP | DHCP replies | address assignment |
| anything else, all inbound IPv6 | nobody | |

The models' user may open no connection off the vehicle. Model servers listen on loopback only.

## 3. Controls, by layer

| Layer | Control | Checked by |
|---|---|---|
| Network | default-deny `pf`, operator address passed from `SQ_LAPTOP`, bans lifted after expiry | D17, D16, E2a, E2c |
| Login | ssh by key only off the cable, `root` by key everywhere, forwarding for `root` only; failed logins banned; a new source and odd hours reported | E5, D13, image checks |
| Processes | a QNX security type per vehicle service (below); an unprivileged user for every service (the models, dashboard, telemetry, detectors, vault, gate, firewall daemon, memory watchdog, collector, updater, integrity checker, model manager); no spawn; memory caps; per-key HSM abilities | `target-check`, E6, rehearsal 2b |
| Local requests | only the models' group and root may talk to the gate; the admin socket is root only | D18 |
| Actions | one gate: catalog, protected targets, tiers, dry run, approval, freeze, signed audit chain | E13e to E13k, D9 |
| Models | pinned file hashes, input guard, answers checked against schema and evidence | E13a, E13c, D4 |
| Files | signed baseline of programs, configuration, startup scripts, shell profiles, keys | E12, D5, D11, D12 |
| Dashboard | optional HTTPS (TLS 1.3, hybrid post-quantum key exchange) and a password; refuses to start without its files | `dash_tls_test.sh` (14 checks) |
| Data | hybrid post-quantum updates and telemetry; keys in the software HSM; encrypted volume | E8 to E11, `enc_test.sh` |
| Binaries | position independent, full RELRO, immediate binding, non-executable stack, stack canaries, fortified functions; kernel address randomisation on (`procnto -mr`) | `ntoaarch64-readelf`, `pidin` |

## 4. QNX checklist, item by item

**For integrators**

| Item | State |
|---|---|
| security policies control process privileges | yes, on the Pi, from the moment the vehicle starts (section 5) |
| one security policy type per service | yes: fourteen types, one per service and helper (`original/config/secpol.policy`) |
| one user and group per service | yes since 12-21: every vehicle service has its own user (11xx) and the shared group 1100; two small root helpers remain (`actd`, `logfeed`) |
| no default or shared passwords for remote access | off the cable ssh takes keys only; on the cable passwords work, so **the image's account passwords must be changed by the owner** |
| secure boot | not available on this board in this build |
| ASLR left on | yes (`-mr`) |
| restrictive umask | yes (0022) |
| POSIX permissions limit access | yes for our files; **the boot partition is world-writable** (image, see residual risks) |
| no unneeded setuid programs | ours: none. The image ships `su`, `sudo`, `passwd`, `ping`, `traceroute` setuid |
| secure mounts (`nosuid`, trusted) | not set on the data partitions |
| no union filesystems | none used |
| remove default access to `/proc` | partly (`-d 022 -u 066` from the image) |
| no `qconn` in production | stopped when the vehicle starts and its port blocked; present in the image until then |
| enable `pathtrust` | not on this image (tried on a separate one) |

**For developers**

| Item | State |
|---|---|
| manage privileges with the security policy library | yes: the policy grants each type its abilities; `sandbox-run` still drops user, spawn and memory rights |
| `secpol_transition_type()` after start-up | yes: `sandbox-run -T <type>` moves a service into its type before the program starts |
| stack canaries, RELRO, compiler defences, fortified functions | yes |
| random numbers from the system service | cryptography uses OpenSSL's generator; no libc `rand` in our code |
| length and permission checks in resource managers | yes (`hsmd`, unit tested) |
| `secpol_resmgr_attach()` | not called by name; `allow_attach` in the policy lets only the vault's type serve `/dev/hsm` (checked by `target-check`) |

## 5. The security policy

Loaded by `start-vehicle.sh` before the first service (`secpolpush`, once per boot). The rules were recorded on the board
with `secpolgenerate`, then reviewed by hand; the file says what each block is for.

- **Each service has its own type** and holds only the abilities listed for it. A service in the wrong type, or not
  running, fails `target-check`.
- **The key vault:** each key ability (`hsm/sign-uplink` and the others) belongs to one type, whatever user the program
  runs as. Only the vault's type may serve `/dev/hsm`.
- **Users and signals:** a service that starts a program as another user may switch to exactly that user and send it the
  stop signals.
- **The monitors** may read other processes: the telemetry collector any of them (an unknown program may run as any user),
  the memory watchdog and the model manager the model servers'.
- **After the policy loads, little can be attached or mounted:** by a program outside any type only the temperature
  driver's two devices (it has to be restartable) and the encrypted volume's, its test's and the full-disk drill's
  volumes. Anything else (a new driver, a USB stick) is refused until the next boot.
- **Programs outside any type** (the shell, the operator's tools, the model servers and advisor when started without the
  pipeline) are in QNX's `default` type. It may open the vault's channel; the vault still checks the ability on every
  request. The models' user was usually refused at `open("/dev/hsm")` itself; in one boot of 12-14 the open passed and
  the vault refused the request. Either way nothing was signed.
- **Model servers in the pipeline** inherit the model manager's type.

- **Every service has its own user** (table in [architecture.md](architecture.md) section 4), and its type may let it become exactly that
  user and the shared service group 1100 (`setuid:`, `setgid:`). The shared group lets the services append to the shared event
  logs; every service replaces only its own snapshot files, which the start script creates for it (the state folder is sticky).
  The ban pipe from `sentineld` to `pfband` and the model manager's wake pipe belong to that group, so any member could write
  to them; `pfband`'s allow list still protects the ECU and the operator, and a wake request only loads a model.
- **Abilities of an unprivileged service** only count when they are in the same policy statement as `nonroot`. Found on the board:
  with them in separate statements `pfctl` and the model servers were refused although the same command worked untyped as that
  user. `config/secpol.policy` therefore has one statement per type for its abilities.
- **The three root-only responses** are not in the gate's type: `actd` has its own (`sq_actd_t`: `signal:15`, `iofunc/chown`, no
  network, no key), and `logfeed` has one with nothing at all.

What it does not cover: nothing is in force before the vehicle starts, or if the policy fails to load (the services then
start untyped and `start-vehicle.sh` says so); `SQ_TYPES=0` turns it off; the `default` type is not reduced.

## 6. Residual risks

- **The stock accounts** of QNX's image have known default passwords (changed on the project's board on 2026-12-21; images built from this repository still carry the defaults until the owner changes them, and so does an SD card written from them). Over Wi-Fi ssh refuses passwords; **anyone plugged
  into the cable, at the console or with a local account can use them** until the owner changes them. `qnxuser` can use
  `sudo` with its password.
- **The boot partition is FAT**, without file permissions. The image layer makes it read-only about three minutes after
  boot; during those minutes a local account could alter what runs as root at the next boot.
- **The serial console** on the header pins gives a login to whoever holds the board.
- **Before the vehicle starts** the image's debug agent and VNC server run; the firewall that closes them is loaded at
  start (and at boot once the image layer does it).
- **The dashboard has no login or encryption by default** (the existing tests and rehearsals use plain HTTP). `SQ_DASH_TLS=1` turns on HTTPS (TLS 1.3, the hybrid post-quantum key exchange `X25519MLKEM768` negotiated) and a password (salted PBKDF2-SHA256, a session cookie after the first request); without its certificate and password file the dashboard refuses to start. Tested with `curl` on the host and on the board (14 checks) and in Windows Edge (`dash_browser_check.js`: login, certificate warning accepted, page and live data shown). The certificate is self-signed.
- **Root, what is left (2026-12-22):** no vehicle service runs as root any more. Two small programs of ours do ([architecture.md](architecture.md) section 4): `actd` (about 150 lines; the gate's three root-only responses, asked through a pipe that only the gate's user can write, each request checked again, every one recorded in the signed audit chain) and `logfeed` (QNX's own `slog2info -w`, in a type with no abilities, feeding `pfband`). The start script, the supervisor and the `sandbox-run` launchers are root as well. A flaw in `pfband`, `gated`, `hsmd` or any other daemon now gives an attacker that service's own user and its type's few abilities, not root.
- **What the users share:** the service group 1100. Its members write the shared event logs and may write the ban pipe and the model manager's wake pipe (a wake request only loads a model); `intcheck` reads root's `authorized_keys` and shell start files through it (the files hold public keys and start-up commands, and root's home folder is only made traversable, not listable). The dashboard's private key is kept apart (`/mydata/sentinel/dash/`, mode 700) and is therefore not watched by `intcheck`.
- **The software HSM** is not tamper resistant.
- No secure boot, no timing-isolation proof, no external penetration test.

CPU separation: the detector is pinned to core 0 at priority 40, and the boot image installed on the Pi on 12-14 has a
CPU cluster for cores 1 to 3, so the models can no longer run on the detector's core. No timing-isolation proof.

## 7. Scan and fuzz test (2026-12-21, repeated 2026-12-22)

`original/workflows/pi_scan.py` against the running vehicle from the laptop: only ports 22 and 8088 accept TCP, no UDP
service answers a probe, 30,000 malformed and random bus frames and a set of oversized, malformed and traversal web
requests stopped nothing (no restart, every service up, well-formed frames still judged afterwards). It also found a real
weakness: ten connections that sent nothing kept the single-threaded dashboard unavailable for 20 s; it now lets a silent
connection go after 300 ms (3 s for the same test).
It was repeated on 12-22 and 12-24 on the code where every service has its own user: 8 of 8. This is a repeatable check by us, not a test by outsiders.
