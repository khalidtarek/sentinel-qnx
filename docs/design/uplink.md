# Design: telemetry uplink and HNDL demo (`uplinkd`, `uplink-recv`, `qday-sim decrypt`)

Requirements: UPL-1 … UPL-5. Status: Implemented and verified on QEMU and the Pi.

## Wire format (TCP, vehicle → laptop :7443)
```
HELLO := "SQU1" | u8 mode ('H' hybrid | 'L' legacy) | u8 fp_len | fp (vehicle sig-key fingerprint, 16 hex)
         | u16be ct_len | kem_ct (sq_hybrid_encaps output) | nonce_prefix[4]
         | u16be sig_len | sig (hybrid, hsmd key "vehicle", over  "sentinel-qnx uplink v1\0" ‖ kem_ct ‖ nonce_prefix)
FRAME := u32be len | u64be seq | AES-256-GCM(key, nonce = nonce_prefix ‖ seq, aad = seq bytes, json) ‖ tag
         (len = 8 + ciphertext + 16)
```
* Key = HKDF output of `sq_hybrid_encaps` against the backend's KEM public key (`backend_kem.pub`, X25519 + ML-KEM-768). `--legacy` encapsulates with X25519 only (mode `L`). That is the only difference between the two runs, which is exactly the point of the comparison.
* The HELLO signature comes from hsmd (`hsm_sign(HSM_KEY_VEHICLE)`, ability `hsm/sign-uplink`). `-K vehicle.key` signs locally instead (host tests only).
* Telemetry JSON per frame: `{"vin","seq","ts","speed_kmh","gps":[lat,lon],"driver_id"}`, synthetic route; `speed_kmh` taken from `sentinel.json` when present. Every `-p` seconds (default 1), `-n` frames (default 30, 0 = forever).

## Core `uplink/uplink_core.[ch]` (unit-tested)
`up_hello_build/parse`, `up_sig_message`, `up_frame_seal/open`, `up_nonce`. Uses `sq_crypto` only.

## `uplinkd` (vehicle)
```
uplinkd --peer 10.0.0.10:7443 --peer-kem backend_kem.pub [--legacy] [-K vehicle.key] [-n 30] [-p 1] [-s state]
```
Writes `crypto.json`: merges its channel (`uplink` or `uplink (legacy run)`) into the existing channels list: `{name, mode, kem, sig, aead, frames, last_handshake}` (UPL-5).

## `uplink-recv` (laptop)
```
uplink-recv -k backend_kem.key [-l 0.0.0.0:7443] [-r capture.bin] [-V vehicle.pub]
```
Accepts one connection at a time; prints `mode`, verifies the HELLO signature if `-V` is given, decapsulates, prints each decrypted frame. Appends **every raw byte received** to the capture file (UPL-3): this is the "harvest now" recording.

## `qday-sim decrypt` (laptop)
```
qday-sim decrypt --x25519-key backend_kem.key capture.bin
```
Loads only the X25519 half of the backend key (`sq_load_classical_only`, what a quantum computer would recover from the public key). Parses HELLO; `sq_qday_decaps`:
* legacy capture → key recovered → prints every frame's plaintext (green) (E8).
* hybrid capture → `-2` → prints `ML-KEM-768 half not recoverable` and a hex dump of the first frame (E9).

## `qday-sim forge` (laptop): see `ota.md`.
