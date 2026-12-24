# Design: hybrid OTA (`otad`, `ota-pack`, `ota-sign`, `qday-sim forge`)

Requirements: OTA-1 … OTA-5. Status: Implemented and verified on QEMU and the Pi.

## Container format
The first specification proposed `.sqpkg` = tar of `manifest.json` + `payload.tar`. Parsing tar in C on QNX, or spawning `tar` with untrusted paths, adds risk for no benefit. **We use a tiny own container instead**, built by a stdlib Python packer. Same idea, same signature scheme, simpler and safer parser.

```
.sqpkg  := "SQPK1\n" | u32be manifest_len | manifest.json | u32be nfiles | file*
file    := u16be path_len | path | u32be mode | u32be size | data[size]
.sig    := hybrid signature (SQS1: Ed25519 ‖ ML-DSA-65) over
           M = "sentinel-qnx ota v1\0" ‖ SHA-256(entire .sqpkg)
manifest = {"name","version","created","files":N,"payload_sha256": SHA-256 of everything after the manifest}
```
Path rules (enforced by the parser, before anything is written): relative, no `..` component, no leading `/`, no `\`, no empty components, ≤ 200 bytes, ≤ 256 files, ≤ 64 MiB total. Modes masked to `0755`/`0644` (no setuid). `health.sh` must exist in the bundle.

## Laptop tools
* `original/sim/ota_pack.py <dir> -n name -v version -o name-version.sqpkg` (Python, no crypto).
* `sq-keygen sig ota_vendor` → `ota_vendor.key` (0600, gitignored) + `ota_vendor.pub`. Only the `.pub` is copied to the vehicle (`/mydata/sentinel/etc/ota_vendor.pub`). (OTA-5)
* `ota-sign ota_vendor.key bundle.sqpkg` → `bundle.sqpkg.sig`.
* `qday-sim forge --ed-key ota_vendor.key evil.sqpkg` → `evil.sqpkg.sig` with a valid Ed25519 half and a random ML-DSA half (`sq_forge_sign_ed_only`); prints `legacy verifier: ACCEPTED` and `hybrid verifier: REJECTED (ML-DSA-65 FAIL)` using the `.pub`. (OTA-4)

## Vehicle daemon `otad`
```
otad -k /mydata/sentinel/etc/ota_vendor.pub -i /mydata/ota/inbox -S /mydata/slots [-t 10] [-s state_dir] [-1]
```
* Polls the inbox every second for `*.sqpkg` that have a matching `.sig` and have not changed size for one poll (upload finished).
* Steps, each logged to `ota.jsonl`, final verdict also to `incidents.jsonl` when not installed:
  1. read bundle (≤ 64 MiB) and sig; verify **both** halves → `Ed25519 OK|FAIL, ML-DSA-65 OK|FAIL` (OTA-2). Any FAIL → `rejected`, file moved to `inbox/rejected/`, active slot untouched.
  2. parse container + manifest; `payload_sha256` must match; path rules above.
  3. inactive slot = not `active`; `rm -rf` it, extract files.
  4. flip `active` → new slot (symlink to tmp + `rename`, atomic); run `<slot>/health.sh` with a timeout (`-t`, default 10 s) via `posix_spawn("/bin/sh", health.sh, <slot dir>)` + `waitpid(WNOHANG)` poll + `kill`. The slot dir is passed as `$1` (no portable spawn-chdir).
  5. exit 0 → `installed`; otherwise flip back → `rolled_back` (OTA-3). Total < 15 s.
* State: `ota.json` = `{"active","slots":{"A":{"version"},"B":{...}},"last":{bundle, ed25519, mldsa65, verdict, ts}}` (dashboard contract).
* Slot metadata: `<slot>/.version` written after extraction.
* otad never signs anything and holds no private key.

## Core `otad/ota_core.[ch]` (pure, unit-tested)
`ota_sig_message(digest, M)`, `ota_parse(buf, len, &bundle)` (zero-copy views into buf), `ota_path_ok(path)`, `ota_other_slot("A")`.

## Tests `original/tests/test_ota.c`
Genuine bundle verifies; forged (Ed-only) → ed_ok=1, pq_ok=0, legacy verify = 1 (E10 core); path traversal (`../x`, `/etc/x`, `a//b`, `a\b`) rejected; truncated/oversized bundle rejected; payload hash mismatch rejected; missing `health.sh` rejected. E11 (rollback) is checked end to end by `original/workflows/e2e_host.py` once otad runs on the host.
