# Design: `intcheck` (AIDE replacement)

Requirements: INT-1 … INT-3. Status: Implemented and verified on QEMU and the Pi. The watched list now includes startup scripts, shell profiles and SSH keys, and the checker runs as user 1102 (since 2026-12-22; before that as root, to read root-only files) with only the signing ability. Root's `authorized_keys` and shell start files are readable to it through the shared service group and an ACL on root's home (`setfacl`), the dashboard's private key is outside the watched folder.

## CLI
```
intcheck init   -l original/config/intcheck.list -o <dir>          # writes <dir>/baseline.txt + baseline.sig
intcheck verify -l original/config/intcheck.list -o <dir> [-k integrity.pub] [-i 60]
```
* `-k` uses a public-key file; default asks hsmd (`hsm_get_pub(HSM_KEY_INTEGRITY)`, no ability needed).
* `-i N` repeats every N s (used by `start-vehicle.sh`); otherwise one pass. Exit code: 0 clean, 1 drift, 2 bad signature, 3 error.

## Files
* `intcheck.list`: one glob per line (`#` comments). Default: `/mydata/sentinel/bin/*`, `/mydata/sentinel/etc/*`, `/etc/ssh/sshd_config`, `/mydata/sentinel/scripts/*`.
* `baseline.txt`: header `# sentinel-qnx intcheck v1`, then one line per file sorted by path: `<sha256 hex> <mode octal> <size> <uid> <path>`. Paths with spaces or newlines are skipped with a warning (keeps the format trivial).
* `baseline.sig`: hybrid signature (`SQS1`, Ed25519 + ML-DSA-65) by hsmd key `integrity` over `M = "sentinel-qnx intcheck v1\0" ‖ SHA-256(baseline.txt)`. Signing the digest keeps the message under `HSM_MAX_DATA`.

## Core (`integrity/intcheck_core.[ch]`, pure, unit-tested)
* `ic_parse_line / ic_format_line` for the baseline format.
* `ic_sig_message(digest, out)` builds M.
* `ic_compare(base[], nb, cur[], nc, report)` → lists of modified (hash, mode, size or uid differs), missing, new. Both inputs sorted by path; linear merge.

## Tool (`original/apps/integrity/intcheck.c`)
* Expands globs with `glob(3)` (POSIX; on QNX in libc), `lstat`s regular files only (symlinks recorded by their target? No: skipped, to avoid following attacker links), hashes with `sq_sha256_file`.
* `init` needs the `hsm/sign-integrity` ability (run as the integrity uid or with `sandbox-run -G hsm/sign-integrity`).
* `verify`: (1) read `baseline.txt`/`.sig`, (2) verify signature **before** trusting any line: on failure → `integrity.json {"baseline_sig":"invalid"}` + incident `baseline signature invalid`, stop. (3) scan, compare, write `integrity.json` (shape in dashboard design). (4) incident only when the drift set changes from the previous pass, so a 60 s loop does not spam.

## Tests (`original/tests/test_intcheck.c`)
Line round-trip; malformed lines rejected; compare finds 1 modified/1 missing/1 new; one flipped byte in baseline breaks the signature (with a locally generated key, no hsmd); sig message is stable.
