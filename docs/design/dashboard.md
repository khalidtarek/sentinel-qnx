# Design: dashboard (`dashd` + `original/apps/dashboard/www`)

Requirements: DASH-1 … DASH-6, SYS-6, architecture invariant 3. Status: implemented and verified on QEMU and the Pi. Access control (firewall, ssh tunnel): [security.md](../security.md) and [user-manual.md](../user-manual.md) section 7.

## dashd (C, `original/apps/dashboard/dashd.c`)
```
dashd [-l 0.0.0.0:8088] [-w <www dir>] [-s <state dir>] [-T <cert>,<key> -A <auth file>]
```
* **Login and TLS (optional, since 2026-12-21, decisions S19, S21).** `-T` serves HTTPS (TLS 1.2 or 1.3 from the static OpenSSL 3.5, groups `X25519MLKEM768:X25519:P-256`, no compression or renegotiation, HSTS on every answer). `-A` needs `-T` and requires a login: HTTP Basic against salted PBKDF2-HMAC-SHA256 (200,000 rounds; `sq-dashtool hash <user>`), then a session cookie (`sq_session`, `Secure; HttpOnly; SameSite=Strict`, 16 slots, 8 h). A missing or unusable password file stops the dashboard instead of leaving it open. `start-vehicle.sh dashauth` makes the certificate (self-signed, `sq-dashtool cert`) and the hash; `SQ_DASH_TLS=1` starts it that way. The private key is `/mydata/sentinel/dash/dash.key` (mode 700 folder, user 1103). Plain mode (the default) accepts only requests that start like HTTP: a client that sends nothing for 300 ms or starts with a TLS hello is dropped at once. Tests: `test_dash_auth`, `original/workflows/dash_tls_test.sh` (14 checks), `dash_browser_check.js` (a real Edge).
* Single-threaded `poll()` accept loop, one request per connection, HTTP/1.0, `Connection: close`. Read up to 2 KiB of request header with a 2 s timeout; larger → 431/close.
* Pure core `dash_core.c` (host-testable): `dash_route(method, target, out)` → {kind: STATIC|SNAPSHOT|EVENTS|ERROR, name, n, status}. The daemon only does I/O.
* Routing:
  | Request | Result |
  |---|---|
  | `GET /` | `www/index.html` |
  | `GET /<file>` where file ∈ `[a-z0-9_-]+\.(html|js|css|svg|ico)` | static from `www/` |
  | `GET /api/<name>` where name ∈ `^[a-z_]{1,32}$` | `state/<name>.json`, or `{}` with `X-Sq-Missing: 1` if absent (DASH-6) |
  | `GET /api/events/<name>?n=N` | last N (default 50, max 500) lines of `state/<name>.jsonl` as a JSON array; lines that are not JSON are skipped; missing file → `[]` |
  | any other method | 405 |
  | anything else | 404 (400 for unparsable request line) |
* Tail read: seek to `max(0, size − 256 KiB)`, scan lines, keep a ring of the last N. Files are rotated at 256 KiB, so this is bounded.
* Headers: `Content-Type` by extension, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'self'`.
* Never writes anything. No query parsing beyond `n=`.
* QNX: needs `-lsocket` (already in `SQ_SYS_LIBS`). No QNX-specific code.

## Dev/preview server (`original/apps/dashboard/devserver.py`)
Python stdlib implementation of the **same routing contract**, used to (a) preview the UI on Windows before the C toolchain works and (b) serve as a reference for `original/tests/http/test_dash_http.py`, which runs against any base URL (`DASH_URL`), so the same test later checks the C `dashd`.

## State contract (what the UI reads)
Existing (from starter code): `sentinel`, `gate`, `pfban`, `memwatch`, `hsm` snapshots; `incidents`, `containment`, `diag`, `actions`, `gate`, `hsm` streams.
New snapshots, defined here which the components follow:
| Name | Shape |
|---|---|
| `health` | `{"score":0-100,"uptime_s","free_mb","temp_c","throttled":bool,"procs":[{pid,name,uid,threads,mb}],"listeners":[{proto,addr,port,expected:bool}],"factors":{"incidents_60s","throttled","unexpected_listener","integrity_fail"}}` |
| `integrity` | `{"baseline_sig":"ok|invalid|missing","files":N,"modified":[…],"missing":[…],"new":[…],"last_check"}` |
| `ota` | `{"active":"A|B","slots":{"A":{"version"},"B":{"version"}},"last":{"bundle","ed25519":"OK|FAIL","mldsa65":"OK|FAIL","verdict":"installed|rejected|rolled_back","ts"}}` |
| `crypto` | `{"channels":[{"name":"uplink","mode":"hybrid|legacy","kem","sig","aead","frames","last_handshake"}]}` |
| `advisor` | `{"mode":"llm|canned|escape","explanation","action":{…}|null,"gate_reply":{…}|null,"ts"}` |
Event lines always have `ts`; wall events add `src` (component), `kind`, `sev` (`info|warn|high`), `msg`. sentineld incident lines have `kind`, `rule`, `src` (IP), `detail`, `action`. The UI shows `msg || detail`.

## UI (`original/apps/dashboard/www/`: `index.html`, `app.js`, `style.css`)
* Header: vehicle name, clock, connection dot (red if a poll fails twice).
* Three fixed panels: **Health** (big score, colour by band ≥80/≥50/<50, factor list), **Containment wall** (last 30 `containment` events, newest first, red rows, source badge), **Crypto** (per channel: mode, algorithms; legacy = red "quantum-vulnerable", hybrid = green).
* Tabs: IDS (counters by kind + last 50 incidents + live signals), pf bans, Memory (procs vs caps), OTA (A/B slots + last verdict with both halves), HSM keys, Advisor (explanation + diag frames, injected text shown as data).
* Poll: one `fetch` per visible data source per second; text set with `textContent` only (no `innerHTML` with state data: injected diag text must not become markup).
* No external fonts/CDNs; works with the Ethernet unplugged (SYS-7).
