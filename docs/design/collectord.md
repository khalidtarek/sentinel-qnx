# Design: `collectord` (osquery-lite)

Requirements: COL-1 … COL-3. Status: Implemented and verified on QEMU and the Pi. Since this note it also lists processes and accounts, reports connections to unknown peers and sustained CPU use ([components.md](../components.md)).

```
collectord [-c original/config/collector.json] [-i 5] [-s state_dir]
```
Every `-i` seconds writes `health.json` (shape in `docs/design/dashboard.md`) and raises incidents for new unexpected listeners.

## Data sources
| Field | QNX (VERIFY-ON-TARGET) | Linux host |
|---|---|---|
| listeners | `popen("netstat -an")`, BSD layout `tcp 0 0 *.22 *.* LISTEN`; UDP lines have no state column | `/proc/net/tcp`, `/proc/net/udp` (state `0A` = LISTEN for TCP; UDP bound = state `07`) |
| temperature | `popen("mbox-bcm temperature")`, first number; values > 1000 treated as millidegrees | `/sys/class/thermal/thermal_zone0/temp` if present |
| throttled | `popen("mbox-bcm throttled")`, first hex/decimal number ≠ 0 | 0 |
| free memory | `stat("/proc").st_size` (as memwatch does) | `/proc/meminfo` MemAvailable |
| uptime | `clock_gettime(CLOCK_MONOTONIC)` | same |
| incidents (60 s) | tail of `incidents.jsonl` (+ `containment.jsonl`), lines whose `ts` is within 60 s and whose `sev` is not `info` | same |
| integrity failure | `integrity.json`: `baseline_sig != "ok"` or any modified/missing | same |

The process table and the accounts were left out of the first version; the current one watches both (see above). The score does not depend on them.

## Core (`collector/collector_core.[ch]`, pure, unit-tested)
* `col_score(f)` = clamp(100 − 10·incidents − 20·throttled − 15·unexpected − 25·integrity, 0, 100) (COL-2).
* `col_iso8601_ms(ts)`: parses `YYYY-MM-DDTHH:MM:SS[.mmm]Z` to epoch ms without `timegm` (portable).
* `col_count_recent(buf, len, now_ms, window_ms)`.
* `col_parse_netstat(line, &l)`, `col_parse_proc_net(line, is_udp, &l)`.
* `col_parse_number(text, &v)` for mbox-bcm output; `col_temp_c(v)`.

## Config (`original/config/collector.json`)
`{"expected_ports": [22, 8088, 30509, 8080], "interval_s": 5}` (8080 = llama-server on loopback; uplinkd only connects out). Anything else listening = unexpected listener → incident once per new port.
