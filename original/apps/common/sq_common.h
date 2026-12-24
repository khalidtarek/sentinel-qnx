/* Shared helpers for all Sentinel components (host + QNX). */
#ifndef SQ_COMMON_H
#define SQ_COMMON_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "cJSON.h"

/* ---------- logging: slog2 on QNX, stderr on host ---------- */
enum { SQ_LOG_ERR = 0, SQ_LOG_WARN, SQ_LOG_INFO, SQ_LOG_DEBUG };
void sq_log_init(const char *component);
void sq_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#define LOGE(...) sq_log(SQ_LOG_ERR, __VA_ARGS__)
#define LOGW(...) sq_log(SQ_LOG_WARN, __VA_ARGS__)
#define LOGI(...) sq_log(SQ_LOG_INFO, __VA_ARGS__)
#define LOGD(...) sq_log(SQ_LOG_DEBUG, __VA_ARGS__)

/* ---------- util ---------- */
uint64_t sq_now_ms(void);           /* monotonic */
uint64_t sq_wall_ms(void);          /* realtime (for logs/UI) */
void     sq_iso8601(char *buf, size_t n);
int      sq_mkdirs(const char *path, int mode);
/* read whole file; returns malloc'd buffer (NUL-terminated) or NULL */
unsigned char *sq_read_file(const char *path, size_t *len);
/* atomic write: path.tmp + rename */
int      sq_write_file_atomic(const char *path, const void *buf, size_t len, int mode);   /* fsync'd */
int      sq_write_file_replace(const char *path, const void *buf, size_t len, int mode);  /* atomic rename, no fsync */
void     sq_hex(const unsigned char *in, size_t n, char *out /* 2n+1 */);
int      sq_unhex(const char *in, unsigned char *out, size_t outmax);
/* "a.b.c.d" -> host-order u32, 0 on error */
uint32_t sq_ipv4_parse(const char *s);
void     sq_ipv4_fmt(uint32_t ip, char out[16]);
const char *sq_basename(const char *p);

/* ---------- state for the dashboard ----------
 * Every daemon publishes:
 *   <state_dir>/<name>.json     snapshot (atomic replace)
 *   <state_dir>/<name>.jsonl    event stream (append, rotated at ~256 KiB)
 * dashd only ever READS these files. */
void sq_state_set_dir(const char *dir);           /* default $SQ_STATE_DIR or /tmp/sentinel/state */
const char *sq_state_dir(void);
/* <run dir>/<name>, where the run dir is the canonical (realpath) parent of the state dir.
 * Use for AF_UNIX sockets: QNX io-sock matched the literal bound path ("state/../gate.sock"
 * worked, "advisor/../gate.sock" did not; seen on target 2026-12-11). Returns 0, or -1 if too long. */
int sq_run_path(const char *name, char *out, size_t n);
int  sq_state_snapshot(const char *name, cJSON *obj);     /* does not free obj */
int  sq_state_event(const char *name, cJSON *obj);        /* adds "ts", does not free */
/* convenience: one-line event {"ts":..,"src":..,"kind":..,"msg":..,"sev":..} */
/* MITRE tag for an event kind, or NULL (original/apps/common/attack.c). sq_state_event adds it as "attack". */
const char *sq_attack_tag(const char *kind);
int sq_attack_known(const char *id);
void sq_attack_list(char *out, size_t n);   /* the verified techniques, "; " separated */      /* 1 if the technique ID is one of the verified IDs in the table */
int  sq_wall_event(const char *stream, const char *src, const char *kind,
                   const char *severity, const char *fmt, ...) __attribute__((format(printf, 5, 6)));

#endif
