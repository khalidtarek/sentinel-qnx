#include "sq_common.h"
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#ifdef __QNXNTO__
#include <sys/slog2.h>
static slog2_buffer_set_config_t g_cfg;
static slog2_buffer_t g_buf[1];
static int g_slog_ok;
#endif

static char g_comp[32] = "sentinel";
static int g_level = SQ_LOG_INFO;

void sq_log_init(const char *component) {
    snprintf(g_comp, sizeof g_comp, "%s", component);
    const char *lv = getenv("SQ_LOG_LEVEL");
    if (lv) g_level = atoi(lv);
#ifdef __QNXNTO__
    /* VERIFY-ON-TARGET: slog2 buffer registration (8.0 API). */
    memset(&g_cfg, 0, sizeof g_cfg);
    g_cfg.buffer_set_name = g_comp;
    g_cfg.num_buffers = 1;
    g_cfg.verbosity_level = SLOG2_INFO;
    g_cfg.buffer_config[0].buffer_name = "main";
    g_cfg.buffer_config[0].num_pages = 4;
    g_slog_ok = (slog2_register(&g_cfg, g_buf, 0) == 0);
#endif
}

void sq_log(int level, const char *fmt, ...) {
    if (level > g_level) return;
    char msg[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
#ifdef __QNXNTO__
    if (g_slog_ok) {
        static const int map[] = { SLOG2_ERROR, SLOG2_WARNING, SLOG2_INFO, SLOG2_DEBUG1 };
        slog2c(g_buf[0], 0, map[level], msg);
    }
#endif
    static const char *names[] = { "ERR", "WRN", "INF", "DBG" };
    char ts[32]; sq_iso8601(ts, sizeof ts);
    fprintf(stderr, "%s %s[%s] %s\n", ts, g_comp, names[level], msg);
}
