/* Deterministic MITRE tags for our own event kinds. No model is involved; the table is data.
 * IDs were opened on attack.mitre.org / the ATLAS data on 2026-12-12 and the titles checked:
 *   T0830 Adversary-in-the-Middle (ICS), T0814 Denial of Service (ICS), T0836 Modify Parameter (ICS),
 *   T0831 Manipulation of Control (ICS), T1565.001 Stored Data Manipulation, T1037 Boot or Logon Initialization Scripts,
 *   T1110.001 Brute Force: Password Guessing, T1499 Endpoint Denial of Service, T1195 Supply Chain Compromise, AML.T0051 LLM Prompt Injection (ATLAS).
 * Added 2026-12-13, pages opened: T1078 Valid Accounts, T1496 Resource Hijacking, T1071 Application Layer Protocol
 * (a new outbound connection is only a sign of command-and-control, the protocol is not inspected).
 * Closest fit, not an exact match: a replay is shown as Adversary-in-the-Middle because ATT&CK has no replay technique. */
#include "sq_common.h"
#include <stdio.h>
#include <string.h>

static const struct { const char *kind, *tag; } T[] = {
    { "REPLAY",           "T0830 Adversary-in-the-Middle" },
    { "SPOOFED_SOURCE",   "T0830 Adversary-in-the-Middle" },
    { "TIMING",           "T0830 Adversary-in-the-Middle" },
    { "RATE",             "T0814 Denial of Service" },
    { "OUT_OF_RANGE",     "T0836 Modify Parameter" },
    { "UNSAFE_CONTEXT",   "T0831 Manipulation of Control" },
    { "modified",         "T1565.001 Stored Data Manipulation" },
    { "startup_modified", "T1037 Boot or Logon Initialization Scripts" },
    { "ssh_banned",       "T1110.001 Brute Force: Password Guessing" },
    { "escape_open",      "AML.T0051 LLM Prompt Injection" },
    { "escape_spawn",     "AML.T0051 LLM Prompt Injection" },
    { "escape_mem",       "AML.T0051 LLM Prompt Injection" },
    { "escape_exec",      "AML.T0051 LLM Prompt Injection" },
    { "escape_exec_try",  "AML.T0051 LLM Prompt Injection" },
    { "mem_kill",         "T1499 Endpoint Denial of Service" },
    { "ota_rejected",     "T1195 Supply Chain Compromise" },
    { "gate_denied",      "AML.T0051 LLM Prompt Injection" },
    { "hsm_denied",       "AML.T0051 LLM Prompt Injection" },
    { "output_rejected",  "AML.T0051 LLM Prompt Injection" },
    { "new_login_source", "T1078 Valid Accounts" },
    { "odd_hour_login",   "T1078 Valid Accounts" },
    { "cpu_abuse",        "T1496 Resource Hijacking" },
    { "new_outbound",     "T1071 Application Layer Protocol" },
    { NULL, NULL }
};

const char *sq_attack_tag(const char *kind) {
    if (!kind) return NULL;
    for (int i = 0; T[i].kind; i++) if (!strcmp(T[i].kind, kind)) return T[i].tag;
    return NULL;
}

/* Is this technique ID one we have verified (appears in the table)? Used to drop invented IDs from a model's answer. */
int sq_attack_known(const char *id) {
    if (!id) return 0;
    size_t n = strcspn(id, " ");
    for (int i = 0; T[i].kind; i++) if (!strncmp(T[i].tag, id, n) && T[i].tag[n] == ' ' && n > 0) return 1;
    return 0;
}

/* "T0830 Adversary-in-the-Middle; ..." : the verified techniques, each once. For the second reviewer to choose from. */
void sq_attack_list(char *out, size_t n) {
    size_t o = 0; if (n) out[0] = 0;
    for (int i = 0; T[i].kind && o + 1 < n; i++) {
        int seen = 0; for (int j = 0; j < i; j++) if (!strcmp(T[j].tag, T[i].tag)) seen = 1;
        if (seen) continue;
        int w = snprintf(out + o, n - o, "%s%s", o ? "; " : "", T[i].tag); if (w < 0 || (size_t)w >= n - o) break; o += (size_t)w;
    }
}
