/* Embedding retrieval (E1, E2) and the input guard (G1): cosine similarity over sentence embeddings. Pure code. */
#ifndef ADV_RETRIEVAL_H
#define ADV_RETRIEVAL_H
#include "cJSON.h"
#define RT_DIM 1024

typedef struct { int dim; float *v; } rt_vec;        /* v: n * dim */

double rt_cosine(const float *a, const float *b, int dim);
/* reply of /v1/embeddings -> n vectors of the same size; 0 = ok */
int    rt_parse_embeddings(const char *reply, int n, rt_vec *out);
void   rt_free(rt_vec *v);
/* indices of the k most similar rows of kb to q, best first; returns how many */
int    rt_topk(const float *q, const rt_vec *kb, int n, int k, int *idx, double *score);
/* two texts may only be merged when they name the same addresses and paths, whatever the embedding says */
int    rt_same_names(const char *a, const char *b);
/* E3: greedy grouping; leader[i] = the earliest row i belongs with (itself when it starts a group) */
void   rt_group(const rt_vec *v, int n, const char *const *texts, double threshold, int *leader);
/* guard: blocked when the text is closer to an injection example than to any harmless example, and close enough */
int    rt_guard_verdict(double best_injection, double best_benign, double threshold);
#endif
