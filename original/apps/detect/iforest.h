/* Isolation Forest over small metric vectors. Trained once on a learning window, then
 * frozen; it is retrained only when an operator asks. Deterministic (seeded). Pure code, host-tested. */
#ifndef SQ_IFOREST_H
#define SQ_IFOREST_H
#include <stdint.h>
#define IF_DIM 6
#define IF_TREES 64
#define IF_SAMPLE 128
#define IF_NODES (2 * IF_SAMPLE)
typedef struct { short dim, left, right, size; float split; } if_node;
typedef struct { if_node node[IF_TREES][IF_NODES]; int nnodes[IF_TREES]; int psi; int trained; float lo[IF_DIM], hi[IF_DIM]; } iforest_t;
void   if_train(iforest_t *f, const float (*x)[IF_DIM], int n, uint32_t seed);
/* about 0.5 = normal, towards 1 = isolated quickly. A forest cannot split values it never saw (and a quiet system gives
 * identical samples), so a value far outside the learned min..max range also raises the score. */
double if_score(const iforest_t *f, const float v[IF_DIM]);
#endif
