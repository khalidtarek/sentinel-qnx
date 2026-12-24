/* Minimal test harness: CHECK() counts failures, TEST_END returns nonzero on failure. */
#ifndef SQ_TEST_H
#define SQ_TEST_H
#include <stdio.h>
static int sq_t_fail, sq_t_pass;
#define CHECK(c) do { if (c) sq_t_pass++; else { sq_t_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define TEST_END() do { printf("%s: %d passed, %d failed\n", __FILE__, sq_t_pass, sq_t_fail); return sq_t_fail ? 1 : 0; } while (0)
#endif
