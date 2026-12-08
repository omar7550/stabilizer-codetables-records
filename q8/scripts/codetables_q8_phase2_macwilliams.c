/*
 * Exact Dual Weight Enumerator for Octonary (q=8, GF(64)) Stabilizer Codes — Phase 2 (Engine 1).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 *
 * Modes:
 *   1) f64 (default): r x n Hermitian self-orthogonal matrix H over
 *      GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1) (Conway 0x5B).
 *      Enumerates all (64^r - 1)/63 projective nonzero vectors in rowspace(H)
 *      via 6-bitplane SWAR across 1..4 POSIX threads and outputs exact A_0..A_n
 *      with sum(A_w) == 64^r and rank(H) == r checks.
 *   2) gf8 (--gf8): s x 2n GF(2)-linear stabilizer matrix over GF(8) = GF(2)[w]/(w^3+w+1)
 *      for verbatim verification of codetables.de GF(8) stabilizer matrices.
 *
 * Input framing: ASCII whitespace-token grammar using space (' '), tab ('\t'), and LF ('\n')
 * delimiters. CR, CRLF, NUL, non-decimal/overflowing tokens, stream read errors, and trailing
 * tokens are rejected; EOF may terminate the final decimal token cleanly.
 *
 * Exit codes:
 *   0: success
 *   1: CLI, I/O, syntax, CR/CRLF, NUL, or trailing-token error
 *   2: non-Hermitian / non-commuting matrix or capacity bound violation
 *   3: rank deficiency, allocation failure, or pthread_create/pthread_join failure
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_N 128
#define MAX_R 10
#define MAX_S 30
#define MAX_THREADS 4
#define GF64_POLY 0x5Bu

typedef struct {
    uint64_t lo[6];
    uint64_t hi[6];
} BitplaneVec;

static uint8_t gf64_mul_tbl[64][64];
static uint8_t gf64_frob_tbl[64];

static void init_gf64_tables(void) {
    for (unsigned a = 0; a < 64u; a++) {
        for (unsigned b = 0; b < 64u; b++) {
            unsigned res = 0u;
            unsigned aa = a;
            unsigned bb = b;
            for (int bit = 0; bit < 6; bit++) {
                if (bb & 1u) res ^= aa;
                aa <<= 1u;
                if (aa & 64u) aa ^= GF64_POLY;
                bb >>= 1u;
            }
            gf64_mul_tbl[a][b] = (uint8_t)res;
        }
    }
    for (unsigned a = 0; a < 64u; a++) {
        uint8_t a2 = gf64_mul_tbl[a][a];
        uint8_t a4 = gf64_mul_tbl[a2][a2];
        gf64_frob_tbl[a] = gf64_mul_tbl[a4][a4];
    }
}

static inline int popcount64(uint64_t x) {
    x = x - ((x >> 1u) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2u) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (int)((x * UINT64_C(0x0101010101010101)) >> 56u);
}

static inline int ctz64(uint64_t x) {
    int n = 0;
    if ((x & UINT64_C(0xFFFFFFFF)) == 0u) { n += 32; x >>= 32u; }
    if ((x & UINT64_C(0xFFFF)) == 0u) { n += 16; x >>= 16u; }
    if ((x & UINT64_C(0xFF)) == 0u) { n += 8; x >>= 8u; }
    if ((x & UINT64_C(0xF)) == 0u) { n += 4; x >>= 4u; }
    if ((x & UINT64_C(0x3)) == 0u) { n += 2; x >>= 2u; }
    if ((x & UINT64_C(0x1)) == 0u) { n += 1; }
    return n;
}

static inline void bp_zero(BitplaneVec *v) {
    for (int b = 0; b < 6; b++) {
        v->lo[b] = 0u;
        v->hi[b] = 0u;
    }
}

static inline void bp_xor(BitplaneVec *dst, const BitplaneVec *a, const BitplaneVec *b) {
    for (int k = 0; k < 6; k++) {
        dst->lo[k] = a->lo[k] ^ b->lo[k];
        dst->hi[k] = a->hi[k] ^ b->hi[k];
    }
}

static inline int bp_weight_lo(const BitplaneVec *v) {
    uint64_t m = v->lo[0] | v->lo[1] | v->lo[2] | v->lo[3] | v->lo[4] | v->lo[5];
    return popcount64(m);
}

static inline int bp_weight_both(const BitplaneVec *v) {
    uint64_t m0 = v->lo[0] | v->lo[1] | v->lo[2] | v->lo[3] | v->lo[4] | v->lo[5];
    uint64_t m1 = v->hi[0] | v->hi[1] | v->hi[2] | v->hi[3] | v->hi[4] | v->hi[5];
    return popcount64(m0) + popcount64(m1);
}

static void encode_row_gf64(const uint8_t *row, int n, uint8_t scalar, BitplaneVec *out) {
    bp_zero(out);
    for (int j = 0; j < n; j++) {
        uint8_t val = gf64_mul_tbl[scalar][row[j]];
        if (!val) continue;
        if (j < 64) {
            uint64_t bit = UINT64_C(1) << (unsigned)j;
            for (int b = 0; b < 6; b++) {
                if ((val >> (unsigned)b) & 1u) out->lo[b] |= bit;
            }
        } else {
            uint64_t bit = UINT64_C(1) << (unsigned)(j - 64);
            for (int b = 0; b < 6; b++) {
                if ((val >> (unsigned)b) & 1u) out->hi[b] |= bit;
            }
        }
    }
}

static int parse_int_strict(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < (long)min_v || v > (long)max_v) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static inline bool is_lf_ws(int c) {
    return (c == ' ' || c == '\n' || c == '\t');
}

static int read_int_token_strict(FILE *fp, int min_v, int max_v, int *out) {
    int c;
    for (;;) {
        c = fgetc(fp);
        if (c == EOF) return ferror(fp) ? -2 : -1;
        if (c == '\r' || c == '\0') return -2;
        if (!is_lf_ws(c)) break;
    }

    char buf[64];
    size_t len = 0u;
    while (c != EOF && !is_lf_ws(c)) {
        if (c == '\r' || c == '\0') return -2;
        if (len + 1u >= sizeof(buf)) return -1;
        if (c < '0' || c > '9') return -1;
        buf[len++] = (char)c;
        c = fgetc(fp);
    }
    if (c == EOF && ferror(fp)) return -2;
    if (c == '\r' || c == '\0') return -2;
    buf[len] = '\0';
    return parse_int_strict(buf, min_v, max_v, out);
}

static int check_eof_strict(FILE *fp) {
    int c;
    for (;;) {
        c = fgetc(fp);
        if (c == EOF) return ferror(fp) ? -2 : 0;
        if (c == '\r' || c == '\0') return -2;
        if (!is_lf_ws(c)) return -1;
    }
}

static uint64_t elapsed_us_since(struct timespec t0, struct timespec t1) {
    int64_t sec = (int64_t)(t1.tv_sec - t0.tv_sec);
    int64_t nsec = (int64_t)(t1.tv_nsec - t0.tv_nsec);
    int64_t total_ns = sec * INT64_C(1000000000) + nsec;
    if (total_ns < 0) return 0u;
    return (uint64_t)(total_ns / INT64_C(1000));
}

/* ---------- GF(64) projective enumerator ---------- */

typedef struct {
    int n;
    int r;
    int lead;
    int tid;
    int nthreads;
    const BitplaneVec (*scaled)[64];
    uint64_t counts[MAX_N + 1];
    uint64_t visited;
} F64WorkerArg;

static void *f64_worker_fn(void *arg_void) {
    F64WorkerArg *arg = (F64WorkerArg *)arg_void;
    const int n = arg->n;
    const int r = arg->r;
    const int lead = arg->lead;
    const int rem = r - 1 - lead;
    const bool wide = (n > 64);
    memset(arg->counts, 0, sizeof(arg->counts));
    arg->visited = 0u;

    if (rem == 0) {
        if (arg->tid == 0) {
            const BitplaneVec *v = &arg->scaled[lead][1];
            int w = wide ? bp_weight_both(v) : bp_weight_lo(v);
            arg->counts[w] += 1u;
            arg->visited = 1u;
        }
        return NULL;
    }

    if (rem == 1) {
        if (arg->tid == 0) {
            const BitplaneVec base = arg->scaled[lead][1];
            const BitplaneVec *last = arg->scaled[r - 1];
            for (int c = 0; c < 64; c++) {
                BitplaneVec v;
                bp_xor(&v, &base, &last[c]);
                int w = wide ? bp_weight_both(&v) : bp_weight_lo(&v);
                arg->counts[w] += 1u;
            }
            arg->visited = 64u;
        }
        return NULL;
    }

    const BitplaneVec *last = arg->scaled[r - 1];
    int mid_count = rem - 2;
    uint64_t mid_total = UINT64_C(1) << (unsigned)(6 * mid_count);

    for (int c1 = arg->tid; c1 < 64; c1 += arg->nthreads) {
        BitplaneVec base1;
        bp_xor(&base1, &arg->scaled[lead][1], &arg->scaled[lead + 1][c1]);

        for (uint64_t m = 0u; m < mid_total; m++) {
            BitplaneVec cur = base1;
            uint64_t tmp = m;
            for (int j = 0; j < mid_count; j++) {
                int cj = (int)(tmp & 63u);
                tmp >>= 6u;
                if (cj) {
                    bp_xor(&cur, &cur, &arg->scaled[lead + 2 + j][cj]);
                }
            }
            if (!wide) {
                uint64_t b0 = cur.lo[0], b1 = cur.lo[1], b2 = cur.lo[2];
                uint64_t b3 = cur.lo[3], b4 = cur.lo[4], b5 = cur.lo[5];
                for (int cl = 0; cl < 64; cl++) {
                    uint64_t mask = (b0 ^ last[cl].lo[0]) | (b1 ^ last[cl].lo[1]) |
                                    (b2 ^ last[cl].lo[2]) | (b3 ^ last[cl].lo[3]) |
                                    (b4 ^ last[cl].lo[4]) | (b5 ^ last[cl].lo[5]);
                    arg->counts[popcount64(mask)] += 1u;
                }
            } else {
                uint64_t b0 = cur.lo[0], b1 = cur.lo[1], b2 = cur.lo[2];
                uint64_t b3 = cur.lo[3], b4 = cur.lo[4], b5 = cur.lo[5];
                uint64_t h0 = cur.hi[0], h1 = cur.hi[1], h2 = cur.hi[2];
                uint64_t h3 = cur.hi[3], h4 = cur.hi[4], h5 = cur.hi[5];
                for (int cl = 0; cl < 64; cl++) {
                    uint64_t m0 = (b0 ^ last[cl].lo[0]) | (b1 ^ last[cl].lo[1]) |
                                  (b2 ^ last[cl].lo[2]) | (b3 ^ last[cl].lo[3]) |
                                  (b4 ^ last[cl].lo[4]) | (b5 ^ last[cl].lo[5]);
                    uint64_t m1 = (h0 ^ last[cl].hi[0]) | (h1 ^ last[cl].hi[1]) |
                                  (h2 ^ last[cl].hi[2]) | (h3 ^ last[cl].hi[3]) |
                                  (h4 ^ last[cl].hi[4]) | (h5 ^ last[cl].hi[5]);
                    arg->counts[popcount64(m0) + popcount64(m1)] += 1u;
                }
            }
            arg->visited += 64u;
        }
    }
    return NULL;
}

static int run_f64_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int r = 0, n = 0;
    int rc_r = read_int_token_strict(fp, 1, MAX_R, &r);
    int rc_n = (rc_r == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_r;
    if (rc_r != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL byte) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (2 * r > n) {
        fprintf(stderr, "ERROR: capacity bound violated: 2*r=%d > n=%d\n", 2 * r, n);
        fclose(fp);
        return 2;
    }
    uint8_t H[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 63, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(64) entry (or CR/NUL) at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            H[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    /* Verify exact Hermitian self-orthogonality H * (H^{(8)})^T == 0 */
    for (int a = 0; a < r; a++) {
        for (int b = a; b < r; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc ^= gf64_mul_tbl[H[a][j]][gf64_frob_tbl[H[b][j]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT Hermitian self-orthogonal at (%d,%d): %u\n", a, b, (unsigned)acc);
                return 2;
            }
        }
    }

    BitplaneVec scaled[MAX_R][64];
    for (int i = 0; i < r; i++) {
        for (int c = 0; c < 64; c++) {
            encode_row_gf64(H[i], n, (uint8_t)c, &scaled[i][c]);
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));
    uint64_t total_visited = 0u;

    for (int lead = 0; lead < r; lead++) {
        int rem = r - 1 - lead;
        int nt = (rem >= 2) ? nthreads : 1;
        pthread_t threads[MAX_THREADS];
        F64WorkerArg args[MAX_THREADS];

        int started = 0;
        for (int t = 0; t < nt; t++) {
            args[t].n = n;
            args[t].r = r;
            args[t].lead = lead;
            args[t].tid = t;
            args[t].nthreads = nt;
            args[t].scaled = (const BitplaneVec (*)[64])scaled;
            int rc = pthread_create(&threads[t], NULL, f64_worker_fn, &args[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
                for (int j = 0; j < started; j++) {
                    if (pthread_join(threads[j], NULL) != 0) {
                        fflush(stderr);
                        return 3;
                    }
                }
                return 3;
            }
            started++;
        }
        for (int t = 0; t < nt; t++) {
            int rc = pthread_join(threads[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
                return 3;
            }
            total_visited += args[t].visited;
            for (int w = 0; w <= n; w++) {
                proj_counts[w] += args[t].counts[w];
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    uint64_t expected_total = 1u;
    for (int i = 0; i < r; i++) expected_total *= UINT64_C(64);
    uint64_t expected_proj = (expected_total - 1u) / UINT64_C(63);
    if (total_visited != expected_proj) {
        fprintf(stderr, "ERROR: visited %" PRIu64 " != expected %" PRIu64 "\n", total_visited, expected_proj);
        return 3;
    }

    if (proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: rank deficient H (found %" PRIu64 " projective zero vectors)\n", proj_counts[0]);
        return 3;
    }

    uint64_t A[MAX_N + 1];
    A[0] = 1u;
    uint64_t sum_A = 1u;
    int min_stab_wt = 0;
    for (int w = 1; w <= n; w++) {
        if (proj_counts[w] > UINT64_MAX / UINT64_C(63)) {
            fprintf(stderr, "ERROR: weight count overflow at w=%d\n", w);
            return 2;
        }
        A[w] = proj_counts[w] * UINT64_C(63);
        if (A[w] > UINT64_MAX - sum_A) {
            fprintf(stderr, "ERROR: sum(A) overflow\n");
            return 2;
        }
        sum_A += A[w];
        if (min_stab_wt == 0 && A[w] > 0u) min_stab_wt = w;
    }
    if (sum_A != expected_total) {
        fprintf(stderr, "ERROR: sum(A) %" PRIu64 " != 64^r %" PRIu64 "\n", sum_A, expected_total);
        return 3;
    }

    printf("{\"mode\":\"f64\",\"r\":%d,\"n\":%d,\"k\":%d,\"total\":%" PRIu64
           ",\"projective_visited\":%" PRIu64 ",\"min_stab_wt\":%d,\"elapsed_us\":%" PRIu64 ",\"A\":[",
           r, n, n - 2 * r, expected_total, total_visited, min_stab_wt, elapsed_us);
    for (int w = 0; w <= n; w++) {
        printf("%s%" PRIu64, (w ? "," : ""), A[w]);
    }
    printf("]}\n");
    return 0;
}

/* ---------- GF(8) binary-basis symplectic enumerator (--gf8) ---------- */

static uint8_t gf8_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0u;
    for (int i = 0; i < 3; i++) {
        if (b & 1u) res ^= a;
        a <<= 1u;
        if (a & 8u) a ^= 0xBu;
        b >>= 1u;
    }
    return res;
}

static uint8_t gf8_tr(uint8_t a) {
    uint8_t a2 = gf8_mul(a, a);
    uint8_t a4 = gf8_mul(a2, a2);
    return (uint8_t)(a ^ a2 ^ a4);
}

typedef struct {
    int n;
    int s;
    int tid;
    int nthreads;
    const BitplaneVec *rows;
    const BitplaneVec *low_tbl;
    int low_bits;
    uint64_t counts[MAX_N + 1];
    uint64_t visited;
} GF8WorkerArg;

static void *gf8_worker_fn(void *arg_void) {
    GF8WorkerArg *arg = (GF8WorkerArg *)arg_void;
    const int n = arg->n;
    const int s = arg->s;
    const int low_bits = arg->low_bits;
    const int hi_bits = s - low_bits;
    const uint64_t low_sz = UINT64_C(1) << (unsigned)low_bits;
    const uint64_t hi_sz = UINT64_C(1) << (unsigned)hi_bits;
    const bool wide = (n > 64);
    memset(arg->counts, 0, sizeof(arg->counts));
    arg->visited = 0u;

    for (uint64_t h = (uint64_t)arg->tid; h < hi_sz; h += (uint64_t)arg->nthreads) {
        BitplaneVec cur;
        bp_zero(&cur);
        for (int b = 0; b < hi_bits; b++) {
            if ((h >> (unsigned)b) & 1u) {
                bp_xor(&cur, &cur, &arg->rows[low_bits + b]);
            }
        }
        if (!wide) {
            uint64_t b0 = cur.lo[0], b1 = cur.lo[1], b2 = cur.lo[2];
            uint64_t b3 = cur.lo[3], b4 = cur.lo[4], b5 = cur.lo[5];
            for (uint64_t l = 0u; l < low_sz; l++) {
                const BitplaneVec *lt = &arg->low_tbl[l];
                uint64_t m = (b0 ^ lt->lo[0]) | (b1 ^ lt->lo[1]) | (b2 ^ lt->lo[2]) |
                             (b3 ^ lt->lo[3]) | (b4 ^ lt->lo[4]) | (b5 ^ lt->lo[5]);
                arg->counts[popcount64(m)] += 1u;
            }
        } else {
            uint64_t b0 = cur.lo[0], b1 = cur.lo[1], b2 = cur.lo[2];
            uint64_t b3 = cur.lo[3], b4 = cur.lo[4], b5 = cur.lo[5];
            uint64_t h0 = cur.hi[0], h1 = cur.hi[1], h2 = cur.hi[2];
            uint64_t h3 = cur.hi[3], h4 = cur.hi[4], h5 = cur.hi[5];
            for (uint64_t l = 0u; l < low_sz; l++) {
                const BitplaneVec *lt = &arg->low_tbl[l];
                uint64_t m0 = (b0 ^ lt->lo[0]) | (b1 ^ lt->lo[1]) | (b2 ^ lt->lo[2]) |
                              (b3 ^ lt->lo[3]) | (b4 ^ lt->lo[4]) | (b5 ^ lt->lo[5]);
                uint64_t m1 = (h0 ^ lt->hi[0]) | (h1 ^ lt->hi[1]) | (h2 ^ lt->hi[2]) |
                              (h3 ^ lt->hi[3]) | (h4 ^ lt->hi[4]) | (h5 ^ lt->hi[5]);
                arg->counts[popcount64(m0) + popcount64(m1)] += 1u;
            }
        }
        arg->visited += low_sz;
    }
    return NULL;
}

static int run_gf8_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int s = 0, n = 0;
    if (read_int_token_strict(fp, 1, MAX_S, &s) != 0 || read_int_token_strict(fp, 1, MAX_N, &n) != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (s > 6 * n) {
        fprintf(stderr, "ERROR: capacity bound violated: s=%d > 6*n=%d\n", s, 6 * n);
        fclose(fp);
        return 2;
    }
    uint8_t X[MAX_S][MAX_N], Z[MAX_S][MAX_N];
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 7, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(8) X entry at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            X[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 7, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(8) Z entry at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            Z[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    for (int a = 0; a < s; a++) {
        for (int b = a; b < s; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc ^= gf8_tr((uint8_t)(gf8_mul(X[a][j], Z[b][j]) ^ gf8_mul(Z[a][j], X[b][j])));
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: GF(8) matrix NOT trace-symplectic commuting at (%d,%d)\n", a, b);
                return 2;
            }
        }
    }

    BitplaneVec rows[MAX_S];
    for (int i = 0; i < s; i++) {
        bp_zero(&rows[i]);
        for (int j = 0; j < n; j++) {
            uint8_t x = X[i][j], z = Z[i][j];
            if (j < 64) {
                uint64_t bit = UINT64_C(1) << (unsigned)j;
                for (int b = 0; b < 3; b++) {
                    if ((x >> (unsigned)b) & 1u) rows[i].lo[b] |= bit;
                    if ((z >> (unsigned)b) & 1u) rows[i].lo[3 + b] |= bit;
                }
            } else {
                uint64_t bit = UINT64_C(1) << (unsigned)(j - 64);
                for (int b = 0; b < 3; b++) {
                    if ((x >> (unsigned)b) & 1u) rows[i].hi[b] |= bit;
                    if ((z >> (unsigned)b) & 1u) rows[i].hi[3 + b] |= bit;
                }
            }
        }
    }

    int low_bits = (s < 10) ? s : 10;
    uint64_t low_sz = UINT64_C(1) << (unsigned)low_bits;
    BitplaneVec *low_tbl = (BitplaneVec *)calloc((size_t)low_sz, sizeof(BitplaneVec));
    if (!low_tbl) return 3;
    for (uint64_t l = 1u; l < low_sz; l++) {
        int lsb = ctz64(l);
        bp_xor(&low_tbl[l], &low_tbl[l ^ (UINT64_C(1) << (unsigned)lsb)], &rows[lsb]);
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    int nt = (s - low_bits >= 2) ? nthreads : 1;
    pthread_t threads[MAX_THREADS];
    GF8WorkerArg args[MAX_THREADS];
    int started = 0;
    for (int t = 0; t < nt; t++) {
        args[t].n = n;
        args[t].s = s;
        args[t].tid = t;
        args[t].nthreads = nt;
        args[t].rows = rows;
        args[t].low_tbl = low_tbl;
        args[t].low_bits = low_bits;
        int rc = pthread_create(&threads[t], NULL, gf8_worker_fn, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
            for (int j = 0; j < started; j++) {
                if (pthread_join(threads[j], NULL) != 0) {
                    free(low_tbl);
                    return 3;
                }
            }
            free(low_tbl);
            return 3;
        }
        started++;
    }
    uint64_t A[MAX_N + 1];
    memset(A, 0, sizeof(A));
    uint64_t visited = 0u;
    for (int t = 0; t < nt; t++) {
        int rc = pthread_join(threads[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
            free(low_tbl);
            return 3;
        }
        visited += args[t].visited;
        for (int w = 0; w <= n; w++) A[w] += args[t].counts[w];
    }
    free(low_tbl);

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    uint64_t expected = UINT64_C(1) << (unsigned)s;
    if (visited != expected || A[0] != 1u) {
        fprintf(stderr, "ERROR: visited=%" PRIu64 " expected=%" PRIu64 " A[0]=%" PRIu64 "\n", visited, expected, A[0]);
        return 3;
    }
    int min_stab_wt = 0;
    for (int w = 1; w <= n; w++) {
        if (A[w] > 0u) { min_stab_wt = w; break; }
    }

    printf("{\"mode\":\"gf8\",\"s\":%d,\"n\":%d,\"total\":%" PRIu64
           ",\"min_stab_wt\":%d,\"elapsed_us\":%" PRIu64 ",\"A\":[",
           s, n, expected, min_stab_wt, elapsed_us);
    for (int w = 0; w <= n; w++) {
        printf("%s%" PRIu64, (w ? "," : ""), A[w]);
    }
    printf("]}\n");
    return 0;
}

int main(int argc, char **argv) {
    init_gf64_tables();
    bool gf8_mode = false;
    int nthreads = 4;
    const char *path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf8") == 0) {
            gf8_mode = true;
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            if (parse_int_strict(argv[++i], 1, MAX_THREADS, &nthreads) != 0) {
                fprintf(stderr, "ERROR: invalid --threads (must be 1..%d)\n", MAX_THREADS);
                return 1;
            }
        } else if (argv[i][0] != '-') {
            if (path != NULL) {
                fprintf(stderr, "ERROR: multiple matrix files provided\n");
                return 1;
            }
            path = argv[i];
        } else {
            fprintf(stderr, "ERROR: unknown option %s\n", argv[i]);
            return 1;
        }
    }
    if (!path) {
        fprintf(stderr, "Usage: %s [--gf8] [--threads 1..%d] <matrix_file>\n", argv[0], MAX_THREADS);
        return 1;
    }
    return gf8_mode ? run_gf8_mode(path, nthreads) : run_f64_mode(path, nthreads);
}
