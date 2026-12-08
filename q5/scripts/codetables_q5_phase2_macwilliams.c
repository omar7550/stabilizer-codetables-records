/*
 * Exact Dual Weight Enumerator for Quinary (q=5, GF(25)) Stabilizer Codes -- Phase 2 (Engine 1).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions,
 * zero __int128.
 *
 * Modes:
 *   1) f25 (default): r x n Hermitian self-orthogonal matrix H over
 *      GF(25) = GF(5)[w]/(w^2 - 2), where integer v = a + 5*b (a, b in 0..4)
 *      represents a + b*w and Frobenius conjugation is (a + b*w)^5 = a - b*w.
 *      Enumerates all (25^r - 1)/24 projective nonzero vectors in rowspace(H)
 *      via 6-bitplane SWAR (1..100 qudits via lo/hi 64-bit limbs) across 1..4 POSIX
 *      threads and outputs exact A_0..A_n with sum(A_w) == 25^r and rank(H) == r checks.
 *   2) gf5 (--gf5): s x 2n GF(5)-linear symplectic stabilizer matrix over GF(5)
 *      for verbatim verification of live codetables.de [[20, 10, 5]]_5 and GF(5)-additive codes.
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

#define MAX_N 100
#define MAX_R 10
#define MAX_S 20
#define MAX_THREADS 4
#define LEAF_MAX 625

typedef struct {
    uint64_t x0, x1, x2;
    uint64_t z0, z1, z2;
} Limb64;

typedef struct {
    Limb64 lo;
    Limb64 hi;
} Vec128;

typedef struct {
    uint64_t hi;
    uint64_t lo;
} U128;

static uint8_t f25_add[25][25];
static uint8_t f25_sub[25][25];
static uint8_t f25_mul[25][25];
static uint8_t f25_inv[25];
static uint8_t f25_conj[25];
static const uint8_t gf5_inv[5] = {0u, 1u, 3u, 2u, 4u};

static void init_f25_tables(void) {
    for (unsigned u = 0u; u < 25u; u++) {
        unsigned a = u % 5u;
        unsigned b = u / 5u;
        f25_conj[u] = (uint8_t)(a + 5u * ((5u - b) % 5u));
        for (unsigned v = 0u; v < 25u; v++) {
            unsigned c = v % 5u;
            unsigned d = v / 5u;
            f25_add[u][v] = (uint8_t)(((a + c) % 5u) + 5u * ((b + d) % 5u));
            f25_sub[u][v] = (uint8_t)(((a + 5u - c) % 5u) + 5u * ((b + 5u - d) % 5u));
            f25_mul[u][v] = (uint8_t)(((a * c + 2u * b * d) % 5u) + 5u * ((a * d + b * c) % 5u));
        }
    }
    f25_inv[0] = 0u;
    for (unsigned u = 1u; u < 25u; u++) {
        uint8_t inv = 0u;
        for (unsigned v = 1u; v < 25u; v++) {
            if (f25_mul[u][v] == 1u) {
                inv = (uint8_t)v;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(25) inverse failed for %u\n", u);
            exit(3);
        }
        f25_inv[u] = inv;
    }
}

static inline int popcount64(uint64_t x) {
    x = x - ((x >> 1u) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2u) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (int)((x * UINT64_C(0x0101010101010101)) >> 56u);
}

static inline U128 u128_from_u64(uint64_t v) {
    U128 r = {0u, v};
    return r;
}

static inline U128 u128_add(U128 a, U128 b) {
    U128 r;
    r.lo = a.lo + b.lo;
    uint64_t carry = (r.lo < a.lo) ? 1u : 0u;
    r.hi = a.hi + b.hi + carry;
    return r;
}

static inline U128 u128_mul_small(U128 a, uint64_t m) {
    uint64_t a_lo = a.lo & UINT64_C(0xFFFFFFFF);
    uint64_t a_hi = a.lo >> 32u;
    uint64_t p0 = a_lo * m;
    uint64_t p1 = a_hi * m + (p0 >> 32u);
    U128 r;
    r.lo = (p0 & UINT64_C(0xFFFFFFFF)) | (p1 << 32u);
    r.hi = a.hi * m + (p1 >> 32u);
    return r;
}

static void print_u128(U128 v) {
    if (v.hi == 0u) {
        printf("%" PRIu64, v.lo);
        return;
    }
    char buf[48];
    int len = 0;
    while (v.hi != 0u || v.lo != 0u) {
        uint64_t rem = 0u;
        uint32_t limbs[4] = {
            (uint32_t)(v.hi >> 32u),
            (uint32_t)(v.hi & UINT64_C(0xFFFFFFFF)),
            (uint32_t)(v.lo >> 32u),
            (uint32_t)(v.lo & UINT64_C(0xFFFFFFFF))
        };
        uint32_t q[4];
        for (int i = 0; i < 4; i++) {
            uint64_t cur = (rem << 32u) | (uint64_t)limbs[i];
            q[i] = (uint32_t)(cur / 10u);
            rem = cur % 10u;
        }
        buf[len++] = (char)('0' + rem);
        v.hi = ((uint64_t)q[0] << 32u) | (uint64_t)q[1];
        v.lo = ((uint64_t)q[2] << 32u) | (uint64_t)q[3];
    }
    for (int i = len - 1; i >= 0; i--) putchar(buf[i]);
}

static inline Vec128 vec_zero(void) {
    Vec128 v;
    memset(&v, 0, sizeof(v));
    return v;
}

static inline void gf5_add_planes(uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t b0, uint64_t b1, uint64_t b2,
                                  uint64_t *r0, uint64_t *r1, uint64_t *r2) {
    uint64_t s0 = a0 ^ b0;
    uint64_t c0 = a0 & b0;
    uint64_t ax1 = a1 ^ b1;
    uint64_t s1 = ax1 ^ c0;
    uint64_t c1 = (a1 & b1) | (c0 & ax1);
    uint64_t ax2 = a2 ^ b2;
    uint64_t s2 = ax2 ^ c1;
    uint64_t c2 = (a2 & b2) | (c1 & ax2);
    uint64_t ge5 = c2 | (s2 & (s1 | s0));
    *r0 = s0 ^ ge5;
    uint64_t k0 = s0 & ge5;
    *r1 = s1 ^ ge5 ^ k0;
    *r2 = s2 & ~ge5;
}

static inline Limb64 limb_add(Limb64 a, Limb64 b) {
    Limb64 c;
    gf5_add_planes(a.x0, a.x1, a.x2, b.x0, b.x1, b.x2, &c.x0, &c.x1, &c.x2);
    gf5_add_planes(a.z0, a.z1, a.z2, b.z0, b.z1, b.z2, &c.z0, &c.z1, &c.z2);
    return c;
}

static inline Limb64 limb_neg(Limb64 a) {
    Limb64 c;
    c.x0 = a.x2 | (a.x1 & ~a.x0);
    c.x1 = a.x1;
    c.x2 = a.x0 & ~a.x1;
    c.z0 = a.z2 | (a.z1 & ~a.z0);
    c.z1 = a.z1;
    c.z2 = a.z0 & ~a.z1;
    return c;
}

static inline Vec128 vec_add(Vec128 a, Vec128 b, bool wide) {
    Vec128 c;
    c.lo = limb_add(a.lo, b.lo);
    if (wide) {
        c.hi = limb_add(a.hi, b.hi);
    } else {
        memset(&c.hi, 0, sizeof(c.hi));
    }
    return c;
}

static inline Vec128 vec_neg(Vec128 a, bool wide) {
    Vec128 c;
    c.lo = limb_neg(a.lo);
    if (wide) {
        c.hi = limb_neg(a.hi);
    } else {
        memset(&c.hi, 0, sizeof(c.hi));
    }
    return c;
}

static inline int vec_diff_wt_lo(Limb64 a, Limb64 neg_b) {
    uint64_t nz = (a.x0 ^ neg_b.x0) | (a.x1 ^ neg_b.x1) | (a.x2 ^ neg_b.x2) |
                  (a.z0 ^ neg_b.z0) | (a.z1 ^ neg_b.z1) | (a.z2 ^ neg_b.z2);
    return popcount64(nz);
}

static inline int vec_diff_wt_both(Vec128 a, Vec128 neg_b) {
    return vec_diff_wt_lo(a.lo, neg_b.lo) + vec_diff_wt_lo(a.hi, neg_b.hi);
}

static inline void set_coord(Vec128 *v, int j, unsigned x, unsigned z) {
    Limb64 *L = (j < 64) ? &v->lo : &v->hi;
    uint64_t bit = UINT64_C(1) << (unsigned)(j < 64 ? j : (j - 64));
    if (x & 1u) L->x0 |= bit;
    if (x & 2u) L->x1 |= bit;
    if (x & 4u) L->x2 |= bit;
    if (z & 1u) L->z0 |= bit;
    if (z & 2u) L->z1 |= bit;
    if (z & 4u) L->z2 |= bit;
}

static Vec128 encode_f25_row(const uint8_t *row, int n, uint8_t scalar) {
    Vec128 v = vec_zero();
    for (int j = 0; j < n; j++) {
        uint8_t val = f25_mul[scalar][row[j]];
        if (val != 0u) set_coord(&v, j, val % 5u, val / 5u);
    }
    return v;
}

static Vec128 encode_f5_row(const uint8_t *xrow, const uint8_t *zrow, int n, uint8_t scalar) {
    Vec128 v = vec_zero();
    for (int j = 0; j < n; j++) {
        unsigned xv = ((unsigned)xrow[j] * (unsigned)scalar) % 5u;
        unsigned zv = ((unsigned)zrow[j] * (unsigned)scalar) % 5u;
        if (xv != 0u || zv != 0u) set_coord(&v, j, xv, zv);
    }
    return v;
}

/* ---------- Strict ASCII LF-only input parser ---------- */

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

/* ---------- Rank checks ---------- */

static int rank_f25(uint8_t H[MAX_R][MAX_N], int r, int n) {
    uint8_t M[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) memcpy(M[i], H[i], (size_t)n);
    int row_i = 0;
    for (int col = 0; col < n && row_i < r; col++) {
        int piv = -1;
        for (int rr = row_i; rr < r; rr++) {
            if (M[rr][col] != 0u) { piv = rr; break; }
        }
        if (piv < 0) continue;
        if (piv != row_i) {
            for (int c = 0; c < n; c++) {
                uint8_t tmp = M[row_i][c];
                M[row_i][c] = M[piv][c];
                M[piv][c] = tmp;
            }
        }
        uint8_t iv = f25_inv[M[row_i][col]];
        for (int c = 0; c < n; c++) M[row_i][c] = f25_mul[M[row_i][c]][iv];
        for (int rr = 0; rr < r; rr++) {
            if (rr != row_i && M[rr][col] != 0u) {
                uint8_t f = M[rr][col];
                for (int c = 0; c < n; c++) {
                    M[rr][c] = f25_sub[M[rr][c]][f25_mul[f][M[row_i][c]]];
                }
            }
        }
        row_i++;
    }
    return row_i;
}

static int rank_f5(uint8_t X[MAX_S][MAX_N], uint8_t Z[MAX_S][MAX_N], int s, int n) {
    uint8_t M[MAX_S][2 * MAX_N];
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            M[i][j] = X[i][j];
            M[i][n + j] = Z[i][j];
        }
    }
    int cols = 2 * n;
    int row_i = 0;
    for (int col = 0; col < cols && row_i < s; col++) {
        int piv = -1;
        for (int rr = row_i; rr < s; rr++) {
            if (M[rr][col] != 0u) { piv = rr; break; }
        }
        if (piv < 0) continue;
        if (piv != row_i) {
            for (int c = 0; c < cols; c++) {
                uint8_t tmp = M[row_i][c];
                M[row_i][c] = M[piv][c];
                M[piv][c] = tmp;
            }
        }
        uint8_t iv = gf5_inv[M[row_i][col]];
        for (int c = 0; c < cols; c++) M[row_i][c] = (uint8_t)(((unsigned)M[row_i][c] * iv) % 5u);
        for (int rr = 0; rr < s; rr++) {
            if (rr != row_i && M[rr][col] != 0u) {
                unsigned f = M[rr][col];
                for (int c = 0; c < cols; c++) {
                    M[rr][c] = (uint8_t)((M[rr][c] + 5u - ((f * M[row_i][c]) % 5u)) % 5u);
                }
            }
        }
        row_i++;
    }
    return row_i;
}

/* ---------- Parallel projective enumerator ---------- */

typedef struct {
    bool mode_f25;
    bool wide;
    int n;
    int nrows;
    int lead;
    int rem_outer;
    int leaf_count;
    uint64_t total_outer;
    Vec128 leaf_neg[LEAF_MAX];
    Vec128 f25_mult[MAX_R][25];
    Vec128 f5_mult[MAX_S][5];
} EnumCtx;

typedef struct {
    const EnumCtx *ctx;
    int tid;
    int nthreads;
    uint64_t counts[MAX_N + 1];
    uint64_t visited;
} WorkerArg;

static void build_leaf_table(EnumCtx *ctx, int start_row, int count_rows) {
    int base = ctx->mode_f25 ? 25 : 5;
    int total = 1;
    for (int i = 0; i < count_rows; i++) total *= base;
    ctx->leaf_count = total;
    for (int idx = 0; idx < total; idx++) {
        Vec128 v = vec_zero();
        int t = idx;
        for (int i = 0; i < count_rows; i++) {
            int digit = t % base;
            t /= base;
            if (digit != 0) {
                Vec128 addv = ctx->mode_f25 ? ctx->f25_mult[start_row + i][digit]
                                            : ctx->f5_mult[start_row + i][digit];
                v = vec_add(v, addv, ctx->wide);
            }
        }
        ctx->leaf_neg[idx] = vec_neg(v, ctx->wide);
    }
}

static void *enum_worker_fn(void *arg_void) {
    WorkerArg *wa = (WorkerArg *)arg_void;
    const EnumCtx *ctx = wa->ctx;
    memset(wa->counts, 0, sizeof(wa->counts));
    wa->visited = 0u;

    uint64_t total = ctx->total_outer;
    uint64_t start = (total * (uint64_t)wa->tid) / (uint64_t)wa->nthreads;
    uint64_t end = (total * (uint64_t)(wa->tid + 1)) / (uint64_t)wa->nthreads;
    if (start >= end) return NULL;

    int lead = ctx->lead;
    int rem_outer = ctx->rem_outer;
    int base = ctx->mode_f25 ? 25 : 5;
    Vec128 lead_vec = ctx->mode_f25 ? ctx->f25_mult[lead][1] : ctx->f5_mult[lead][1];

    int digits[MAX_S];
    Vec128 prefix[MAX_S + 1];
    uint64_t tmp = start;
    for (int d = rem_outer - 1; d >= 0; d--) {
        digits[d] = (int)(tmp % (uint64_t)base);
        tmp /= (uint64_t)base;
    }

    prefix[0] = lead_vec;
    for (int d = 0; d < rem_outer; d++) {
        int r_idx = lead + 1 + d;
        Vec128 addv = ctx->mode_f25 ? ctx->f25_mult[r_idx][digits[d]]
                                    : ctx->f5_mult[r_idx][digits[d]];
        prefix[d + 1] = vec_add(prefix[d], addv, ctx->wide);
    }

    const Vec128 *leaf_neg = ctx->leaf_neg;
    int leaf_cnt = ctx->leaf_count;
    bool wide = ctx->wide;

    for (uint64_t idx = start; idx < end; idx++) {
        Vec128 cur = prefix[rem_outer];
        if (!wide) {
            Limb64 cur_lo = cur.lo;
            for (int j = 0; j < leaf_cnt; j++) {
                wa->counts[vec_diff_wt_lo(cur_lo, leaf_neg[j].lo)] += 1u;
            }
        } else {
            for (int j = 0; j < leaf_cnt; j++) {
                wa->counts[vec_diff_wt_both(cur, leaf_neg[j])] += 1u;
            }
        }
        wa->visited += (uint64_t)leaf_cnt;

        if (idx + 1u < end) {
            int pos = rem_outer - 1;
            while (pos >= 0) {
                digits[pos]++;
                if (digits[pos] < base) break;
                digits[pos] = 0;
                pos--;
            }
            if (pos < 0) break;
            for (int d = pos; d < rem_outer; d++) {
                int r_idx = lead + 1 + d;
                Vec128 addv = ctx->mode_f25 ? ctx->f25_mult[r_idx][digits[d]]
                                            : ctx->f5_mult[r_idx][digits[d]];
                prefix[d + 1] = vec_add(prefix[d], addv, wide);
            }
        }
    }
    return NULL;
}

static int finish_stdout(void) {
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}

static int run_enum_and_print(EnumCtx *ctx, int nthreads) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));
    uint64_t total_visited = 0u;

    int base = ctx->mode_f25 ? 25 : 5;
    int max_leaf_rows = ctx->mode_f25 ? 2 : 4;
    uint64_t orbit_mult = ctx->mode_f25 ? UINT64_C(24) : UINT64_C(4);

    for (int lead = 0; lead < ctx->nrows; lead++) {
        int rem = ctx->nrows - 1 - lead;
        int leaf_rows = (rem < max_leaf_rows) ? rem : max_leaf_rows;
        int rem_outer = rem - leaf_rows;

        build_leaf_table(ctx, ctx->nrows - leaf_rows, leaf_rows);
        uint64_t total_outer = 1u;
        for (int i = 0; i < rem_outer; i++) total_outer *= (uint64_t)base;

        ctx->lead = lead;
        ctx->rem_outer = rem_outer;
        ctx->total_outer = total_outer;

        /* Exercise pthread path when nthreads > 1 and (total_outer >= nthreads or lead == 0). */
        int nt = (nthreads > 1 && (total_outer >= (uint64_t)nthreads || lead == 0)) ? nthreads : 1;
        pthread_t threads[MAX_THREADS];
        WorkerArg args[MAX_THREADS];

        if (nt == 1) {
            args[0].ctx = ctx;
            args[0].tid = 0;
            args[0].nthreads = 1;
            enum_worker_fn(&args[0]);
            total_visited += args[0].visited;
            for (int w = 0; w <= ctx->n; w++) proj_counts[w] += args[0].counts[w];
        } else {
            int started = 0;
            for (int t = 0; t < nt; t++) {
                args[t].ctx = ctx;
                args[t].tid = t;
                args[t].nthreads = nt;
                int rc = pthread_create(&threads[t], NULL, enum_worker_fn, &args[t]);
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
                for (int w = 0; w <= ctx->n; w++) proj_counts[w] += args[t].counts[w];
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    /* Expected projective count: (base^nrows - 1) / orbit_mult */
    uint64_t expected_proj = 0u;
    uint64_t pwr = 1u;
    for (int i = 0; i < ctx->nrows; i++) {
        expected_proj += pwr;
        pwr *= (uint64_t)base;
    }
    if (total_visited != expected_proj) {
        fprintf(stderr, "ERROR: projective visited %" PRIu64 " != expected %" PRIu64 "\n",
                total_visited, expected_proj);
        return 3;
    }
    if (proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: zero vector hit in projective enumeration (rank deficiency)\n");
        return 3;
    }

    U128 A[MAX_N + 1];
    A[0] = u128_from_u64(1u);
    U128 sum_A = A[0];
    for (int w = 1; w <= ctx->n; w++) {
        A[w] = u128_mul_small(u128_from_u64(proj_counts[w]), orbit_mult);
        sum_A = u128_add(sum_A, A[w]);
    }
    U128 expected_total = u128_from_u64(1u);
    for (int i = 0; i < ctx->nrows; i++) expected_total = u128_mul_small(expected_total, (uint64_t)base);
    if (sum_A.hi != expected_total.hi || sum_A.lo != expected_total.lo) {
        fprintf(stderr, "ERROR: sum(A_w) mismatch\n");
        return 3;
    }

    if (ctx->mode_f25) {
        printf("{\"mode\":\"f25\",\"n\":%d,\"r\":%d,\"total\":", ctx->n, ctx->nrows);
    } else {
        printf("{\"mode\":\"f5\",\"n\":%d,\"s\":%d,\"total\":", ctx->n, ctx->nrows);
    }
    print_u128(sum_A);
    printf(",\"projective_visited\":%" PRIu64 ",\"elapsed_us\":%" PRIu64 ",\"A\":[",
           total_visited, elapsed_us);
    for (int w = 0; w <= ctx->n; w++) {
        if (w > 0) putchar(',');
        print_u128(A[w]);
    }
    printf("]}\n");
    return finish_stdout();
}

static int run_f25_mode(const char *path, int nthreads) {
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
            if (read_int_token_strict(fp, 0, 24, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(25) entry (or CR/NUL) at (%d,%d)\n", i, j);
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

    /* Verify exact Hermitian self-orthogonality H * (H^{(5)})^T == 0 */
    for (int a = 0; a < r; a++) {
        for (int b = a; b < r; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc = f25_add[acc][f25_mul[H[a][j]][f25_conj[H[b][j]]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT Hermitian self-orthogonal at (%d,%d): %u\n",
                        a, b, (unsigned)acc);
                return 2;
            }
        }
    }
    if (rank_f25(H, r, n) != r) {
        fprintf(stderr, "ERROR: H is rank-deficient over GF(25)\n");
        return 3;
    }

    EnumCtx *ctx = (EnumCtx *)calloc(1u, sizeof(EnumCtx));
    if (!ctx) {
        fprintf(stderr, "ERROR: allocation failed\n");
        return 3;
    }
    ctx->mode_f25 = true;
    ctx->wide = (n > 64);
    ctx->n = n;
    ctx->nrows = r;
    for (int i = 0; i < r; i++) {
        for (int sc = 0; sc < 25; sc++) {
            ctx->f25_mult[i][sc] = encode_f25_row(H[i], n, (uint8_t)sc);
        }
    }
    int rc = run_enum_and_print(ctx, nthreads);
    free(ctx);
    return rc;
}

static int run_f5_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int s = 0, n = 0;
    int rc_s = read_int_token_strict(fp, 1, MAX_S, &s);
    int rc_n = (rc_s == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_s;
    if (rc_s != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL byte) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (s > n) {
        fprintf(stderr, "ERROR: capacity bound violated: s=%d > n=%d\n", s, n);
        fclose(fp);
        return 2;
    }
    uint8_t X[MAX_S][MAX_N];
    uint8_t Z[MAX_S][MAX_N];
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 4, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(5) X entry (or CR/NUL) at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            X[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 4, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(5) Z entry (or CR/NUL) at (%d,%d)\n", i, j);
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

    /* Verify exact GF(5) symplectic isotropy X_a . Z_b - Z_a . X_b == 0 (mod 5) */
    for (int a = 0; a < s; a++) {
        for (int b = a; b < s; b++) {
            unsigned acc = 0u;
            for (int j = 0; j < n; j++) {
                unsigned xz = ((unsigned)X[a][j] * (unsigned)Z[b][j]) % 5u;
                unsigned zx = ((unsigned)Z[a][j] * (unsigned)X[b][j]) % 5u;
                acc = (acc + xz + 5u - zx) % 5u;
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT GF(5)-symplectic isotropic at (%d,%d): %u\n",
                        a, b, acc);
                return 2;
            }
        }
    }
    if (rank_f5(X, Z, s, n) != s) {
        fprintf(stderr, "ERROR: H is rank-deficient over GF(5)\n");
        return 3;
    }

    EnumCtx *ctx = (EnumCtx *)calloc(1u, sizeof(EnumCtx));
    if (!ctx) {
        fprintf(stderr, "ERROR: allocation failed\n");
        return 3;
    }
    ctx->mode_f25 = false;
    ctx->wide = (n > 64);
    ctx->n = n;
    ctx->nrows = s;
    for (int i = 0; i < s; i++) {
        for (int sc = 0; sc < 5; sc++) {
            ctx->f5_mult[i][sc] = encode_f5_row(X[i], Z[i], n, (uint8_t)sc);
        }
    }
    int rc = run_enum_and_print(ctx, nthreads);
    free(ctx);
    return rc;
}

int main(int argc, char **argv) {
    init_f25_tables();
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <matrix_file> [--gf5] [--threads 1..%d]\n", argv[0], MAX_THREADS);
        return 1;
    }
    const char *path = argv[1];
    bool gf5_mode = false;
    int nthreads = 1;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--gf5") == 0) {
            gf5_mode = true;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc || parse_int_strict(argv[i + 1], 1, MAX_THREADS, &nthreads) != 0) {
                fprintf(stderr, "ERROR: invalid --threads argument\n");
                return 1;
            }
            i++;
        } else {
            fprintf(stderr, "ERROR: unknown argument '%s'\n", argv[i]);
            return 1;
        }
    }
    return gf5_mode ? run_f5_mode(path, nthreads) : run_f25_mode(path, nthreads);
}
