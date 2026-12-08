/*
 * Engine 2: Independent 256-Bit Direct Centralizer MITM Solver & Canonical Witness Finder
 * for Binary (q=2, GF(2)-additive & GF(4)-linear) Quantum Stabilizer Codes.
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero MacWilliams transform,
 * zero floats, zero GNU extensions, zero __int128.
 *
 * Independently verifies:
 *   1. Exact commutation (X Z^T + Z X^T == 0 mod 2 for --gf2; H * (H^{(2)})^T == 0 for --gf4).
 *   2. Exact rank (GF(2) rank == s for --gf2; GF(4) rank == r and GF(2) rank == 2*r for --gf4)
 *      via Gaussian elimination / RREF, recording pivot columns for exact stabilizer membership.
 *   3. Exact exhaustive centralizer counts stab_counts[1..max_w] and logical_counts[1..max_w]
 *      across all C(n, w) * 3^w Pauli operators (zero MacWilliams):
 *        w=1: direct 3*n
 *        w=2: direct 9*C(n, 2)
 *        w=3: exact (2 + 1) MITM over sorted single-qubit syndrome table
 *        w=4: exact (2 + 2) MITM over sorted 2-qubit syndrome table (parallelized 1..4 threads)
 *        w=5: exact (3 + 2) MITM over sorted 2-qubit syndrome table (parallelized 1..4 threads)
 *        w=6: exact (3 + 3) MITM over sorted 3-qubit syndrome table (checked capacity <= 2,000,000)
 *   4. Optional canonical minimal-j0 weight-W logical witness (--find-witness W, 1 <= W <= 7),
 *      schedule- and thread-count-independent (--threads 1 == --threads 3) via _Atomic int wit_best_j0
 *      and deterministic lexicographic scanning per j0.
 *
 * Exit codes:
 *   0: success
 *   1: CLI, I/O, stdout write, syntax, CR/CRLF, NUL, trailing-token, or unsupported parameter error
 *   2: non-commuting / non-Hermitian matrix or capacity bound violation
 *   3: rank deficiency, allocation failure, or pthread_create/pthread_join failure
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_N 256
#define MAX_S 26
#define MAX_R 13
#define MAX_THREADS 4
#define MAX_W_ENUM 6
#define MAX_W_WIT 7
#define MAX_PAIR_ENTRIES 300000u
#define MAX_TRIPLE_ENTRIES 2000000u

static const uint8_t f4_mul_tbl[4][4] = {
    {0u, 0u, 0u, 0u},
    {0u, 1u, 2u, 3u},
    {0u, 2u, 3u, 1u},
    {0u, 3u, 1u, 2u}
};
static const uint8_t f4_inv_tbl[4] = {0u, 1u, 3u, 2u};
static const uint8_t f4_conj_tbl[4] = {0u, 1u, 3u, 2u};

static inline int popcount64(uint64_t x) {
    x = x - ((x >> 1u) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2u) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (int)((x * UINT64_C(0x0101010101010101)) >> 56u);
}

static uint64_t monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000) + (uint64_t)(ts.tv_nsec / 1000L);
}

static int finish_stdout(void) {
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}

/* ---------- Strict LF-only ASCII decimal reader ---------- */

typedef struct {
    FILE *fp;
    int err;
} StrictReader;

static int read_next_uint(StrictReader *sr, uint64_t max_val, uint64_t *out) {
    int ch;
    for (;;) {
        ch = fgetc(sr->fp);
        if (ch == EOF) {
            if (ferror(sr->fp)) {
                sr->err = 1;
                return -1;
            }
            return 0;
        }
        if (ch == 0 || ch == '\r') {
            sr->err = 1;
            return -1;
        }
        if (ch == ' ' || ch == '\t' || ch == '\n') {
            continue;
        }
        break;
    }
    if (ch < '0' || ch > '9') {
        sr->err = 1;
        return -1;
    }
    uint64_t val = (uint64_t)(ch - '0');
    if (val > max_val) {
        sr->err = 1;
        return -1;
    }
    for (;;) {
        ch = fgetc(sr->fp);
        if (ch == EOF) {
            if (ferror(sr->fp)) {
                sr->err = 1;
                return -1;
            }
            break;
        }
        if (ch == 0 || ch == '\r') {
            sr->err = 1;
            return -1;
        }
        if (ch == ' ' || ch == '\t' || ch == '\n') {
            break;
        }
        if (ch < '0' || ch > '9') {
            sr->err = 1;
            return -1;
        }
        uint64_t d = (uint64_t)(ch - '0');
        if (d > max_val || val > (max_val - d) / UINT64_C(10)) {
            sr->err = 1;
            return -1;
        }
        val = val * UINT64_C(10) + d;
    }
    if (val > max_val) {
        sr->err = 1;
        return -1;
    }
    *out = val;
    return 1;
}

static int ensure_clean_eof(StrictReader *sr) {
    for (;;) {
        int ch = fgetc(sr->fp);
        if (ch == EOF) {
            return ferror(sr->fp) ? 0 : 1;
        }
        if (ch == ' ' || ch == '\t' || ch == '\n') {
            continue;
        }
        return 0;
    }
}

static int parse_cli_uint(const char *s, uint64_t min_v, uint64_t max_v, uint64_t *out) {
    if (!s || s[0] == '\0') {
        return 0;
    }
    uint64_t val = 0u;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
        uint64_t d = (uint64_t)(s[i] - '0');
        if (d > max_v || val > (max_v - d) / UINT64_C(10)) {
            return 0;
        }
        val = val * UINT64_C(10) + d;
    }
    if (val < min_v || val > max_v) {
        return 0;
    }
    *out = val;
    return 1;
}

/* ---------- 256-bit Symplectic Context & RREF Membership ---------- */

typedef struct {
    uint64_t x[4];
    uint64_t z[4];
} Vec256;

typedef struct {
    int n;
    int s;
    int words;
    int is_gf4;
    int r_gf4;
    Vec256 rref[MAX_S];
    int piv_col[MAX_S];
    /* Pauli encoding: p in {1=X, 2=Z, 3=Y=X+Z} (matches GF(4) 1, 2=w, 3=w^2 via x=p&1, z=(p>>1)&1) */
    uint32_t syn[MAX_N][4];
} CodeCtx;

static inline int vec256_get_col(const Vec256 *v, int n, int col) {
    if (col < n) {
        return (int)((v->x[col >> 6] >> (unsigned)(col & 63)) & UINT64_C(1));
    }
    int q = col - n;
    return (int)((v->z[q >> 6] >> (unsigned)(q & 63)) & UINT64_C(1));
}

static inline void vec256_xor(Vec256 *dst, const Vec256 *src, int words) {
    for (int w = 0; w < words; w++) {
        dst->x[w] ^= src->x[w];
        dst->z[w] ^= src->z[w];
    }
}

static int verify_gf2_symplectic(const Vec256 *rows, int s, int words) {
    for (int i = 0; i < s; i++) {
        for (int k = i + 1; k < s; k++) {
            int par = 0;
            for (int w = 0; w < words; w++) {
                uint64_t ov = (rows[i].x[w] & rows[k].z[w]) ^ (rows[i].z[w] & rows[k].x[w]);
                par ^= popcount64(ov);
            }
            if ((par & 1) != 0) {
                return 0;
            }
        }
    }
    return 1;
}

static int build_rref_and_syndromes(CodeCtx *ctx, const Vec256 *rows) {
    const int n = ctx->n;
    const int s = ctx->s;
    const int words = ctx->words;

    memcpy(ctx->rref, rows, (size_t)s * sizeof(Vec256));
    int cur = 0;
    for (int col = 0; col < 2 * n && cur < s; col++) {
        int piv = -1;
        for (int i = cur; i < s; i++) {
            if (vec256_get_col(&ctx->rref[i], n, col)) {
                piv = i;
                break;
            }
        }
        if (piv < 0) {
            continue;
        }
        if (piv != cur) {
            Vec256 tmp = ctx->rref[cur];
            ctx->rref[cur] = ctx->rref[piv];
            ctx->rref[piv] = tmp;
        }
        for (int i = 0; i < s; i++) {
            if (i != cur && vec256_get_col(&ctx->rref[i], n, col)) {
                vec256_xor(&ctx->rref[i], &ctx->rref[cur], words);
            }
        }
        ctx->piv_col[cur] = col;
        cur++;
    }
    if (cur != s) {
        return 0;
    }

    /* Symplectic syndrome of Pauli (x_j, z_j) on qubit j against row i:
     *   bit i = (x_j & rows[i].z_j) ^ (z_j & rows[i].x_j)
     * So p=1 (X: x_j=1,z_j=0) -> rows[i].z_j; p=2 (Z: x_j=0,z_j=1) -> rows[i].x_j; p=3 (Y) -> xor.
     */
    for (int j = 0; j < n; j++) {
        uint32_t sx = 0u, sz = 0u;
        int w = j >> 6;
        unsigned b = (unsigned)(j & 63);
        for (int i = 0; i < s; i++) {
            if ((rows[i].z[w] >> b) & UINT64_C(1)) {
                sx |= (UINT32_C(1) << (unsigned)i);
            }
            if ((rows[i].x[w] >> b) & UINT64_C(1)) {
                sz |= (UINT32_C(1) << (unsigned)i);
            }
        }
        ctx->syn[j][0] = 0u;
        ctx->syn[j][1] = sx;
        ctx->syn[j][2] = sz;
        ctx->syn[j][3] = sx ^ sz;
    }
    return 1;
}

static int in_stabilizer(const CodeCtx *ctx, int wt, const int *pos, const uint8_t *pauli) {
    Vec256 v;
    memset(&v, 0, sizeof(v));
    for (int t = 0; t < wt; t++) {
        int j = pos[t];
        uint8_t p = pauli[t];
        int w = j >> 6;
        uint64_t mask = UINT64_C(1) << (unsigned)(j & 63);
        if (p & 1u) v.x[w] |= mask;
        if (p & 2u) v.z[w] |= mask;
    }
    const int n = ctx->n;
    const int s = ctx->s;
    const int words = ctx->words;
    for (int i = 0; i < s; i++) {
        if (vec256_get_col(&v, n, ctx->piv_col[i])) {
            vec256_xor(&v, &ctx->rref[i], words);
        }
    }
    uint64_t acc = 0u;
    for (int w = 0; w < words; w++) {
        acc |= v.x[w] | v.z[w];
    }
    return acc == 0u;
}

static int verify_gf4_hso(uint8_t H[MAX_R][MAX_N], int r, int n) {
    for (int i = 0; i < r; i++) {
        for (int k = i; k < r; k++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc ^= f4_mul_tbl[H[i][j]][f4_conj_tbl[H[k][j]]];
            }
            if (acc != 0u) {
                return 0;
            }
        }
    }
    return 1;
}

static int verify_gf4_rank(uint8_t H[MAX_R][MAX_N], int r, int n) {
    uint8_t A[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) {
        memcpy(A[i], H[i], (size_t)n);
    }
    int cur = 0;
    for (int col = 0; col < n && cur < r; col++) {
        int piv = -1;
        for (int i = cur; i < r; i++) {
            if (A[i][col] != 0u) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != cur) {
            for (int j = col; j < n; j++) {
                uint8_t tmp = A[cur][j];
                A[cur][j] = A[piv][j];
                A[piv][j] = tmp;
            }
        }
        uint8_t inv = f4_inv_tbl[A[cur][col]];
        for (int j = col; j < n; j++) {
            A[cur][j] = f4_mul_tbl[A[cur][j]][inv];
        }
        for (int i = cur + 1; i < r; i++) {
            if (A[i][col] != 0u) {
                uint8_t f = A[i][col];
                for (int j = col; j < n; j++) {
                    A[i][j] ^= f4_mul_tbl[f][A[cur][j]];
                }
            }
        }
        cur++;
    }
    return cur == r;
}

/* ---------- Sorted MITM Tables ---------- */

typedef struct {
    uint32_t syn;
    uint16_t j;
    uint8_t p;
} SingleEntry;

typedef struct {
    uint32_t syn;
    uint16_t j0;
    uint16_t j1;
    uint8_t p0;
    uint8_t p1;
} PairEntry;

typedef struct {
    uint32_t syn;
    uint16_t j0;
    uint16_t j1;
    uint16_t j2;
    uint8_t p0;
    uint8_t p1;
    uint8_t p2;
} TripleEntry;

static int cmp_single(const void *a, const void *b) {
    const SingleEntry *x = (const SingleEntry *)a;
    const SingleEntry *y = (const SingleEntry *)b;
    if (x->syn != y->syn) return (x->syn < y->syn) ? -1 : 1;
    if (x->j != y->j) return (x->j < y->j) ? -1 : 1;
    if (x->p != y->p) return (x->p < y->p) ? -1 : 1;
    return 0;
}

static int cmp_pair(const void *a, const void *b) {
    const PairEntry *x = (const PairEntry *)a;
    const PairEntry *y = (const PairEntry *)b;
    if (x->syn != y->syn) return (x->syn < y->syn) ? -1 : 1;
    if (x->j0 != y->j0) return (x->j0 < y->j0) ? -1 : 1;
    if (x->j1 != y->j1) return (x->j1 < y->j1) ? -1 : 1;
    if (x->p0 != y->p0) return (x->p0 < y->p0) ? -1 : 1;
    if (x->p1 != y->p1) return (x->p1 < y->p1) ? -1 : 1;
    return 0;
}

static int cmp_triple(const void *a, const void *b) {
    const TripleEntry *x = (const TripleEntry *)a;
    const TripleEntry *y = (const TripleEntry *)b;
    if (x->syn != y->syn) return (x->syn < y->syn) ? -1 : 1;
    if (x->j0 != y->j0) return (x->j0 < y->j0) ? -1 : 1;
    if (x->j1 != y->j1) return (x->j1 < y->j1) ? -1 : 1;
    if (x->j2 != y->j2) return (x->j2 < y->j2) ? -1 : 1;
    if (x->p0 != y->p0) return (x->p0 < y->p0) ? -1 : 1;
    if (x->p1 != y->p1) return (x->p1 < y->p1) ? -1 : 1;
    if (x->p2 != y->p2) return (x->p2 < y->p2) ? -1 : 1;
    return 0;
}

static size_t lb_single(const SingleEntry *arr, size_t n, uint32_t syn) {
    size_t lo = 0u, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (arr[mid].syn < syn) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

static size_t lb_pair(const PairEntry *arr, size_t n, uint32_t syn) {
    size_t lo = 0u, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (arr[mid].syn < syn) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

static size_t lb_triple(const TripleEntry *arr, size_t n, uint32_t syn) {
    size_t lo = 0u, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (arr[mid].syn < syn) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

/* ---------- Parallel Weight-w Enumeration (w = 4, 5, 6) ---------- */

typedef struct {
    int tid;
    int nthreads;
    int target_w;
    const CodeCtx *ctx;
    const PairEntry *pairs;
    size_t n_pairs;
    const TripleEntry *triples;
    size_t n_triples;
    uint64_t stab_cnt;
    uint64_t log_cnt;
} EnumWorker;

static void *enum_worker_fn(void *arg) {
    EnumWorker *ew = (EnumWorker *)arg;
    const CodeCtx *ctx = ew->ctx;
    const int n = ctx->n;
    const int w = ew->target_w;
    uint64_t sc = 0u, lc = 0u;

    if (w == 4) {
        const PairEntry *pairs = ew->pairs;
        const size_t np = ew->n_pairs;
        for (int i = ew->tid; i < n - 3; i += ew->nthreads) {
            for (int j = i + 1; j < n - 2; j++) {
                for (uint8_t pi = 1u; pi <= 3u; pi++) {
                    uint32_t si = ctx->syn[i][pi];
                    for (uint8_t pj = 1u; pj <= 3u; pj++) {
                        uint32_t s_ij = si ^ ctx->syn[j][pj];
                        size_t idx = lb_pair(pairs, np, s_ij);
                        while (idx < np && pairs[idx].syn == s_ij) {
                            if ((int)pairs[idx].j0 > j) {
                                int pos[4] = {i, j, (int)pairs[idx].j0, (int)pairs[idx].j1};
                                uint8_t pa[4] = {pi, pj, pairs[idx].p0, pairs[idx].p1};
                                if (in_stabilizer(ctx, 4, pos, pa)) sc++;
                                else lc++;
                            }
                            idx++;
                        }
                    }
                }
            }
        }
    } else if (w == 5) {
        const PairEntry *pairs = ew->pairs;
        const size_t np = ew->n_pairs;
        for (int i = ew->tid; i < n - 4; i += ew->nthreads) {
            for (int j = i + 1; j < n - 3; j++) {
                for (int k = j + 1; k < n - 2; k++) {
                    for (uint8_t pi = 1u; pi <= 3u; pi++) {
                        uint32_t si = ctx->syn[i][pi];
                        for (uint8_t pj = 1u; pj <= 3u; pj++) {
                            uint32_t sij = si ^ ctx->syn[j][pj];
                            for (uint8_t pk = 1u; pk <= 3u; pk++) {
                                uint32_t sijk = sij ^ ctx->syn[k][pk];
                                size_t idx = lb_pair(pairs, np, sijk);
                                while (idx < np && pairs[idx].syn == sijk) {
                                    if ((int)pairs[idx].j0 > k) {
                                        int pos[5] = {i, j, k, (int)pairs[idx].j0, (int)pairs[idx].j1};
                                        uint8_t pa[5] = {pi, pj, pk, pairs[idx].p0, pairs[idx].p1};
                                        if (in_stabilizer(ctx, 5, pos, pa)) sc++;
                                        else lc++;
                                    }
                                    idx++;
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if (w == 6) {
        const TripleEntry *triples = ew->triples;
        const size_t nt = ew->n_triples;
        for (int i = ew->tid; i < n - 5; i += ew->nthreads) {
            for (int j = i + 1; j < n - 4; j++) {
                for (int k = j + 1; k < n - 3; k++) {
                    for (uint8_t pi = 1u; pi <= 3u; pi++) {
                        uint32_t si = ctx->syn[i][pi];
                        for (uint8_t pj = 1u; pj <= 3u; pj++) {
                            uint32_t sij = si ^ ctx->syn[j][pj];
                            for (uint8_t pk = 1u; pk <= 3u; pk++) {
                                uint32_t sijk = sij ^ ctx->syn[k][pk];
                                size_t idx = lb_triple(triples, nt, sijk);
                                while (idx < nt && triples[idx].syn == sijk) {
                                    if ((int)triples[idx].j0 > k) {
                                        int pos[6] = {
                                            i, j, k,
                                            (int)triples[idx].j0, (int)triples[idx].j1, (int)triples[idx].j2
                                        };
                                        uint8_t pa[6] = {
                                            pi, pj, pk,
                                            triples[idx].p0, triples[idx].p1, triples[idx].p2
                                        };
                                        if (in_stabilizer(ctx, 6, pos, pa)) sc++;
                                        else lc++;
                                    }
                                    idx++;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    ew->stab_cnt = sc;
    ew->log_cnt = lc;
    return NULL;
}

static int run_parallel_enum(
    int nthreads,
    int w,
    const CodeCtx *ctx,
    const PairEntry *pairs,
    size_t n_pairs,
    const TripleEntry *triples,
    size_t n_triples,
    uint64_t *out_stab,
    uint64_t *out_log
) {
    EnumWorker workers[MAX_THREADS];
    pthread_t tids[MAX_THREADS];
    for (int t = 0; t < nthreads; t++) {
        memset(&workers[t], 0, sizeof(workers[t]));
        workers[t].tid = t;
        workers[t].nthreads = nthreads;
        workers[t].target_w = w;
        workers[t].ctx = ctx;
        workers[t].pairs = pairs;
        workers[t].n_pairs = n_pairs;
        workers[t].triples = triples;
        workers[t].n_triples = n_triples;
    }
    if (nthreads == 1) {
        enum_worker_fn(&workers[0]);
    } else {
        int spawned = 0;
        for (int t = 0; t < nthreads; t++) {
            int rc = pthread_create(&tids[t], NULL, enum_worker_fn, &workers[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed for enum w=%d (thread %d, rc=%d)\n", w, t, rc);
                int join_err = 0;
                for (int j = 0; j < spawned; j++) {
                    if (pthread_join(tids[j], NULL) != 0) join_err = 1;
                }
                if (join_err) _Exit(3);
                return 3;
            }
            spawned++;
        }
        int join_err = 0;
        for (int t = 0; t < spawned; t++) {
            if (pthread_join(tids[t], NULL) != 0) {
                fprintf(stderr, "ERROR: pthread_join failed for enum w=%d (thread %d)\n", w, t);
                join_err = 1;
            }
        }
        if (join_err) _Exit(3);
    }
    uint64_t sc = 0u, lc = 0u;
    for (int t = 0; t < nthreads; t++) {
        sc += workers[t].stab_cnt;
        lc += workers[t].log_cnt;
    }
    *out_stab = sc;
    *out_log = lc;
    return 0;
}

/* ---------- Schedule-Independent Canonical Witness Finder ---------- */

typedef struct {
    int found;
    int w;
    int pos[MAX_W_WIT];
    uint8_t pauli[MAX_W_WIT];
} Witness;

typedef struct {
    int tid;
    int nthreads;
    int target_w;
    const CodeCtx *ctx;
    const SingleEntry *singles;
    size_t n_singles;
    const PairEntry *pairs;
    size_t n_pairs;
    const TripleEntry *triples;
    size_t n_triples;
    _Atomic int *best_j0;
    Witness wit;
} WitWorker;

static void record_witness(WitWorker *ww, int j0, int w, const int *pos, const uint8_t *pa) {
    ww->wit.found = 1;
    ww->wit.w = w;
    for (int t = 0; t < w; t++) {
        ww->wit.pos[t] = pos[t];
        ww->wit.pauli[t] = pa[t];
    }
    int cur = atomic_load_explicit(ww->best_j0, memory_order_relaxed);
    while (j0 < cur && !atomic_compare_exchange_weak_explicit(
               ww->best_j0, &cur, j0, memory_order_release, memory_order_relaxed)) {
    }
}

static void *wit_worker_fn(void *arg) {
    WitWorker *ww = (WitWorker *)arg;
    const CodeCtx *ctx = ww->ctx;
    const int n = ctx->n;
    const int w = ww->target_w;

    for (int j0 = ww->tid; j0 <= n - w; j0 += ww->nthreads) {
        if (j0 >= atomic_load_explicit(ww->best_j0, memory_order_acquire)) {
            break;
        }
        int found_this_j0 = 0;

        if (w == 1) {
            for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                if (ctx->syn[j0][p0] == 0u) {
                    int pos[1] = {j0};
                    uint8_t pa[1] = {p0};
                    if (!in_stabilizer(ctx, 1, pos, pa)) {
                        record_witness(ww, j0, 1, pos, pa);
                        found_this_j0 = 1;
                    }
                }
            }
        } else if (w == 2) {
            for (int j1 = j0 + 1; j1 < n && !found_this_j0; j1++) {
                for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                    for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                        if ((ctx->syn[j0][p0] ^ ctx->syn[j1][p1]) == 0u) {
                            int pos[2] = {j0, j1};
                            uint8_t pa[2] = {p0, p1};
                            if (!in_stabilizer(ctx, 2, pos, pa)) {
                                record_witness(ww, j0, 2, pos, pa);
                                found_this_j0 = 1;
                            }
                        }
                    }
                }
            }
        } else if (w == 3) {
            const SingleEntry *singles = ww->singles;
            const size_t ns = ww->n_singles;
            for (int j1 = j0 + 1; j1 < n - 1 && !found_this_j0; j1++) {
                for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                    uint32_t s0 = ctx->syn[j0][p0];
                    for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                        uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                        size_t idx = lb_single(singles, ns, s01);
                        while (idx < ns && singles[idx].syn == s01) {
                            if ((int)singles[idx].j > j1) {
                                int pos[3] = {j0, j1, (int)singles[idx].j};
                                uint8_t pa[3] = {p0, p1, singles[idx].p};
                                if (!in_stabilizer(ctx, 3, pos, pa)) {
                                    record_witness(ww, j0, 3, pos, pa);
                                    found_this_j0 = 1;
                                    break;
                                }
                            }
                            idx++;
                        }
                    }
                }
            }
        } else if (w == 4) {
            const PairEntry *pairs = ww->pairs;
            const size_t np = ww->n_pairs;
            for (int j1 = j0 + 1; j1 < n - 2 && !found_this_j0; j1++) {
                for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                    uint32_t s0 = ctx->syn[j0][p0];
                    for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                        uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                        size_t idx = lb_pair(pairs, np, s01);
                        while (idx < np && pairs[idx].syn == s01) {
                            if ((int)pairs[idx].j0 > j1) {
                                int pos[4] = {j0, j1, (int)pairs[idx].j0, (int)pairs[idx].j1};
                                uint8_t pa[4] = {p0, p1, pairs[idx].p0, pairs[idx].p1};
                                if (!in_stabilizer(ctx, 4, pos, pa)) {
                                    record_witness(ww, j0, 4, pos, pa);
                                    found_this_j0 = 1;
                                    break;
                                }
                            }
                            idx++;
                        }
                    }
                }
            }
        } else if (w == 5) {
            const PairEntry *pairs = ww->pairs;
            const size_t np = ww->n_pairs;
            for (int j1 = j0 + 1; j1 < n - 3 && !found_this_j0; j1++) {
                if (j0 >= atomic_load_explicit(ww->best_j0, memory_order_relaxed)) break;
                for (int j2 = j1 + 1; j2 < n - 2 && !found_this_j0; j2++) {
                    for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                        uint32_t s0 = ctx->syn[j0][p0];
                        for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                            uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                            for (uint8_t p2 = 1u; p2 <= 3u && !found_this_j0; p2++) {
                                uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                size_t idx = lb_pair(pairs, np, s012);
                                while (idx < np && pairs[idx].syn == s012) {
                                    if ((int)pairs[idx].j0 > j2) {
                                        int pos[5] = {j0, j1, j2, (int)pairs[idx].j0, (int)pairs[idx].j1};
                                        uint8_t pa[5] = {p0, p1, p2, pairs[idx].p0, pairs[idx].p1};
                                        if (!in_stabilizer(ctx, 5, pos, pa)) {
                                            record_witness(ww, j0, 5, pos, pa);
                                            found_this_j0 = 1;
                                            break;
                                        }
                                    }
                                    idx++;
                                }
                            }
                        }
                    }
                }
            }
        } else if (w == 6) {
            const PairEntry *pairs = ww->pairs;
            const size_t np = ww->n_pairs;
            for (int j1 = j0 + 1; j1 < n - 4 && !found_this_j0; j1++) {
                if (j0 >= atomic_load_explicit(ww->best_j0, memory_order_relaxed)) break;
                for (int j2 = j1 + 1; j2 < n - 3 && !found_this_j0; j2++) {
                    for (int j3 = j2 + 1; j3 < n - 2 && !found_this_j0; j3++) {
                        for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                            uint32_t s0 = ctx->syn[j0][p0];
                            for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                                uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                                for (uint8_t p2 = 1u; p2 <= 3u && !found_this_j0; p2++) {
                                    uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                    for (uint8_t p3 = 1u; p3 <= 3u && !found_this_j0; p3++) {
                                        uint32_t s0123 = s012 ^ ctx->syn[j3][p3];
                                        size_t idx = lb_pair(pairs, np, s0123);
                                        while (idx < np && pairs[idx].syn == s0123) {
                                            if ((int)pairs[idx].j0 > j3) {
                                                int pos[6] = {
                                                    j0, j1, j2, j3,
                                                    (int)pairs[idx].j0, (int)pairs[idx].j1
                                                };
                                                uint8_t pa[6] = {
                                                    p0, p1, p2, p3,
                                                    pairs[idx].p0, pairs[idx].p1
                                                };
                                                if (!in_stabilizer(ctx, 6, pos, pa)) {
                                                    record_witness(ww, j0, 6, pos, pa);
                                                    found_this_j0 = 1;
                                                    break;
                                                }
                                            }
                                            idx++;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if (w == 7) {
            const TripleEntry *triples = ww->triples;
            const size_t nt = ww->n_triples;
            for (int j1 = j0 + 1; j1 < n - 5 && !found_this_j0; j1++) {
                if (j0 >= atomic_load_explicit(ww->best_j0, memory_order_relaxed)) break;
                for (int j2 = j1 + 1; j2 < n - 4 && !found_this_j0; j2++) {
                    for (int j3 = j2 + 1; j3 < n - 3 && !found_this_j0; j3++) {
                        for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                            uint32_t s0 = ctx->syn[j0][p0];
                            for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                                uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                                for (uint8_t p2 = 1u; p2 <= 3u && !found_this_j0; p2++) {
                                    uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                    for (uint8_t p3 = 1u; p3 <= 3u && !found_this_j0; p3++) {
                                        uint32_t s0123 = s012 ^ ctx->syn[j3][p3];
                                        size_t idx = lb_triple(triples, nt, s0123);
                                        while (idx < nt && triples[idx].syn == s0123) {
                                            if ((int)triples[idx].j0 > j3) {
                                                int pos[7] = {
                                                    j0, j1, j2, j3,
                                                    (int)triples[idx].j0, (int)triples[idx].j1, (int)triples[idx].j2
                                                };
                                                uint8_t pa[7] = {
                                                    p0, p1, p2, p3,
                                                    triples[idx].p0, triples[idx].p1, triples[idx].p2
                                                };
                                                if (!in_stabilizer(ctx, 7, pos, pa)) {
                                                    record_witness(ww, j0, 7, pos, pa);
                                                    found_this_j0 = 1;
                                                    break;
                                                }
                                            }
                                            idx++;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (found_this_j0) {
            break;
        }
    }
    return NULL;
}

static int run_witness_search(
    int nthreads,
    int w,
    const CodeCtx *ctx,
    const SingleEntry *singles,
    size_t n_singles,
    const PairEntry *pairs,
    size_t n_pairs,
    const TripleEntry *triples,
    size_t n_triples,
    Witness *out_wit
) {
    _Atomic int best_j0;
    atomic_init(&best_j0, INT_MAX);
    WitWorker workers[MAX_THREADS];
    pthread_t tids[MAX_THREADS];
    for (int t = 0; t < nthreads; t++) {
        memset(&workers[t], 0, sizeof(workers[t]));
        workers[t].tid = t;
        workers[t].nthreads = nthreads;
        workers[t].target_w = w;
        workers[t].ctx = ctx;
        workers[t].singles = singles;
        workers[t].n_singles = n_singles;
        workers[t].pairs = pairs;
        workers[t].n_pairs = n_pairs;
        workers[t].triples = triples;
        workers[t].n_triples = n_triples;
        workers[t].best_j0 = &best_j0;
    }
    if (nthreads == 1) {
        wit_worker_fn(&workers[0]);
    } else {
        int spawned = 0;
        for (int t = 0; t < nthreads; t++) {
            int rc = pthread_create(&tids[t], NULL, wit_worker_fn, &workers[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed for witness w=%d (thread %d, rc=%d)\n", w, t, rc);
                int join_err = 0;
                for (int j = 0; j < spawned; j++) {
                    if (pthread_join(tids[j], NULL) != 0) join_err = 1;
                }
                if (join_err) _Exit(3);
                return 3;
            }
            spawned++;
        }
        int join_err = 0;
        for (int t = 0; t < spawned; t++) {
            if (pthread_join(tids[t], NULL) != 0) {
                fprintf(stderr, "ERROR: pthread_join failed for witness w=%d (thread %d)\n", w, t);
                join_err = 1;
            }
        }
        if (join_err) _Exit(3);
    }

    memset(out_wit, 0, sizeof(*out_wit));
    int best_idx = -1;
    int best_j = INT_MAX;
    for (int t = 0; t < nthreads; t++) {
        if (workers[t].wit.found && workers[t].wit.pos[0] < best_j) {
            best_j = workers[t].wit.pos[0];
            best_idx = t;
        }
    }
    if (best_idx >= 0) {
        *out_wit = workers[best_idx].wit;
    }
    return 0;
}

/* ---------- Main Driver ---------- */

int main(int argc, char **argv) {
    int mode_gf2 = 0;
    int mode_gf4 = 0;
    int seen_threads = 0;
    int seen_max_w = 0;
    int seen_wit = 0;
    int nthreads = 1;
    int max_w = 0;
    int wit_w = 0;
    const char *path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf2") == 0) {
            if (mode_gf2 || mode_gf4) {
                fprintf(stderr, "ERROR: duplicate or conflicting mode flag\n");
                return 1;
            }
            mode_gf2 = 1;
        } else if (strcmp(argv[i], "--gf4") == 0) {
            if (mode_gf2 || mode_gf4) {
                fprintf(stderr, "ERROR: duplicate or conflicting mode flag\n");
                return 1;
            }
            mode_gf4 = 1;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (seen_threads || i + 1 >= argc) {
                fprintf(stderr, "ERROR: duplicate or missing value for --threads\n");
                return 1;
            }
            uint64_t tv = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_THREADS, &tv)) {
                fprintf(stderr, "ERROR: invalid --threads value\n");
                return 1;
            }
            nthreads = (int)tv;
            seen_threads = 1;
        } else if (strcmp(argv[i], "--max-w") == 0) {
            if (seen_max_w || i + 1 >= argc) {
                fprintf(stderr, "ERROR: duplicate or missing value for --max-w\n");
                return 1;
            }
            uint64_t wv = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_W_ENUM, &wv)) {
                fprintf(stderr, "ERROR: invalid --max-w value (supported: 1..%d)\n", MAX_W_ENUM);
                return 1;
            }
            max_w = (int)wv;
            seen_max_w = 1;
        } else if (strcmp(argv[i], "--find-witness") == 0) {
            if (seen_wit || i + 1 >= argc) {
                fprintf(stderr, "ERROR: duplicate or missing value for --find-witness\n");
                return 1;
            }
            uint64_t wv = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_W_WIT, &wv)) {
                fprintf(stderr, "ERROR: invalid --find-witness value (supported: 1..%d)\n", MAX_W_WIT);
                return 1;
            }
            wit_w = (int)wv;
            seen_wit = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ERROR: unknown flag %s\n", argv[i]);
            return 1;
        } else {
            if (path != NULL) {
                fprintf(stderr, "ERROR: unexpected extra positional argument %s\n", argv[i]);
                return 1;
            }
            path = argv[i];
        }
    }

    if (path == NULL || !seen_max_w) {
        fprintf(stderr, "Usage: %s [--gf2 | --gf4] --max-w 1..6 [--find-witness 1..7] [--threads 1..4] <matrix_file>\n", argv[0]);
        return 1;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    StrictReader sr = {fp, 0};
    CodeCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    Vec256 rows[MAX_S];
    memset(rows, 0, sizeof(rows));

    if (mode_gf4) {
        uint64_t r_u = 0u, n_u = 0u;
        if (read_next_uint(&sr, MAX_R, &r_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
            fclose(fp);
            fprintf(stderr, "ERROR: invalid header (r, n) in %s\n", path);
            return 1;
        }
        int r = (int)r_u;
        int n = (int)n_u;
        if (r < 1 || r > MAX_R || n < 2 || n > MAX_N || 2 * r > n) {
            fclose(fp);
            fprintf(stderr, "ERROR: invalid GF(4) dimensions r=%d n=%d\n", r, n);
            return 1;
        }
        uint8_t H[MAX_R][MAX_N];
        memset(H, 0, sizeof(H));
        for (int i = 0; i < r; i++) {
            for (int j = 0; j < n; j++) {
                uint64_t v = 0u;
                if (read_next_uint(&sr, 3u, &v) != 1) {
                    fclose(fp);
                    fprintf(stderr, "ERROR: invalid GF(4) entry at (%d, %d)\n", i, j);
                    return 1;
                }
                H[i][j] = (uint8_t)v;
            }
        }
        if (!ensure_clean_eof(&sr)) {
            fclose(fp);
            fprintf(stderr, "ERROR: trailing data or read error in %s\n", path);
            return 1;
        }
        fclose(fp);

        if (!verify_gf4_hso(H, r, n)) {
            fprintf(stderr, "ERROR: matrix fails GF(4) Hermitian self-orthogonality\n");
            return 2;
        }
        if (!verify_gf4_rank(H, r, n)) {
            fprintf(stderr, "ERROR: matrix is rank-deficient over GF(4)\n");
            return 3;
        }
        ctx.n = n;
        ctx.s = 2 * r;
        ctx.words = (n + 63) / 64;
        ctx.is_gf4 = 1;
        ctx.r_gf4 = r;
        for (int i = 0; i < r; i++) {
            for (int j = 0; j < n; j++) {
                uint8_t v = H[i][j];
                uint8_t vw = f4_mul_tbl[2][v];
                int w = j >> 6;
                uint64_t mask = UINT64_C(1) << (unsigned)(j & 63);
                if (v & 1u) rows[2 * i].x[w] |= mask;
                if (v & 2u) rows[2 * i].z[w] |= mask;
                if (vw & 1u) rows[2 * i + 1].x[w] |= mask;
                if (vw & 2u) rows[2 * i + 1].z[w] |= mask;
            }
        }
        if (!verify_gf2_symplectic(rows, ctx.s, ctx.words)) {
            fprintf(stderr, "ERROR: converted GF(4) matrix fails GF(2) symplectic check\n");
            return 2;
        }
    } else {
        uint64_t s_u = 0u, n_u = 0u;
        if (read_next_uint(&sr, MAX_S, &s_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
            fclose(fp);
            fprintf(stderr, "ERROR: invalid header (s, n) in %s\n", path);
            return 1;
        }
        int s = (int)s_u;
        int n = (int)n_u;
        if (s < 1 || s > MAX_S || n < 1 || n > MAX_N || s > n) {
            fclose(fp);
            fprintf(stderr, "ERROR: invalid GF(2) dimensions s=%d n=%d\n", s, n);
            return 1;
        }
        for (int i = 0; i < s; i++) {
            for (int j = 0; j < n; j++) {
                uint64_t v = 0u;
                if (read_next_uint(&sr, 1u, &v) != 1) {
                    fclose(fp);
                    fprintf(stderr, "ERROR: invalid X entry at (%d, %d)\n", i, j);
                    return 1;
                }
                if (v) rows[i].x[j >> 6] |= (UINT64_C(1) << (unsigned)(j & 63));
            }
            for (int j = 0; j < n; j++) {
                uint64_t v = 0u;
                if (read_next_uint(&sr, 1u, &v) != 1) {
                    fclose(fp);
                    fprintf(stderr, "ERROR: invalid Z entry at (%d, %d)\n", i, j);
                    return 1;
                }
                if (v) rows[i].z[j >> 6] |= (UINT64_C(1) << (unsigned)(j & 63));
            }
        }
        if (!ensure_clean_eof(&sr)) {
            fclose(fp);
            fprintf(stderr, "ERROR: trailing data or read error in %s\n", path);
            return 1;
        }
        fclose(fp);

        ctx.n = n;
        ctx.s = s;
        ctx.words = (n + 63) / 64;
        ctx.is_gf4 = 0;
        if (!verify_gf2_symplectic(rows, ctx.s, ctx.words)) {
            fprintf(stderr, "ERROR: matrix fails GF(2) symplectic commutation\n");
            return 2;
        }
    }

    if (max_w > ctx.n || (seen_wit && wit_w > ctx.n)) {
        fprintf(stderr, "ERROR: requested weight exceeds block length n=%d\n", ctx.n);
        return 1;
    }

    if (!build_rref_and_syndromes(&ctx, rows)) {
        fprintf(stderr, "ERROR: matrix is rank-deficient over GF(2)\n");
        return 3;
    }

    int need_singles = (max_w >= 3) || (seen_wit && wit_w == 3);
    int need_pairs = (max_w >= 4) || (seen_wit && (wit_w == 4 || wit_w == 5 || wit_w == 6));
    int need_triples = (max_w >= 6) || (seen_wit && wit_w == 7);

    uint64_t t0 = monotonic_us();
    SingleEntry *singles = NULL;
    size_t n_singles = 0u;
    PairEntry *pairs = NULL;
    size_t n_pairs = 0u;
    TripleEntry *triples = NULL;
    size_t n_triples = 0u;

    if (need_singles) {
        n_singles = (size_t)(3 * ctx.n);
        singles = (SingleEntry *)malloc(n_singles * sizeof(SingleEntry));
        if (!singles) {
            fprintf(stderr, "ERROR: allocation failed for single-qubit table\n");
            return 3;
        }
        size_t pos = 0u;
        for (int j = 0; j < ctx.n; j++) {
            for (uint8_t p = 1u; p <= 3u; p++) {
                singles[pos].syn = ctx.syn[j][p];
                singles[pos].j = (uint16_t)j;
                singles[pos].p = p;
                pos++;
            }
        }
        qsort(singles, n_singles, sizeof(SingleEntry), cmp_single);
    }

    if (need_pairs) {
        uint64_t cnt_u = UINT64_C(9) * ((uint64_t)ctx.n * (uint64_t)(ctx.n - 1) / UINT64_C(2));
        if (cnt_u > (uint64_t)MAX_PAIR_ENTRIES) {
            free(singles);
            fprintf(stderr, "ERROR: pair table size %" PRIu64 " exceeds safe capacity bound %u\n",
                    cnt_u, MAX_PAIR_ENTRIES);
            return 2;
        }
        n_pairs = (size_t)cnt_u;
        pairs = (PairEntry *)malloc(n_pairs * sizeof(PairEntry));
        if (!pairs) {
            free(singles);
            fprintf(stderr, "ERROR: allocation failed for pair table\n");
            return 3;
        }
        size_t pos = 0u;
        for (int i = 0; i < ctx.n; i++) {
            for (int j = i + 1; j < ctx.n; j++) {
                for (uint8_t pi = 1u; pi <= 3u; pi++) {
                    uint32_t si = ctx.syn[i][pi];
                    for (uint8_t pj = 1u; pj <= 3u; pj++) {
                        pairs[pos].syn = si ^ ctx.syn[j][pj];
                        pairs[pos].j0 = (uint16_t)i;
                        pairs[pos].j1 = (uint16_t)j;
                        pairs[pos].p0 = pi;
                        pairs[pos].p1 = pj;
                        pos++;
                    }
                }
            }
        }
        qsort(pairs, n_pairs, sizeof(PairEntry), cmp_pair);
    }

    if (need_triples) {
        uint64_t n64 = (uint64_t)ctx.n;
        uint64_t cnt_u = UINT64_C(27) * (n64 * (n64 - 1u) * (n64 - 2u) / UINT64_C(6));
        if (cnt_u > (uint64_t)MAX_TRIPLE_ENTRIES) {
            free(pairs);
            free(singles);
            fprintf(stderr, "ERROR: triple table size %" PRIu64 " exceeds safe capacity bound %u\n",
                    cnt_u, MAX_TRIPLE_ENTRIES);
            return 2;
        }
        n_triples = (size_t)cnt_u;
        triples = (TripleEntry *)malloc(n_triples * sizeof(TripleEntry));
        if (!triples) {
            free(pairs);
            free(singles);
            fprintf(stderr, "ERROR: allocation failed for triple table\n");
            return 3;
        }
        size_t pos = 0u;
        for (int i = 0; i < ctx.n; i++) {
            for (int j = i + 1; j < ctx.n; j++) {
                for (int k = j + 1; k < ctx.n; k++) {
                    for (uint8_t pi = 1u; pi <= 3u; pi++) {
                        uint32_t si = ctx.syn[i][pi];
                        for (uint8_t pj = 1u; pj <= 3u; pj++) {
                            uint32_t sij = si ^ ctx.syn[j][pj];
                            for (uint8_t pk = 1u; pk <= 3u; pk++) {
                                triples[pos].syn = sij ^ ctx.syn[k][pk];
                                triples[pos].j0 = (uint16_t)i;
                                triples[pos].j1 = (uint16_t)j;
                                triples[pos].j2 = (uint16_t)k;
                                triples[pos].p0 = pi;
                                triples[pos].p1 = pj;
                                triples[pos].p2 = pk;
                                pos++;
                            }
                        }
                    }
                }
            }
        }
        qsort(triples, n_triples, sizeof(TripleEntry), cmp_triple);
    }

    uint64_t stab_cnt[MAX_W_ENUM + 1];
    uint64_t log_cnt[MAX_W_ENUM + 1];
    memset(stab_cnt, 0, sizeof(stab_cnt));
    memset(log_cnt, 0, sizeof(log_cnt));

    /* w = 1 */
    if (max_w >= 1) {
        for (int i = 0; i < ctx.n; i++) {
            for (uint8_t p = 1u; p <= 3u; p++) {
                if (ctx.syn[i][p] == 0u) {
                    int pos[1] = {i};
                    uint8_t pa[1] = {p};
                    if (in_stabilizer(&ctx, 1, pos, pa)) stab_cnt[1]++;
                    else log_cnt[1]++;
                }
            }
        }
    }
    /* w = 2 */
    if (max_w >= 2) {
        for (int i = 0; i < ctx.n; i++) {
            for (int j = i + 1; j < ctx.n; j++) {
                for (uint8_t pi = 1u; pi <= 3u; pi++) {
                    for (uint8_t pj = 1u; pj <= 3u; pj++) {
                        if ((ctx.syn[i][pi] ^ ctx.syn[j][pj]) == 0u) {
                            int pos[2] = {i, j};
                            uint8_t pa[2] = {pi, pj};
                            if (in_stabilizer(&ctx, 2, pos, pa)) stab_cnt[2]++;
                            else log_cnt[2]++;
                        }
                    }
                }
            }
        }
    }
    /* w = 3 */
    if (max_w >= 3) {
        for (int i = 0; i < ctx.n - 2; i++) {
            for (int j = i + 1; j < ctx.n - 1; j++) {
                for (uint8_t pi = 1u; pi <= 3u; pi++) {
                    uint32_t si = ctx.syn[i][pi];
                    for (uint8_t pj = 1u; pj <= 3u; pj++) {
                        uint32_t sij = si ^ ctx.syn[j][pj];
                        size_t idx = lb_single(singles, n_singles, sij);
                        while (idx < n_singles && singles[idx].syn == sij) {
                            if ((int)singles[idx].j > j) {
                                int pos[3] = {i, j, (int)singles[idx].j};
                                uint8_t pa[3] = {pi, pj, singles[idx].p};
                                if (in_stabilizer(&ctx, 3, pos, pa)) stab_cnt[3]++;
                                else log_cnt[3]++;
                            }
                            idx++;
                        }
                    }
                }
            }
        }
    }
    /* w = 4..max_w (parallel MITM) */
    for (int w = 4; w <= max_w; w++) {
        int rc = run_parallel_enum(
            nthreads, w, &ctx, pairs, n_pairs, triples, n_triples, &stab_cnt[w], &log_cnt[w]
        );
        if (rc != 0) {
            free(triples);
            free(pairs);
            free(singles);
            return rc;
        }
    }

    Witness wit;
    memset(&wit, 0, sizeof(wit));
    if (seen_wit) {
        int rc = run_witness_search(
            nthreads, wit_w, &ctx, singles, n_singles, pairs, n_pairs, triples, n_triples, &wit
        );
        if (rc != 0) {
            free(triples);
            free(pairs);
            free(singles);
            return rc;
        }
    }

    uint64_t elapsed_us = monotonic_us() - t0;

    printf("{\"mode\":\"%s\",\"n\":%d,\"s\":%d,\"k\":%d,\"max_w\":%d,\"elapsed_us\":%" PRIu64
           ",\"stab_counts\":[",
           ctx.is_gf4 ? "gf4" : "gf2", ctx.n, ctx.s, ctx.n - ctx.s, max_w, elapsed_us);
    for (int w = 1; w <= max_w; w++) {
        printf("%s%" PRIu64, (w > 1 ? "," : ""), stab_cnt[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        printf("%s%" PRIu64, (w > 1 ? "," : ""), log_cnt[w]);
    }
    printf("]");
    if (seen_wit) {
        if (wit.found) {
            printf(",\"witness\":{\"w\":%d,\"pos\":[", wit.w);
            for (int t = 0; t < wit.w; t++) {
                printf("%s%d", (t ? "," : ""), wit.pos[t]);
            }
            printf("],\"pauli\":[");
            for (int t = 0; t < wit.w; t++) {
                printf("%s%u", (t ? "," : ""), (unsigned)wit.pauli[t]);
            }
            printf("]}");
        } else {
            printf(",\"witness\":null");
        }
    }
    printf("}\n");

    free(triples);
    free(pairs);
    free(singles);
    return finish_stdout();
}
