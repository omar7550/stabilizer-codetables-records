/*
 * Engine 2: Independent 256-Bit Direct Centralizer MITM Solver & Canonical Witness Finder
 * for Binary (q=2, GF(2)-additive & GF(4)-linear) Quantum Stabilizer Codes (Phase 10, d = 6..8).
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
 *      across all C(n, w) * 3^w Pauli operators (zero MacWilliams, up to s <= 28, r <= 14):
 *        w=1: direct 3*n
 *        w=2: direct 9*C(n, 2)
 *        w=3: exact (2 + 1) MITM over sorted single-qubit syndrome table
 *        w=4: exact (2 + 2) MITM over sorted 2-qubit syndrome table (parallelized 1..4 threads)
 *        w=5: exact (3 + 2) MITM over sorted 2-qubit syndrome table (parallelized 1..4 threads)
 *        w=6: exact (3 + 3) MITM over compact 64-bit packed 3-qubit syndrome table (projective in --gf4)
 *        w=7: exact (4 + 3) MITM over compact 64-bit packed 3-qubit syndrome table (projective in --gf4)
 *   4. Optional canonical minimal-j0 weight-W logical witness (--find-witness W, 1 <= W <= 8),
 *      schedule- and thread-count-independent (--threads 1 == --threads 2 == --threads 4) via
 *      _Atomic int best_j0 and deterministic per-j0 lexicographic scanning.
 *
 * Exit codes:
 *   0: success
 *   1: CLI, I/O, stdout write, syntax, CR/CRLF, NUL, trailing-token, or unsupported parameter error
 *   2: non-commuting / non-Hermitian matrix or capacity bound violation
 *   3: rank deficiency, allocation failure, worker-completion failure, or pthread failure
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
#define MAX_S 28
#define MAX_R 14
#define MAX_THREADS 4
#define MAX_W_ENUM 7
#define MAX_W_WIT 8
#define MAX_PAIR_ENTRIES 300000u
#define MAX_TRIPLE_ENTRIES 25000000u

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

/* ---------- 256-bit 2-bitplane vector & algebra ---------- */

typedef struct {
    uint64_t x[4];
    uint64_t z[4];
} Vec256;

static inline void vec256_xor_inplace(Vec256 *dst, const Vec256 *src, int words) {
    for (int w = 0; w < words; w++) {
        dst->x[w] ^= src->x[w];
        dst->z[w] ^= src->z[w];
    }
}

static inline int gf2_col_bit(const Vec256 *row, int n, int col) {
    if (col < n) {
        return (int)((row->x[col >> 6] >> (unsigned)(col & 63)) & UINT64_C(1));
    }
    int q = col - n;
    return (int)((row->z[q >> 6] >> (unsigned)(q & 63)) & UINT64_C(1));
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

static int verify_gf4_hso(uint8_t H[MAX_R][MAX_N], int r, int n) {
    for (int i = 0; i < r; i++) {
        for (int k = i; k < r; k++) {
            uint8_t s = 0u;
            for (int j = 0; j < n; j++) {
                s ^= f4_mul_tbl[H[i][j]][f4_conj_tbl[H[k][j]]];
            }
            if (s != 0u) {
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
        if (piv < 0) {
            continue;
        }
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

/* ---------- Code Context: RREF & Symplectic Syndromes ---------- */

typedef struct {
    int n;
    int s;
    int words;
    int is_gf4;
    int r_gf4;
    Vec256 rref[MAX_S];
    int piv_col[MAX_S];
    uint32_t syn[MAX_N][4]; /* s-bit syndrome (bits 0..s-1) for qubit j with Pauli p in {1=X, 2=Z, 3=Y} */
} CodeCtx;

/* Exact GF(4) scalar scaling on GF(2)-symplectic syndromes in --gf4 mode:
 * Row 2i is H_i, Row 2i+1 is w*H_i.
 * syn(w * v):   bit 2i -> b0 ^ b1, bit 2i+1 -> b0
 * syn(w^2 * v): bit 2i -> b1,      bit 2i+1 -> b0 ^ b1
 */
static inline uint32_t gf4_scale_syn(uint32_t syn, uint8_t scalar) {
    if (scalar == 1u) {
        return syn;
    }
    uint32_t even = syn & UINT32_C(0x55555555);
    uint32_t odd = (syn >> 1u) & UINT32_C(0x55555555);
    if (scalar == 2u) {
        return (even ^ odd) | (even << 1u);
    }
    return odd | ((even ^ odd) << 1u);
}

static int build_rref_and_syndromes(CodeCtx *ctx, const Vec256 *rows) {
    int n = ctx->n;
    int s = ctx->s;
    int words = ctx->words;

    /* Compute syndromes against the original rows (preserves GF(4) pair structure 2i, 2i+1!). */
    for (int j = 0; j < n; j++) {
        uint32_t sx = 0u;
        uint32_t sz = 0u;
        for (int i = 0; i < s; i++) {
            int rx = (int)((rows[i].x[j >> 6] >> (unsigned)(j & 63)) & UINT64_C(1));
            int rz = (int)((rows[i].z[j >> 6] >> (unsigned)(j & 63)) & UINT64_C(1));
            /* Pauli X (p=1) anticommutes with row i iff rz == 1.
             * Pauli Z (p=2) anticommutes with row i iff rx == 1.
             * Pauli Y (p=3) anticommutes with row i iff (rx ^ rz) == 1.
             */
            if (rz) sx |= (UINT32_C(1) << (unsigned)i);
            if (rx) sz |= (UINT32_C(1) << (unsigned)i);
        }
        ctx->syn[j][0] = 0u;
        ctx->syn[j][1] = sx;
        ctx->syn[j][2] = sz;
        ctx->syn[j][3] = sx ^ sz;
    }

    /* Compute full RREF over GF(2) for exact stabilizer membership testing. */
    memcpy(ctx->rref, rows, (size_t)s * sizeof(Vec256));
    int cur = 0;
    for (int col = 0; col < 2 * n && cur < s; col++) {
        int piv = -1;
        for (int i = cur; i < s; i++) {
            if (gf2_col_bit(&ctx->rref[i], n, col)) {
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
            if (i != cur && gf2_col_bit(&ctx->rref[i], n, col)) {
                vec256_xor_inplace(&ctx->rref[i], &ctx->rref[cur], words);
            }
        }
        ctx->piv_col[cur] = col;
        cur++;
    }
    return cur == s;
}

static int in_stabilizer(const CodeCtx *ctx, int w, const int *pos, const uint8_t *pa) {
    Vec256 v;
    memset(&v, 0, sizeof(v));
    for (int t = 0; t < w; t++) {
        int q = pos[t];
        uint64_t mask = UINT64_C(1) << (unsigned)(q & 63);
        int wd = q >> 6;
        if (pa[t] & 1u) v.x[wd] |= mask;
        if (pa[t] & 2u) v.z[wd] |= mask;
    }
    int n = ctx->n;
    int s = ctx->s;
    int words = ctx->words;
    for (int i = 0; i < s; i++) {
        if (gf2_col_bit(&v, n, ctx->piv_col[i])) {
            vec256_xor_inplace(&v, &ctx->rref[i], words);
        }
    }
    for (int wd = 0; wd < words; wd++) {
        if (v.x[wd] != 0u || v.z[wd] != 0u) {
            return 0;
        }
    }
    return 1;
}

/* ---------- Sorted Lookup Tables (Single, Pair, Compact 64-bit Triple) ---------- */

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

/* Compact 64-bit packed triple:
 *   bits 36..63 (28 bits): syn
 *   bits 28..35 ( 8 bits): j0
 *   bits 20..27 ( 8 bits): j1
 *   bits 12..19 ( 8 bits): j2
 *   bits 10..11 ( 2 bits): p0
 *   bits  8.. 9 ( 2 bits): p1
 *   bits  6.. 7 ( 2 bits): p2
 */
static inline uint64_t pack_triple(uint32_t syn, int j0, int j1, int j2, uint8_t p0, uint8_t p1, uint8_t p2) {
    return ((uint64_t)syn << 36u) |
           ((uint64_t)(uint32_t)j0 << 28u) |
           ((uint64_t)(uint32_t)j1 << 20u) |
           ((uint64_t)(uint32_t)j2 << 12u) |
           ((uint64_t)p0 << 10u) |
           ((uint64_t)p1 << 8u) |
           ((uint64_t)p2 << 6u);
}

static inline uint32_t triple_syn(uint64_t e) { return (uint32_t)(e >> 36u); }
static inline int triple_j0(uint64_t e) { return (int)((e >> 28u) & UINT64_C(0xFF)); }
static inline int triple_j1(uint64_t e) { return (int)((e >> 20u) & UINT64_C(0xFF)); }
static inline int triple_j2(uint64_t e) { return (int)((e >> 12u) & UINT64_C(0xFF)); }
static inline uint8_t triple_p0(uint64_t e) { return (uint8_t)((e >> 10u) & UINT64_C(3)); }
static inline uint8_t triple_p1(uint64_t e) { return (uint8_t)((e >> 8u) & UINT64_C(3)); }
static inline uint8_t triple_p2(uint64_t e) { return (uint8_t)((e >> 6u) & UINT64_C(3)); }

static int cmp_single(const void *a, const void *b) {
    const SingleEntry *x = (const SingleEntry *)a;
    const SingleEntry *y = (const SingleEntry *)b;
    if (x->syn != y->syn) return (x->syn < y->syn) ? -1 : 1;
    if (x->j != y->j) return (x->j < y->j) ? -1 : 1;
    return (x->p < y->p) ? -1 : (x->p > y->p ? 1 : 0);
}

static int cmp_pair(const void *a, const void *b) {
    const PairEntry *x = (const PairEntry *)a;
    const PairEntry *y = (const PairEntry *)b;
    if (x->syn != y->syn) return (x->syn < y->syn) ? -1 : 1;
    if (x->j0 != y->j0) return (x->j0 < y->j0) ? -1 : 1;
    if (x->j1 != y->j1) return (x->j1 < y->j1) ? -1 : 1;
    if (x->p0 != y->p0) return (x->p0 < y->p0) ? -1 : 1;
    return (x->p1 < y->p1) ? -1 : (x->p1 > y->p1 ? 1 : 0);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

/* Fast LSD radix sort on 64-bit packed triples (8 passes of 8 bits, skipping low 6 zero bits -> 7 passes).
 * Falls back to in-place qsort if auxiliary allocation exceeds memory budget (> 12M entries).
 */
static int sort_triples(uint64_t *arr, size_t n) {
    if (n <= 1u) {
        return 1;
    }
    if (n > 12000000u) {
        qsort(arr, n, sizeof(uint64_t), cmp_u64);
        return 1;
    }
    uint64_t *tmp = (uint64_t *)malloc(n * sizeof(uint64_t));
    if (!tmp) {
        qsort(arr, n, sizeof(uint64_t), cmp_u64);
        return 1;
    }
    uint64_t *src = arr;
    uint64_t *dst = tmp;
    /* Bits 6..63 span 58 bits -> 8 passes starting at shift 0 (or 7 passes starting at shift 6). */
    for (unsigned pass = 0u; pass < 8u; pass++) {
        unsigned shift = pass * 8u;
        size_t counts[256];
        memset(counts, 0, sizeof(counts));
        for (size_t i = 0u; i < n; i++) {
            counts[(src[i] >> shift) & UINT64_C(0xFF)]++;
        }
        size_t offset = 0u;
        for (int b = 0; b < 256; b++) {
            size_t c = counts[b];
            counts[b] = offset;
            offset += c;
        }
        for (size_t i = 0u; i < n; i++) {
            uint64_t v = src[i];
            unsigned bucket = (unsigned)((v >> shift) & UINT64_C(0xFF));
            dst[counts[bucket]++] = v;
        }
        uint64_t *swap = src;
        src = dst;
        dst = swap;
    }
    /* After 8 passes, src == arr! */
    free(tmp);
    return 1;
}

static inline size_t lb_single(const SingleEntry *arr, size_t len, uint32_t syn) {
    size_t lo = 0u, hi = len;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1u);
        if (arr[mid].syn < syn) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

static inline size_t lb_pair(const PairEntry *arr, size_t len, uint32_t syn) {
    size_t lo = 0u, hi = len;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1u);
        if (arr[mid].syn < syn) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

static inline size_t lb_triple(const uint64_t *arr, size_t len, uint32_t syn) {
    uint64_t target = (uint64_t)syn << 36u;
    size_t lo = 0u, hi = len;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1u);
        if (arr[mid] < target) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

/* ---------- Parallel Exhaustive Enumeration for w = 4, 5, 6, 7 ---------- */

typedef struct {
    int tid;
    int nthreads;
    int target_w;
    int triples_projective;
    const CodeCtx *ctx;
    const PairEntry *pairs;
    size_t n_pairs;
    const uint64_t *triples;
    size_t n_triples;
    uint64_t stab_cnt;
    uint64_t log_cnt;
    int completed;
} EnumWorker;

static void *enum_worker_fn(void *arg) {
    EnumWorker *ew = (EnumWorker *)arg;
    const CodeCtx *ctx = ew->ctx;
    const int n = ctx->n;
    const int w = ew->target_w;
    uint64_t sc = 0u;
    uint64_t lc = 0u;
    ew->completed = 0;

    if (w == 4) {
        const PairEntry *pairs = ew->pairs;
        const size_t np = ew->n_pairs;
        for (int j0 = ew->tid; j0 < n - 3; j0 += ew->nthreads) {
            for (int j1 = j0 + 1; j1 < n - 2; j1++) {
                for (uint8_t p0 = 1u; p0 <= 3u; p0++) {
                    uint32_t s0 = ctx->syn[j0][p0];
                    for (uint8_t p1 = 1u; p1 <= 3u; p1++) {
                        uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                        size_t idx = lb_pair(pairs, np, s01);
                        while (idx < np && pairs[idx].syn == s01) {
                            if ((int)pairs[idx].j0 > j1) {
                                int pos[4] = {j0, j1, (int)pairs[idx].j0, (int)pairs[idx].j1};
                                uint8_t pa[4] = {p0, p1, pairs[idx].p0, pairs[idx].p1};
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
        for (int j0 = ew->tid; j0 < n - 4; j0 += ew->nthreads) {
            for (int j1 = j0 + 1; j1 < n - 3; j1++) {
                for (int j2 = j1 + 1; j2 < n - 2; j2++) {
                    for (uint8_t p0 = 1u; p0 <= 3u; p0++) {
                        uint32_t s0 = ctx->syn[j0][p0];
                        for (uint8_t p1 = 1u; p1 <= 3u; p1++) {
                            uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                            for (uint8_t p2 = 1u; p2 <= 3u; p2++) {
                                uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                size_t idx = lb_pair(pairs, np, s012);
                                while (idx < np && pairs[idx].syn == s012) {
                                    if ((int)pairs[idx].j0 > j2) {
                                        int pos[5] = {j0, j1, j2, (int)pairs[idx].j0, (int)pairs[idx].j1};
                                        uint8_t pa[5] = {p0, p1, p2, pairs[idx].p0, pairs[idx].p1};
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
        const uint64_t *triples = ew->triples;
        const size_t nt = ew->n_triples;
        const int proj = ew->triples_projective;
        for (int j0 = ew->tid; j0 < n - 5; j0 += ew->nthreads) {
            for (int j1 = j0 + 1; j1 < n - 4; j1++) {
                for (int j2 = j1 + 1; j2 < n - 3; j2++) {
                    for (uint8_t p0 = 1u; p0 <= 3u; p0++) {
                        uint32_t s0 = ctx->syn[j0][p0];
                        for (uint8_t p1 = 1u; p1 <= 3u; p1++) {
                            uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                            for (uint8_t p2 = 1u; p2 <= 3u; p2++) {
                                uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                uint8_t max_sc = proj ? 3u : 1u;
                                for (uint8_t sc_val = 1u; sc_val <= max_sc; sc_val++) {
                                    uint32_t qsyn = proj ? gf4_scale_syn(s012, f4_inv_tbl[sc_val]) : s012;
                                    size_t idx = lb_triple(triples, nt, qsyn);
                                    while (idx < nt && triple_syn(triples[idx]) == qsyn) {
                                        uint64_t e = triples[idx++];
                                        int r0 = triple_j0(e);
                                        if (r0 > j2) {
                                            int pos[6] = {j0, j1, j2, r0, triple_j1(e), triple_j2(e)};
                                            uint8_t pa[6] = {
                                                p0, p1, p2,
                                                proj ? sc_val : triple_p0(e),
                                                proj ? f4_mul_tbl[sc_val][triple_p1(e)] : triple_p1(e),
                                                proj ? f4_mul_tbl[sc_val][triple_p2(e)] : triple_p2(e)
                                            };
                                            if (in_stabilizer(ctx, 6, pos, pa)) sc++;
                                            else lc++;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if (w == 7) {
        const uint64_t *triples = ew->triples;
        const size_t nt = ew->n_triples;
        const int proj = ew->triples_projective;
        for (int j0 = ew->tid; j0 < n - 6; j0 += ew->nthreads) {
            for (int j1 = j0 + 1; j1 < n - 5; j1++) {
                for (int j2 = j1 + 1; j2 < n - 4; j2++) {
                    for (int j3 = j2 + 1; j3 < n - 3; j3++) {
                        for (uint8_t p0 = 1u; p0 <= 3u; p0++) {
                            uint32_t s0 = ctx->syn[j0][p0];
                            for (uint8_t p1 = 1u; p1 <= 3u; p1++) {
                                uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                                for (uint8_t p2 = 1u; p2 <= 3u; p2++) {
                                    uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                    for (uint8_t p3 = 1u; p3 <= 3u; p3++) {
                                        uint32_t s0123 = s012 ^ ctx->syn[j3][p3];
                                        uint8_t max_sc = proj ? 3u : 1u;
                                        for (uint8_t sc_val = 1u; sc_val <= max_sc; sc_val++) {
                                            uint32_t qsyn = proj ? gf4_scale_syn(s0123, f4_inv_tbl[sc_val]) : s0123;
                                            size_t idx = lb_triple(triples, nt, qsyn);
                                            while (idx < nt && triple_syn(triples[idx]) == qsyn) {
                                                uint64_t e = triples[idx++];
                                                int r0 = triple_j0(e);
                                                if (r0 > j3) {
                                                    int pos[7] = {j0, j1, j2, j3, r0, triple_j1(e), triple_j2(e)};
                                                    uint8_t pa[7] = {
                                                        p0, p1, p2, p3,
                                                        proj ? sc_val : triple_p0(e),
                                                        proj ? f4_mul_tbl[sc_val][triple_p1(e)] : triple_p1(e),
                                                        proj ? f4_mul_tbl[sc_val][triple_p2(e)] : triple_p2(e)
                                                    };
                                                    if (in_stabilizer(ctx, 7, pos, pa)) sc++;
                                                    else lc++;
                                                }
                                            }
                                        }
                                    }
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
    ew->completed = 1;
    return NULL;
}

static int run_parallel_enum(
    int nthreads,
    int w,
    int triples_projective,
    const CodeCtx *ctx,
    const PairEntry *pairs,
    size_t n_pairs,
    const uint64_t *triples,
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
        workers[t].triples_projective = triples_projective;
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
        if (!workers[t].completed) {
            fprintf(stderr, "ERROR: enum worker %d did not complete for w=%d\n", t, w);
            return 3;
        }
        sc += workers[t].stab_cnt;
        lc += workers[t].log_cnt;
    }
    *out_stab = sc;
    *out_log = lc;
    return 0;
}

/* ---------- Schedule-Independent Canonical Witness Finder (1 <= W <= 8) ---------- */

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
    int triples_projective;
    const CodeCtx *ctx;
    const SingleEntry *singles;
    size_t n_singles;
    const PairEntry *pairs;
    size_t n_pairs;
    const uint64_t *triples;
    size_t n_triples;
    _Atomic int *best_j0;
    Witness wit;
    int completed;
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
    const int proj = ww->triples_projective;
    ww->completed = 0;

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
            const uint64_t *triples = ww->triples;
            const size_t nt = ww->n_triples;
            uint8_t max_sc = proj ? 3u : 1u;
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
                                        for (uint8_t sc_val = 1u; sc_val <= max_sc && !found_this_j0; sc_val++) {
                                            uint32_t qsyn = proj ? gf4_scale_syn(s0123, f4_inv_tbl[sc_val]) : s0123;
                                            size_t idx = lb_triple(triples, nt, qsyn);
                                            while (idx < nt && triple_syn(triples[idx]) == qsyn) {
                                                uint64_t e = triples[idx++];
                                                int r0 = triple_j0(e);
                                                if (r0 > j3) {
                                                    int pos[7] = {j0, j1, j2, j3, r0, triple_j1(e), triple_j2(e)};
                                                    uint8_t pa[7] = {
                                                        p0, p1, p2, p3,
                                                        proj ? sc_val : triple_p0(e),
                                                        proj ? f4_mul_tbl[sc_val][triple_p1(e)] : triple_p1(e),
                                                        proj ? f4_mul_tbl[sc_val][triple_p2(e)] : triple_p2(e)
                                                    };
                                                    if (!in_stabilizer(ctx, 7, pos, pa)) {
                                                        record_witness(ww, j0, 7, pos, pa);
                                                        found_this_j0 = 1;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if (w == 8) {
            const uint64_t *triples = ww->triples;
            const size_t nt = ww->n_triples;
            uint8_t max_sc = proj ? 3u : 1u;
            for (int j1 = j0 + 1; j1 < n - 6 && !found_this_j0; j1++) {
                if (j0 >= atomic_load_explicit(ww->best_j0, memory_order_relaxed)) break;
                for (int j2 = j1 + 1; j2 < n - 5 && !found_this_j0; j2++) {
                    if (j0 >= atomic_load_explicit(ww->best_j0, memory_order_relaxed)) break;
                    for (int j3 = j2 + 1; j3 < n - 4 && !found_this_j0; j3++) {
                        for (int j4 = j3 + 1; j4 < n - 3 && !found_this_j0; j4++) {
                            for (uint8_t p0 = 1u; p0 <= 3u && !found_this_j0; p0++) {
                                uint32_t s0 = ctx->syn[j0][p0];
                                for (uint8_t p1 = 1u; p1 <= 3u && !found_this_j0; p1++) {
                                    uint32_t s01 = s0 ^ ctx->syn[j1][p1];
                                    for (uint8_t p2 = 1u; p2 <= 3u && !found_this_j0; p2++) {
                                        uint32_t s012 = s01 ^ ctx->syn[j2][p2];
                                        for (uint8_t p3 = 1u; p3 <= 3u && !found_this_j0; p3++) {
                                            uint32_t s0123 = s012 ^ ctx->syn[j3][p3];
                                            for (uint8_t p4 = 1u; p4 <= 3u && !found_this_j0; p4++) {
                                                uint32_t s01234 = s0123 ^ ctx->syn[j4][p4];
                                                for (uint8_t sc_val = 1u; sc_val <= max_sc && !found_this_j0; sc_val++) {
                                                    uint32_t qsyn = proj ? gf4_scale_syn(s01234, f4_inv_tbl[sc_val]) : s01234;
                                                    size_t idx = lb_triple(triples, nt, qsyn);
                                                    while (idx < nt && triple_syn(triples[idx]) == qsyn) {
                                                        uint64_t e = triples[idx++];
                                                        int r0 = triple_j0(e);
                                                        if (r0 > j4) {
                                                            int pos[8] = {
                                                                j0, j1, j2, j3, j4, r0, triple_j1(e), triple_j2(e)
                                                            };
                                                            uint8_t pa[8] = {
                                                                p0, p1, p2, p3, p4,
                                                                proj ? sc_val : triple_p0(e),
                                                                proj ? f4_mul_tbl[sc_val][triple_p1(e)] : triple_p1(e),
                                                                proj ? f4_mul_tbl[sc_val][triple_p2(e)] : triple_p2(e)
                                                            };
                                                            if (!in_stabilizer(ctx, 8, pos, pa)) {
                                                                record_witness(ww, j0, 8, pos, pa);
                                                                found_this_j0 = 1;
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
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
    ww->completed = 1;
    return NULL;
}

static int run_witness_search(
    int nthreads,
    int w,
    int triples_projective,
    const CodeCtx *ctx,
    const SingleEntry *singles,
    size_t n_singles,
    const PairEntry *pairs,
    size_t n_pairs,
    const uint64_t *triples,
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
        workers[t].triples_projective = triples_projective;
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
        if (!workers[t].completed) {
            fprintf(stderr, "ERROR: witness worker %d did not complete for w=%d\n", t, w);
            return 3;
        }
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
        fprintf(stderr, "Usage: %s [--gf2 | --gf4] --max-w 1..%d [--find-witness 1..%d] [--threads 1..%d] <matrix_file>\n",
                argv[0], MAX_W_ENUM, MAX_W_WIT, MAX_THREADS);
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
    int need_triples = (max_w >= 6) || (seen_wit && (wit_w == 7 || wit_w == 8));
    int triples_projective = ctx.is_gf4 ? 1 : 0;

    uint64_t t0 = monotonic_us();
    SingleEntry *singles = NULL;
    size_t n_singles = 0u;
    PairEntry *pairs = NULL;
    size_t n_pairs = 0u;
    uint64_t *triples = NULL;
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
        uint64_t mult = triples_projective ? UINT64_C(9) : UINT64_C(27);
        uint64_t cnt_u = mult * (n64 * (n64 - 1u) * (n64 - 2u) / UINT64_C(6));
        if (cnt_u > (uint64_t)MAX_TRIPLE_ENTRIES) {
            free(pairs);
            free(singles);
            fprintf(stderr, "ERROR: triple table size %" PRIu64 " exceeds safe capacity bound %u\n",
                    cnt_u, MAX_TRIPLE_ENTRIES);
            return 2;
        }
        n_triples = (size_t)cnt_u;
        triples = (uint64_t *)malloc(n_triples * sizeof(uint64_t));
        if (!triples) {
            free(pairs);
            free(singles);
            fprintf(stderr, "ERROR: allocation failed for triple table\n");
            return 3;
        }
        size_t pos = 0u;
        uint8_t max_pi = triples_projective ? 1u : 3u;
        for (int i = 0; i < ctx.n; i++) {
            for (int j = i + 1; j < ctx.n; j++) {
                for (int k = j + 1; k < ctx.n; k++) {
                    for (uint8_t pi = 1u; pi <= max_pi; pi++) {
                        uint32_t si = ctx.syn[i][pi];
                        for (uint8_t pj = 1u; pj <= 3u; pj++) {
                            uint32_t sij = si ^ ctx.syn[j][pj];
                            for (uint8_t pk = 1u; pk <= 3u; pk++) {
                                triples[pos++] = pack_triple(sij ^ ctx.syn[k][pk], i, j, k, pi, pj, pk);
                            }
                        }
                    }
                }
            }
        }
        sort_triples(triples, n_triples);
    }

    uint64_t stab_cnt[MAX_W_ENUM + 1];
    uint64_t log_cnt[MAX_W_ENUM + 1];
    memset(stab_cnt, 0, sizeof(stab_cnt));
    memset(log_cnt, 0, sizeof(log_cnt));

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
    for (int w = 4; w <= max_w; w++) {
        int rc = run_parallel_enum(
            nthreads, w, triples_projective, &ctx, pairs, n_pairs, triples, n_triples,
            &stab_cnt[w], &log_cnt[w]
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
            nthreads, wit_w, triples_projective, &ctx, singles, n_singles, pairs, n_pairs,
            triples, n_triples, &wit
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
