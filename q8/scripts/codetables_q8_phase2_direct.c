/*
 * Direct Exact Minimum-Weight Syndrome MITM Verifier for GF(64) Hermitian Codes — Phase 2 (Engine 2).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 *
 * Completely independent of MacWilliams transforms. Directly operates on
 * H_bar = H^{(8)} over GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1) (Conway 0x5B):
 *   1) Verifies H * (H^{(8)})^T == 0 and rank(H) == r.
 *   2) Computes RREF(H) for exact O(r*n) rowspace membership v in rowspace(H).
 *   3) Exhaustively partitions all projective nonzero vectors of weight w = 1..max_w
 *      via exact disjoint-partition syndrome Meet-in-the-Middle (1..4 POSIX threads).
 *   4) Enforces explicit capacity bounds before allocating/enumerating, rejects CR/NUL
 *      bytes in inputs, and handles pthread_create/pthread_join failures fail-closed.
 *   5) Optionally (--find-witness) locates and verifies an explicit weight-(max_w+1)
 *      logical witness v in S^{perp_H} \ S, where S = rowspan_{64}(H).
 *   6) Optionally (--pg4-complete) exhaustively checks completeness of a 5 x n column set
 *      in PG(4, 64) across all (64^5 - 1)/63 = 17,043,521 normalized projective points
 *      under <=3-column spans (1..4 POSIX threads).
 *
 * Input framing: ASCII whitespace-token grammar using space (' '), tab ('\t'), and LF ('\n')
 * delimiters. CR, CRLF, NUL, non-decimal/overflowing tokens, stream read errors, and trailing
 * tokens are rejected; EOF may terminate the final decimal token cleanly.
 *
 * Exit codes:
 *   0: success
 *   1: CLI, I/O, syntax, CR/CRLF, NUL, or trailing-token error
 *   2: non-Hermitian matrix or capacity bound violation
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
#define MAX_W 6
#define MAX_THREADS 4
#define GF64_POLY 0x5Bu
#define EMPTY_SYN UINT64_MAX
/* Cap single hash table at 2^25 slots (512 MiB) to fail-closed cleanly before OOM. */
#define MAX_HT_CAP (UINT64_C(1) << 25u)

static uint8_t gf64_mul[64][64];
static uint8_t gf64_inv[64];
static uint8_t gf64_frob[64];

static void init_gf64(void) {
    for (unsigned a = 0; a < 64u; a++) {
        for (unsigned b = 0; b < 64u; b++) {
            unsigned res = 0u, aa = a, bb = b;
            for (int i = 0; i < 6; i++) {
                if (bb & 1u) res ^= aa;
                aa <<= 1u;
                if (aa & 64u) aa ^= GF64_POLY;
                bb >>= 1u;
            }
            gf64_mul[a][b] = (uint8_t)res;
        }
    }
    gf64_inv[0] = 0u;
    for (unsigned a = 1; a < 64u; a++) {
        uint8_t inv = 0u;
        for (unsigned b = 1; b < 64u; b++) {
            if (gf64_mul[a][b] == 1u) {
                inv = (uint8_t)b;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(64) inverse failed for %u\n", a);
            exit(3);
        }
        gf64_inv[a] = inv;
    }
    for (unsigned a = 0; a < 64u; a++) {
        uint8_t a2 = gf64_mul[a][a];
        uint8_t a4 = gf64_mul[a2][a2];
        gf64_frob[a] = gf64_mul[a4][a4];
    }
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30u;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27u;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31u;
    return x;
}

static inline uint64_t pack1(int i0, int c0) {
    return ((uint64_t)(unsigned)i0) | ((uint64_t)(unsigned)c0 << 7u);
}
static inline uint64_t pack2(int i0, int c0, int i1, int c1) {
    return pack1(i0, c0) | (((uint64_t)(unsigned)i1 | ((uint64_t)(unsigned)c1 << 7u)) << 13u);
}
static inline uint64_t pack3(int i0, int c0, int i1, int c1, int i2, int c2) {
    return pack2(i0, c0, i1, c1) | (((uint64_t)(unsigned)i2 | ((uint64_t)(unsigned)c2 << 7u)) << 26u);
}
static inline void unpack_k(uint64_t p, int k, int *idxs, uint8_t *vals) {
    for (int t = 0; t < k; t++) {
        uint64_t chunk = (p >> (unsigned)(13 * t)) & UINT64_C(0x1FFF);
        idxs[t] = (int)(chunk & UINT64_C(0x7F));
        vals[t] = (uint8_t)((chunk >> 7u) & UINT64_C(0x3F));
    }
}

typedef struct {
    uint64_t syn;
    uint64_t payload;
} HTEntry;

typedef struct {
    HTEntry *entries;
    size_t cap;
    size_t mask;
    size_t count;
} HashTable;

typedef struct {
    uint64_t hi;
    uint64_t lo;
} U128;

static inline U128 u128_zero(void) {
    U128 z = {0u, 0u};
    return z;
}

static inline U128 u128_add(U128 a, U128 b) {
    U128 r;
    r.lo = a.lo + b.lo;
    uint64_t carry = (r.lo < a.lo) ? 1u : 0u;
    r.hi = a.hi + b.hi + carry;
    return r;
}

static inline U128 u128_add_u64(U128 a, uint64_t b) {
    U128 bv = {0u, b};
    return u128_add(a, bv);
}

static inline U128 u128_mul_u64_u64(uint64_t x, uint64_t m) {
    uint64_t x_lo = x & UINT64_C(0xFFFFFFFF);
    uint64_t x_hi = x >> 32u;
    uint64_t m_lo = m & UINT64_C(0xFFFFFFFF);
    uint64_t m_hi = m >> 32u;
    uint64_t p0 = x_lo * m_lo;
    uint64_t p1 = x_lo * m_hi;
    uint64_t p2 = x_hi * m_lo;
    uint64_t p3 = x_hi * m_hi;
    uint64_t mid = (p0 >> 32u) + (p1 & UINT64_C(0xFFFFFFFF)) + (p2 & UINT64_C(0xFFFFFFFF));
    U128 r;
    r.lo = (p0 & UINT64_C(0xFFFFFFFF)) | (mid << 32u);
    r.hi = p3 + (p1 >> 32u) + (p2 >> 32u) + (mid >> 32u);
    return r;
}

static inline U128 u128_mul63(U128 a) {
    U128 r = u128_mul_u64_u64(a.lo, UINT64_C(63));
    r.hi += a.hi * UINT64_C(63);
    return r;
}

static void print_u128(U128 v) {
    if (v.hi == 0u) {
        printf("%" PRIu64, v.lo);
        return;
    }
    char buf[40];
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

/* Upfront capacity bound check for a single hash table allocation. */
static int ht_check_capacity(uint64_t expected_items) {
    if (expected_items > (MAX_HT_CAP - 16u) / 2u) {
        fprintf(stderr, "ERROR: hash table expected_items=%" PRIu64 " exceeds safe capacity bound\n", expected_items);
        return 2;
    }
    uint64_t need = expected_items * 2u + 16u;
    uint64_t cap = 1024u;
    while (cap < need) {
        if (cap > MAX_HT_CAP / 2u) {
            fprintf(stderr, "ERROR: hash table cap exceeds MAX_HT_CAP\n");
            return 2;
        }
        cap <<= 1u;
    }
    if (cap > (uint64_t)(SIZE_MAX / sizeof(HTEntry))) {
        fprintf(stderr, "ERROR: hash table byte size overflow\n");
        return 2;
    }
    return 0;
}

/* Returns 0 on ok, 2 on capacity bound exceeded, 3 on allocation failure. */
static int ht_init(HashTable *ht, uint64_t expected_items) {
    int crc = ht_check_capacity(expected_items);
    if (crc != 0) return crc;
    uint64_t need = expected_items * 2u + 16u;
    uint64_t cap = 1024u;
    while (cap < need) cap <<= 1u;
    ht->entries = (HTEntry *)malloc((size_t)cap * sizeof(HTEntry));
    if (!ht->entries) {
        fprintf(stderr, "ERROR: hash table allocation failed\n");
        return 3;
    }
    for (size_t i = 0u; i < (size_t)cap; i++) ht->entries[i].syn = EMPTY_SYN;
    ht->cap = (size_t)cap;
    ht->mask = (size_t)cap - 1u;
    ht->count = 0u;
    return 0;
}

static void ht_free(HashTable *ht) {
    free(ht->entries);
    ht->entries = NULL;
    ht->cap = 0u;
    ht->mask = 0u;
    ht->count = 0u;
}

static inline void ht_insert(HashTable *ht, uint64_t syn, uint64_t payload) {
    size_t idx = (size_t)(mix64(syn) & ht->mask);
    while (ht->entries[idx].syn != EMPTY_SYN) {
        idx = (idx + 1u) & ht->mask;
    }
    ht->entries[idx].syn = syn;
    ht->entries[idx].payload = payload;
    ht->count++;
}

typedef struct {
    int r;
    int n;
    uint8_t H[MAX_R][MAX_N];
    uint8_t rref[MAX_R][MAX_N];
    int piv_col[MAX_R];
    uint64_t syn_col[MAX_N][64];
} CodeCtx;

static int compute_rref(CodeCtx *ctx) {
    memcpy(ctx->rref, ctx->H, sizeof(ctx->H));
    int row = 0;
    for (int col = 0; col < ctx->n && row < ctx->r; col++) {
        int piv = -1;
        for (int i = row; i < ctx->r; i++) {
            if (ctx->rref[i][col] != 0u) {
                piv = i;
                break;
            }
        }
        if (piv == -1) continue;
        if (piv != row) {
            for (int j = 0; j < ctx->n; j++) {
                uint8_t tmp = ctx->rref[row][j];
                ctx->rref[row][j] = ctx->rref[piv][j];
                ctx->rref[piv][j] = tmp;
            }
        }
        uint8_t inv = gf64_inv[ctx->rref[row][col]];
        for (int j = 0; j < ctx->n; j++) {
            ctx->rref[row][j] = gf64_mul[ctx->rref[row][j]][inv];
        }
        for (int i = 0; i < ctx->r; i++) {
            if (i == row) continue;
            uint8_t f = ctx->rref[i][col];
            if (!f) continue;
            for (int j = 0; j < ctx->n; j++) {
                ctx->rref[i][j] ^= gf64_mul[f][ctx->rref[row][j]];
            }
        }
        ctx->piv_col[row] = col;
        row++;
    }
    return row;
}

static bool is_in_rowspace_sparse(const CodeCtx *ctx, int w, const int *pos, const uint8_t *val) {
    uint8_t v[MAX_N];
    memset(v, 0, (size_t)ctx->n);
    for (int t = 0; t < w; t++) v[pos[t]] = val[t];

    uint8_t recon[MAX_N];
    memset(recon, 0, (size_t)ctx->n);
    for (int i = 0; i < ctx->r; i++) {
        uint8_t coeff = v[ctx->piv_col[i]];
        if (!coeff) continue;
        for (int j = 0; j < ctx->n; j++) {
            recon[j] ^= gf64_mul[coeff][ctx->rref[i][j]];
        }
    }
    return memcmp(v, recon, (size_t)ctx->n) == 0;
}

static bool verify_syndrome_sparse(const CodeCtx *ctx, int w, const int *pos, const uint8_t *val) {
    for (int i = 0; i < ctx->r; i++) {
        uint8_t acc = 0u;
        for (int t = 0; t < w; t++) {
            acc ^= gf64_mul[ctx->H[i][pos[t]]][gf64_frob[val[t]]];
        }
        if (acc != 0u) return false;
    }
    return true;
}

typedef struct {
    uint64_t stab_proj;
    uint64_t log_proj;
    bool has_witness;
    int wit_w;
    int wit_pos[8];
    uint8_t wit_val[8];
} WeightResult;

static inline void record_candidate(
    const CodeCtx *ctx,
    int w,
    const int *pos,
    const uint8_t *val,
    WeightResult *res
) {
    if (is_in_rowspace_sparse(ctx, w, pos, val)) {
        res->stab_proj++;
    } else {
        res->log_proj++;
        if (!res->has_witness) {
            res->has_witness = true;
            res->wit_w = w;
            for (int t = 0; t < w; t++) {
                res->wit_pos[t] = pos[t];
                res->wit_val[t] = val[t];
            }
        }
    }
}

/* ---------- w = 1, 2, 3 ---------- */

static int check_w1(const CodeCtx *ctx, WeightResult *res) {
    for (int i0 = 0; i0 < ctx->n; i0++) {
        if (ctx->syn_col[i0][1] == 0u) {
            int pos[1] = {i0};
            uint8_t val[1] = {1u};
            record_candidate(ctx, 1, pos, val, res);
        }
    }
    return 0;
}

static int check_w2(const CodeCtx *ctx, bool stop_on_logical, WeightResult *res) {
    for (int i0 = 0; i0 < ctx->n; i0++) {
        uint64_t s0 = ctx->syn_col[i0][1];
        for (int i1 = i0 + 1; i1 < ctx->n; i1++) {
            for (int c1 = 1; c1 < 64; c1++) {
                if (s0 == ctx->syn_col[i1][c1]) {
                    int pos[2] = {i0, i1};
                    uint8_t val[2] = {1u, (uint8_t)c1};
                    record_candidate(ctx, 2, pos, val, res);
                    if (stop_on_logical && res->has_witness) return 0;
                }
            }
        }
    }
    return 0;
}

static int check_w3(const CodeCtx *ctx, bool stop_on_logical, WeightResult *res) {
    HashTable ht;
    int hrc = ht_init(&ht, (uint64_t)ctx->n * UINT64_C(63));
    if (hrc != 0) return hrc;
    for (int i2 = 0; i2 < ctx->n; i2++) {
        for (int c2 = 1; c2 < 64; c2++) {
            ht_insert(&ht, ctx->syn_col[i2][c2], pack1(i2, c2));
        }
    }
    for (int i0 = 0; i0 < ctx->n; i0++) {
        uint64_t s0 = ctx->syn_col[i0][1];
        for (int i1 = i0 + 1; i1 < ctx->n; i1++) {
            for (int c1 = 1; c1 < 64; c1++) {
                uint64_t target = s0 ^ ctx->syn_col[i1][c1];
                size_t idx = (size_t)(mix64(target) & ht.mask);
                while (ht.entries[idx].syn != EMPTY_SYN) {
                    if (ht.entries[idx].syn == target) {
                        int i2[1];
                        uint8_t c2[1];
                        unpack_k(ht.entries[idx].payload, 1, i2, c2);
                        if (i1 < i2[0]) {
                            int pos[3] = {i0, i1, i2[0]};
                            uint8_t val[3] = {1u, (uint8_t)c1, c2[0]};
                            record_candidate(ctx, 3, pos, val, res);
                            if (stop_on_logical && res->has_witness) {
                                ht_free(&ht);
                                return 0;
                            }
                        }
                    }
                    idx = (idx + 1u) & ht.mask;
                }
            }
        }
    }
    ht_free(&ht);
    return 0;
}

/* ---------- w = 4 (1..4 threads) ---------- */

typedef struct {
    const CodeCtx *ctx;
    const HashTable *ht;
    int tid;
    int nthreads;
    bool stop_on_logical;
    WeightResult res;
} W4Arg;

static void *w4_worker(void *v) {
    W4Arg *arg = (W4Arg *)v;
    const CodeCtx *ctx = arg->ctx;
    const HashTable *ht = arg->ht;
    const int n = ctx->n;
    memset(&arg->res, 0, sizeof(arg->res));

    for (int i2 = 2 + arg->tid; i2 < n - 1; i2 += arg->nthreads) {
        if (arg->stop_on_logical && arg->res.has_witness) return NULL;
        for (int i3 = i2 + 1; i3 < n; i3++) {
            for (int c2 = 1; c2 < 64; c2++) {
                uint64_t s2 = ctx->syn_col[i2][c2];
                for (int c3 = 1; c3 < 64; c3++) {
                    uint64_t target = s2 ^ ctx->syn_col[i3][c3];
                    size_t idx = (size_t)(mix64(target) & ht->mask);
                    while (ht->entries[idx].syn != EMPTY_SYN) {
                        if (ht->entries[idx].syn == target) {
                            int li[2];
                            uint8_t lv[2];
                            unpack_k(ht->entries[idx].payload, 2, li, lv);
                            if (li[1] < i2) {
                                int pos[4] = {li[0], li[1], i2, i3};
                                uint8_t val[4] = {lv[0], lv[1], (uint8_t)c2, (uint8_t)c3};
                                record_candidate(ctx, 4, pos, val, &arg->res);
                                if (arg->stop_on_logical && arg->res.has_witness) return NULL;
                            }
                        }
                        idx = (idx + 1u) & ht->mask;
                    }
                }
            }
        }
    }
    return NULL;
}

static int check_w4(const CodeCtx *ctx, int nthreads, bool stop_on_logical, WeightResult *res) {
    if (ctx->n < 4) return 0;
    uint64_t n_left = ((uint64_t)ctx->n * (uint64_t)(ctx->n - 1) / 2u) * UINT64_C(63);
    HashTable ht;
    int hrc = ht_init(&ht, n_left);
    if (hrc != 0) return hrc;
    for (int i0 = 0; i0 < ctx->n - 2; i0++) {
        uint64_t s0 = ctx->syn_col[i0][1];
        for (int i1 = i0 + 1; i1 < ctx->n - 2; i1++) {
            for (int c1 = 1; c1 < 64; c1++) {
                ht_insert(&ht, s0 ^ ctx->syn_col[i1][c1], pack2(i0, 1, i1, c1));
            }
        }
    }
    pthread_t th[MAX_THREADS];
    W4Arg args[MAX_THREADS];
    int started = 0;
    for (int t = 0; t < nthreads; t++) {
        args[t].ctx = ctx;
        args[t].ht = &ht;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        args[t].stop_on_logical = stop_on_logical;
        int rc = pthread_create(&th[t], NULL, w4_worker, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (%d) in check_w4\n", rc);
            for (int j = 0; j < started; j++) {
                (void)pthread_join(th[j], NULL);
            }
            ht_free(&ht);
            return 3;
        }
        started++;
    }
    for (int t = 0; t < nthreads; t++) {
        int rc = pthread_join(th[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (%d) in check_w4\n", rc);
            ht_free(&ht);
            return 3;
        }
        res->stab_proj += args[t].res.stab_proj;
        res->log_proj += args[t].res.log_proj;
        if (args[t].res.has_witness && !res->has_witness) {
            res->has_witness = true;
            res->wit_w = args[t].res.wit_w;
            memcpy(res->wit_pos, args[t].res.wit_pos, sizeof(res->wit_pos));
            memcpy(res->wit_val, args[t].res.wit_val, sizeof(res->wit_val));
        }
    }
    ht_free(&ht);
    return 0;
}

/* ---------- w = 5 (exact middle pivot p = i_2, c_2 = 1, 1..4 threads) ---------- */

typedef struct {
    const CodeCtx *ctx;
    const HashTable *ht;
    int p;
    int probe_lo;
    int probe_hi;
    bool hash_is_left;
    bool stop_on_logical;
    int tid;
    int nthreads;
    WeightResult res;
} W5Arg;

static void *w5_worker(void *v) {
    W5Arg *arg = (W5Arg *)v;
    const CodeCtx *ctx = arg->ctx;
    const HashTable *ht = arg->ht;
    const int p = arg->p;
    memset(&arg->res, 0, sizeof(arg->res));

    for (int a = arg->probe_lo + arg->tid; a < arg->probe_hi - 1; a += arg->nthreads) {
        if (arg->stop_on_logical && arg->res.has_witness) return NULL;
        for (int b = a + 1; b < arg->probe_hi; b++) {
            for (int ca = 1; ca < 64; ca++) {
                uint64_t sa = ctx->syn_col[a][ca];
                for (int cb = 1; cb < 64; cb++) {
                    uint64_t target = sa ^ ctx->syn_col[b][cb];
                    size_t idx = (size_t)(mix64(target) & ht->mask);
                    while (ht->entries[idx].syn != EMPTY_SYN) {
                        if (ht->entries[idx].syn == target) {
                            int hi[2];
                            uint8_t hv[2];
                            unpack_k(ht->entries[idx].payload, 2, hi, hv);
                            int pos[5];
                            uint8_t val[5];
                            if (arg->hash_is_left) {
                                pos[0] = hi[0]; pos[1] = hi[1]; pos[2] = p; pos[3] = a; pos[4] = b;
                                val[0] = hv[0]; val[1] = hv[1]; val[2] = 1u; val[3] = (uint8_t)ca; val[4] = (uint8_t)cb;
                            } else {
                                pos[0] = a; pos[1] = b; pos[2] = p; pos[3] = hi[0]; pos[4] = hi[1];
                                val[0] = (uint8_t)ca; val[1] = (uint8_t)cb; val[2] = 1u; val[3] = hv[0]; val[4] = hv[1];
                            }
                            record_candidate(ctx, 5, pos, val, &arg->res);
                            if (arg->stop_on_logical && arg->res.has_witness) return NULL;
                        }
                        idx = (idx + 1u) & ht->mask;
                    }
                }
            }
        }
    }
    return NULL;
}

static int check_w5(const CodeCtx *ctx, int nthreads, bool stop_on_logical, WeightResult *res) {
    const int n = ctx->n;
    if (n < 5) return 0;
    for (int p = 2; p <= n - 3; p++) {
        if (stop_on_logical && res->has_witness) return 0;
        int nL = p;
        int nR = n - 1 - p;
        bool hash_left = (nL <= nR);
        int h_lo = hash_left ? 0 : (p + 1);
        int h_hi = hash_left ? p : n;
        int p_lo = hash_left ? (p + 1) : 0;
        int p_hi = hash_left ? n : p;
        uint64_t h_cnt = ((uint64_t)(h_hi - h_lo) * (uint64_t)(h_hi - h_lo - 1) / 2u) * UINT64_C(3969);

        HashTable ht;
        int hrc = ht_init(&ht, h_cnt);
        if (hrc != 0) return hrc;
        uint64_t sp = ctx->syn_col[p][1];
        for (int a = h_lo; a < h_hi - 1; a++) {
            for (int b = a + 1; b < h_hi; b++) {
                for (int ca = 1; ca < 64; ca++) {
                    uint64_t base = sp ^ ctx->syn_col[a][ca];
                    for (int cb = 1; cb < 64; cb++) {
                        ht_insert(&ht, base ^ ctx->syn_col[b][cb], pack2(a, ca, b, cb));
                    }
                }
            }
        }

        pthread_t th[MAX_THREADS];
        W5Arg args[MAX_THREADS];
        int started = 0;
        for (int t = 0; t < nthreads; t++) {
            args[t].ctx = ctx;
            args[t].ht = &ht;
            args[t].p = p;
            args[t].probe_lo = p_lo;
            args[t].probe_hi = p_hi;
            args[t].hash_is_left = hash_left;
            args[t].stop_on_logical = stop_on_logical;
            args[t].tid = t;
            args[t].nthreads = nthreads;
            int rc = pthread_create(&th[t], NULL, w5_worker, &args[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (%d) in check_w5\n", rc);
                for (int j = 0; j < started; j++) {
                    (void)pthread_join(th[j], NULL);
                }
                ht_free(&ht);
                return 3;
            }
            started++;
        }
        for (int t = 0; t < nthreads; t++) {
            int rc = pthread_join(th[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (%d) in check_w5\n", rc);
                ht_free(&ht);
                return 3;
            }
            res->stab_proj += args[t].res.stab_proj;
            res->log_proj += args[t].res.log_proj;
            if (args[t].res.has_witness && !res->has_witness) {
                res->has_witness = true;
                res->wit_w = args[t].res.wit_w;
                memcpy(res->wit_pos, args[t].res.wit_pos, sizeof(res->wit_pos));
                memcpy(res->wit_val, args[t].res.wit_val, sizeof(res->wit_val));
            }
        }
        ht_free(&ht);
    }
    return 0;
}

/* ---------- w = 6 (exact 3-case midpoint M = n/2 partition, 1..4 threads) ---------- */

typedef struct {
    const CodeCtx *ctx;
    const HashTable *ht;
    int mode;
    int p;
    int probe_lo;
    int probe_hi;
    bool stop_on_logical;
    int tid;
    int nthreads;
    WeightResult res;
} W6Arg;

static void *w6_worker(void *v) {
    W6Arg *arg = (W6Arg *)v;
    const CodeCtx *ctx = arg->ctx;
    const HashTable *ht = arg->ht;
    const int lo = arg->probe_lo;
    const int hi = arg->probe_hi;
    memset(&arg->res, 0, sizeof(arg->res));

    for (int a = lo + arg->tid; a < hi - 2; a += arg->nthreads) {
        if (arg->stop_on_logical && arg->res.has_witness) return NULL;
        for (int b = a + 1; b < hi - 1; b++) {
            for (int c = b + 1; c < hi; c++) {
                for (int ca = 1; ca < 64; ca++) {
                    uint64_t sa = ctx->syn_col[a][ca];
                    for (int cb = 1; cb < 64; cb++) {
                        uint64_t sab = sa ^ ctx->syn_col[b][cb];
                        for (int cc = 1; cc < 64; cc++) {
                            uint64_t target = sab ^ ctx->syn_col[c][cc];
                            size_t idx = (size_t)(mix64(target) & ht->mask);
                            while (ht->entries[idx].syn != EMPTY_SYN) {
                                if (ht->entries[idx].syn == target) {
                                    int pos[6];
                                    uint8_t val[6];
                                    if (arg->mode == 1) {
                                        int li[3];
                                        uint8_t lv[3];
                                        unpack_k(ht->entries[idx].payload, 3, li, lv);
                                        pos[0] = li[0]; pos[1] = li[1]; pos[2] = li[2];
                                        pos[3] = a; pos[4] = b; pos[5] = c;
                                        val[0] = lv[0]; val[1] = lv[1]; val[2] = lv[2];
                                        val[3] = (uint8_t)ca; val[4] = (uint8_t)cb; val[5] = (uint8_t)cc;
                                    } else if (arg->mode == 2) {
                                        int li[2];
                                        uint8_t lv[2];
                                        unpack_k(ht->entries[idx].payload, 2, li, lv);
                                        pos[0] = li[0]; pos[1] = li[1]; pos[2] = arg->p;
                                        pos[3] = a; pos[4] = b; pos[5] = c;
                                        val[0] = lv[0]; val[1] = lv[1]; val[2] = 1u;
                                        val[3] = (uint8_t)ca; val[4] = (uint8_t)cb; val[5] = (uint8_t)cc;
                                    } else {
                                        int ri[2];
                                        uint8_t rv[2];
                                        unpack_k(ht->entries[idx].payload, 2, ri, rv);
                                        pos[0] = a; pos[1] = b; pos[2] = c;
                                        pos[3] = arg->p; pos[4] = ri[0]; pos[5] = ri[1];
                                        val[0] = (uint8_t)ca; val[1] = (uint8_t)cb; val[2] = (uint8_t)cc;
                                        val[3] = 1u; val[4] = rv[0]; val[5] = rv[1];
                                    }
                                    record_candidate(ctx, 6, pos, val, &arg->res);
                                    if (arg->stop_on_logical && arg->res.has_witness) return NULL;
                                }
                                idx = (idx + 1u) & ht->mask;
                            }
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_w6_phase(
    const CodeCtx *ctx, const HashTable *ht, int mode, int p,
    int probe_lo, int probe_hi, int nthreads, bool stop_on_logical, WeightResult *res
) {
    pthread_t th[MAX_THREADS];
    W6Arg args[MAX_THREADS];
    int started = 0;
    for (int t = 0; t < nthreads; t++) {
        args[t].ctx = ctx;
        args[t].ht = ht;
        args[t].mode = mode;
        args[t].p = p;
        args[t].probe_lo = probe_lo;
        args[t].probe_hi = probe_hi;
        args[t].stop_on_logical = stop_on_logical;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        int rc = pthread_create(&th[t], NULL, w6_worker, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (%d) in run_w6_phase\n", rc);
            for (int j = 0; j < started; j++) {
                (void)pthread_join(th[j], NULL);
            }
            return 3;
        }
        started++;
    }
    for (int t = 0; t < nthreads; t++) {
        int rc = pthread_join(th[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (%d) in run_w6_phase\n", rc);
            return 3;
        }
        res->stab_proj += args[t].res.stab_proj;
        res->log_proj += args[t].res.log_proj;
        if (args[t].res.has_witness && !res->has_witness) {
            res->has_witness = true;
            res->wit_w = args[t].res.wit_w;
            memcpy(res->wit_pos, args[t].res.wit_pos, sizeof(res->wit_pos));
            memcpy(res->wit_val, args[t].res.wit_val, sizeof(res->wit_val));
        }
    }
    return 0;
}

static int check_w6(const CodeCtx *ctx, int nthreads, bool stop_on_logical, WeightResult *res) {
    const int n = ctx->n;
    if (n < 6) return 0;
    const int M = n / 2;

    if (M >= 3 && n - M >= 3) {
        uint64_t nL3 = ((uint64_t)M * (uint64_t)(M - 1) * (uint64_t)(M - 2) / 6u) * UINT64_C(3969);
        HashTable ht;
        int hrc = ht_init(&ht, nL3);
        if (hrc != 0) return hrc;
        for (int i0 = 0; i0 < M - 2; i0++) {
            uint64_t s0 = ctx->syn_col[i0][1];
            for (int i1 = i0 + 1; i1 < M - 1; i1++) {
                for (int i2 = i1 + 1; i2 < M; i2++) {
                    for (int c1 = 1; c1 < 64; c1++) {
                        uint64_t s01 = s0 ^ ctx->syn_col[i1][c1];
                        for (int c2 = 1; c2 < 64; c2++) {
                            ht_insert(&ht, s01 ^ ctx->syn_col[i2][c2], pack3(i0, 1, i1, c1, i2, c2));
                        }
                    }
                }
            }
        }
        int prc = run_w6_phase(ctx, &ht, 1, 0, M, n, nthreads, stop_on_logical, res);
        ht_free(&ht);
        if (prc != 0) return prc;
        if (stop_on_logical && res->has_witness) return 0;
    }

    int p2_start = (M > 2) ? M : 2;
    for (int p = p2_start; p <= n - 4; p++) {
        uint64_t nL2 = ((uint64_t)p * (uint64_t)(p - 1) / 2u) * UINT64_C(3969);
        HashTable ht;
        int hrc = ht_init(&ht, nL2);
        if (hrc != 0) return hrc;
        uint64_t sp = ctx->syn_col[p][1];
        for (int i0 = 0; i0 < p - 1; i0++) {
            for (int i1 = i0 + 1; i1 < p; i1++) {
                for (int c0 = 1; c0 < 64; c0++) {
                    uint64_t base = sp ^ ctx->syn_col[i0][c0];
                    for (int c1 = 1; c1 < 64; c1++) {
                        ht_insert(&ht, base ^ ctx->syn_col[i1][c1], pack2(i0, c0, i1, c1));
                    }
                }
            }
        }
        int prc = run_w6_phase(ctx, &ht, 2, p, p + 1, n, nthreads, stop_on_logical, res);
        ht_free(&ht);
        if (prc != 0) return prc;
        if (stop_on_logical && res->has_witness) return 0;
    }

    int p3_end = (M - 1 < n - 3) ? (M - 1) : (n - 3);
    for (int p = 3; p <= p3_end; p++) {
        int nR = n - 1 - p;
        uint64_t nR2 = ((uint64_t)nR * (uint64_t)(nR - 1) / 2u) * UINT64_C(3969);
        HashTable ht;
        int hrc = ht_init(&ht, nR2);
        if (hrc != 0) return hrc;
        uint64_t sp = ctx->syn_col[p][1];
        for (int i4 = p + 1; i4 < n - 1; i4++) {
            for (int i5 = i4 + 1; i5 < n; i5++) {
                for (int c4 = 1; c4 < 64; c4++) {
                    uint64_t base = sp ^ ctx->syn_col[i4][c4];
                    for (int c5 = 1; c5 < 64; c5++) {
                        ht_insert(&ht, base ^ ctx->syn_col[i5][c5], pack2(i4, c4, i5, c5));
                    }
                }
            }
        }
        int prc = run_w6_phase(ctx, &ht, 3, p, 0, p, nthreads, stop_on_logical, res);
        ht_free(&ht);
        if (prc != 0) return prc;
        if (stop_on_logical && res->has_witness) return 0;
    }
    return 0;
}

static bool find_witness_by_subset(const CodeCtx *ctx, int target_w, int *out_pos, uint8_t *out_val) {
    if (target_w < 1 || target_w > ctx->n || target_w > 12) return false;
    uint64_t rng = UINT64_C(0x9e3779b97f4a7c15);
    int perm[MAX_N];
    for (int i = 0; i < ctx->n; i++) perm[i] = i;

    for (int trial = 0; trial < 200000; trial++) {
        for (int k = 0; k < target_w; k++) {
            rng ^= rng << 13u; rng ^= rng >> 7u; rng ^= rng << 17u;
            int j = k + (int)(rng % (uint64_t)(ctx->n - k));
            int tmp = perm[k]; perm[k] = perm[j]; perm[j] = tmp;
        }
        uint8_t M[MAX_R][12];
        for (int i = 0; i < ctx->r; i++) {
            for (int k = 0; k < target_w; k++) {
                M[i][k] = gf64_frob[ctx->H[i][perm[k]]];
            }
        }
        int piv_c[MAX_R];
        int row = 0;
        for (int col = 0; col < target_w && row < ctx->r; col++) {
            int piv = -1;
            for (int i = row; i < ctx->r; i++) {
                if (M[i][col]) { piv = i; break; }
            }
            if (piv == -1) continue;
            if (piv != row) {
                for (int j = 0; j < target_w; j++) {
                    uint8_t t = M[row][j]; M[row][j] = M[piv][j]; M[piv][j] = t;
                }
            }
            uint8_t inv = gf64_inv[M[row][col]];
            for (int j = 0; j < target_w; j++) M[row][j] = gf64_mul[M[row][j]][inv];
            for (int i = 0; i < ctx->r; i++) {
                if (i == row || !M[i][col]) continue;
                uint8_t f = M[i][col];
                for (int j = 0; j < target_w; j++) M[i][j] ^= gf64_mul[f][M[row][j]];
            }
            piv_c[row++] = col;
        }
        if (row < target_w) {
            bool is_piv[12] = {false};
            for (int i = 0; i < row; i++) is_piv[piv_c[i]] = true;
            for (int fcol = 0; fcol < target_w; fcol++) {
                if (is_piv[fcol]) continue;
                uint8_t x[12] = {0};
                x[fcol] = 1u;
                for (int i = 0; i < row; i++) x[piv_c[i]] = M[i][fcol];
                int wt = 0;
                for (int k = 0; k < target_w; k++) if (x[k]) wt++;
                if (wt != target_w) continue;
                int pos[12];
                uint8_t val[12];
                for (int k = 0; k < target_w; k++) { pos[k] = perm[k]; val[k] = x[k]; }
                for (int a = 0; a < target_w; a++) {
                    for (int b = a + 1; b < target_w; b++) {
                        if (pos[b] < pos[a]) {
                            int tp = pos[a]; pos[a] = pos[b]; pos[b] = tp;
                            uint8_t tv = val[a]; val[a] = val[b]; val[b] = tv;
                        }
                    }
                }
                if (verify_syndrome_sparse(ctx, target_w, pos, val) &&
                    !is_in_rowspace_sparse(ctx, target_w, pos, val)) {
                    for (int k = 0; k < target_w; k++) {
                        out_pos[k] = pos[k];
                        out_val[k] = val[k];
                    }
                    return true;
                }
            }
        }
    }
    return false;
}

static int parse_int_strict(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < (long)min_v || v > (long)max_v) return -1;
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

/* ---------- Exhaustive PG(4, 64) completeness verifier (<=3-column spans) ---------- */

#define PG4_TOTAL_PTS UINT32_C(17043521)
#define PG4_BM_BYTES ((size_t)((PG4_TOTAL_PTS + UINT32_C(7)) / UINT32_C(8)))
#define PG4_MAX_REPORT_UNCOVERED 16

static inline void pg4_mark_vec(uint8_t *bm, uint8_t v0, uint8_t v1, uint8_t v2, uint8_t v3, uint8_t v4) {
    uint32_t idx;
    if (v0 != 0u) {
        uint8_t iv = gf64_inv[v0];
        uint32_t c1 = (uint32_t)gf64_mul[v1][iv];
        uint32_t c2 = (uint32_t)gf64_mul[v2][iv];
        uint32_t c3 = (uint32_t)gf64_mul[v3][iv];
        uint32_t c4 = (uint32_t)gf64_mul[v4][iv];
        idx = c1 | (c2 << 6u) | (c3 << 12u) | (c4 << 18u);
    } else if (v1 != 0u) {
        uint8_t iv = gf64_inv[v1];
        uint32_t c2 = (uint32_t)gf64_mul[v2][iv];
        uint32_t c3 = (uint32_t)gf64_mul[v3][iv];
        uint32_t c4 = (uint32_t)gf64_mul[v4][iv];
        idx = UINT32_C(16777216) + (c2 | (c3 << 6u) | (c4 << 12u));
    } else if (v2 != 0u) {
        uint8_t iv = gf64_inv[v2];
        uint32_t c3 = (uint32_t)gf64_mul[v3][iv];
        uint32_t c4 = (uint32_t)gf64_mul[v4][iv];
        idx = UINT32_C(17039360) + (c3 | (c4 << 6u));
    } else if (v3 != 0u) {
        uint8_t iv = gf64_inv[v3];
        uint32_t c4 = (uint32_t)gf64_mul[v4][iv];
        idx = UINT32_C(17043456) + c4;
    } else if (v4 != 0u) {
        idx = UINT32_C(17043520);
    } else {
        return;
    }
    bm[idx >> 3u] |= (uint8_t)(1u << (idx & 7u));
}

static void pg4_unindex(uint32_t idx, uint8_t out[5]) {
    if (idx < UINT32_C(16777216)) {
        out[0] = 1u;
        out[1] = (uint8_t)(idx & 63u);
        out[2] = (uint8_t)((idx >> 6u) & 63u);
        out[3] = (uint8_t)((idx >> 12u) & 63u);
        out[4] = (uint8_t)((idx >> 18u) & 63u);
    } else if (idx < UINT32_C(17039360)) {
        uint32_t d = idx - UINT32_C(16777216);
        out[0] = 0u;
        out[1] = 1u;
        out[2] = (uint8_t)(d & 63u);
        out[3] = (uint8_t)((d >> 6u) & 63u);
        out[4] = (uint8_t)((d >> 12u) & 63u);
    } else if (idx < UINT32_C(17043456)) {
        uint32_t d = idx - UINT32_C(17039360);
        out[0] = 0u;
        out[1] = 0u;
        out[2] = 1u;
        out[3] = (uint8_t)(d & 63u);
        out[4] = (uint8_t)((d >> 6u) & 63u);
    } else if (idx < UINT32_C(17043520)) {
        uint32_t d = idx - UINT32_C(17043456);
        out[0] = 0u;
        out[1] = 0u;
        out[2] = 0u;
        out[3] = 1u;
        out[4] = (uint8_t)(d & 63u);
    } else {
        out[0] = 0u;
        out[1] = 0u;
        out[2] = 0u;
        out[3] = 0u;
        out[4] = 1u;
    }
}

typedef struct {
    int n;
    int tid;
    int nthreads;
    const uint8_t (*cols_scaled)[64][5];
    uint8_t *bm;
} PG4WorkerArg;

static void *pg4_worker_fn(void *arg_void) {
    PG4WorkerArg *arg = (PG4WorkerArg *)arg_void;
    const int n = arg->n;
    const uint8_t (*cs)[64][5] = arg->cols_scaled;
    uint8_t *bm = arg->bm;

    for (int i = arg->tid; i < n; i += arg->nthreads) {
        uint8_t p0 = cs[i][1][0], p1 = cs[i][1][1], p2 = cs[i][1][2], p3 = cs[i][1][3], p4 = cs[i][1][4];
        pg4_mark_vec(bm, p0, p1, p2, p3, p4);
        for (int j = i + 1; j < n; j++) {
            for (int a = 1; a < 64; a++) {
                uint8_t q0 = p0 ^ cs[j][a][0];
                uint8_t q1 = p1 ^ cs[j][a][1];
                uint8_t q2 = p2 ^ cs[j][a][2];
                uint8_t q3 = p3 ^ cs[j][a][3];
                uint8_t q4 = p4 ^ cs[j][a][4];
                pg4_mark_vec(bm, q0, q1, q2, q3, q4);
                for (int l = j + 1; l < n; l++) {
                    for (int b = 1; b < 64; b++) {
                        pg4_mark_vec(
                            bm,
                            q0 ^ cs[l][b][0],
                            q1 ^ cs[l][b][1],
                            q2 ^ cs[l][b][2],
                            q3 ^ cs[l][b][3],
                            q4 ^ cs[l][b][4]
                        );
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_pg4_complete(const CodeCtx *ctx, int rk, int nthreads) {
    if (ctx->r != 5) {
        fprintf(stderr, "ERROR: --pg4-complete requires r=5, got r=%d\n", ctx->r);
        return 2;
    }
    for (int j = 0; j < ctx->n; j++) {
        uint8_t any = ctx->H[0][j] | ctx->H[1][j] | ctx->H[2][j] | ctx->H[3][j] | ctx->H[4][j];
        if (any == 0u) {
            fprintf(stderr, "ERROR: --pg4-complete found zero column %d\n", j);
            return 2;
        }
    }

    uint8_t (*cols_scaled)[64][5] =
        (uint8_t (*)[64][5])malloc((size_t)ctx->n * sizeof(*cols_scaled));
    if (!cols_scaled) {
        fprintf(stderr, "ERROR: cols_scaled allocation failed\n");
        return 3;
    }
    for (int j = 0; j < ctx->n; j++) {
        for (int a = 0; a < 64; a++) {
            for (int r = 0; r < 5; r++) {
                cols_scaled[j][a][r] = gf64_mul[ctx->H[r][j]][a];
            }
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    PG4WorkerArg args[MAX_THREADS];
    pthread_t th[MAX_THREADS];
    memset(args, 0, sizeof(args));
    for (int t = 0; t < nthreads; t++) {
        args[t].n = ctx->n;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        args[t].cols_scaled = (const uint8_t (*)[64][5])cols_scaled;
        args[t].bm = (uint8_t *)calloc(PG4_BM_BYTES, 1u);
        if (!args[t].bm) {
            fprintf(stderr, "ERROR: PG(4,64) bitmap allocation failed\n");
            for (int k = 0; k < t; k++) free(args[k].bm);
            free(cols_scaled);
            return 3;
        }
    }

    int created = 0;
    int spawn_err = 0;
    for (int t = 0; t < nthreads; t++) {
        int rc = pthread_create(&th[t], NULL, pg4_worker_fn, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (rc=%d)\n", rc);
            spawn_err = 1;
            break;
        }
        created++;
    }
    int join_err = 0;
    for (int t = 0; t < created; t++) {
        int rc = pthread_join(th[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (rc=%d)\n", rc);
            join_err = 1;
        }
    }
    if (spawn_err || join_err) {
        for (int t = 0; t < nthreads; t++) free(args[t].bm);
        free(cols_scaled);
        return 3;
    }

    uint8_t *bm = args[0].bm;
    for (int t = 1; t < nthreads; t++) {
        for (size_t b = 0u; b < PG4_BM_BYTES; b++) {
            bm[b] |= args[t].bm[b];
        }
        free(args[t].bm);
        args[t].bm = NULL;
    }

    uint32_t missing = 0u;
    uint8_t uncov[PG4_MAX_REPORT_UNCOVERED][5];
    int uncov_len = 0;
    for (uint32_t idx = 0u; idx < PG4_TOTAL_PTS; idx++) {
        if (((bm[idx >> 3u] >> (idx & 7u)) & 1u) == 0u) {
            if (uncov_len < PG4_MAX_REPORT_UNCOVERED) {
                pg4_unindex(idx, uncov[uncov_len]);
                uncov_len++;
            }
            missing++;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    printf("{\"mode\":\"pg4_complete\",\"r\":%d,\"n\":%d,\"rank\":%d,\"projective_points\":%" PRIu32
           ",\"covered\":%" PRIu32 ",\"missing\":%" PRIu32 ",\"complete\":%s,\"elapsed_us\":%" PRIu64
           ",\"uncovered_points\":[",
           ctx->r, ctx->n, rk, PG4_TOTAL_PTS, PG4_TOTAL_PTS - missing, missing,
           (missing == 0u ? "true" : "false"), elapsed_us);
    for (int i = 0; i < uncov_len; i++) {
        if (i > 0) putchar(',');
        printf("[%u,%u,%u,%u,%u]",
               (unsigned)uncov[i][0], (unsigned)uncov[i][1], (unsigned)uncov[i][2],
               (unsigned)uncov[i][3], (unsigned)uncov[i][4]);
    }
    printf("]}\n");

    free(bm);
    free(cols_scaled);
    return 0;
}

int main(int argc, char **argv) {
    init_gf64();
    const char *path = NULL;
    int max_w = 0;
    int nthreads = 4;
    bool find_wit = false;
    bool pg4_complete = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--max-w") == 0 && i + 1 < argc) {
            if (parse_int_strict(argv[++i], 1, MAX_W, &max_w) != 0) {
                fprintf(stderr, "ERROR: invalid --max-w (1..%d)\n", MAX_W);
                return 1;
            }
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            if (parse_int_strict(argv[++i], 1, MAX_THREADS, &nthreads) != 0) {
                fprintf(stderr, "ERROR: invalid --threads (1..%d)\n", MAX_THREADS);
                return 1;
            }
        } else if (strcmp(argv[i], "--find-witness") == 0) {
            find_wit = true;
        } else if (strcmp(argv[i], "--pg4-complete") == 0) {
            pg4_complete = true;
        } else if (argv[i][0] != '-') {
            if (path != NULL) {
                fprintf(stderr, "ERROR: multiple matrix files provided\n");
                return 1;
            }
            path = argv[i];
        } else {
            fprintf(stderr, "ERROR: unknown arg %s\n", argv[i]);
            return 1;
        }
    }
    if (!path || (!pg4_complete && max_w == 0) || (pg4_complete && (max_w != 0 || find_wit))) {
        fprintf(stderr, "Usage: %s (--max-w <1..%d> [--find-witness] | --pg4-complete) [--threads 1..%d] <matrix_file>\n",
                argv[0], MAX_W, MAX_THREADS);
        return 1;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    CodeCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (read_int_token_strict(fp, 1, MAX_R, &ctx.r) != 0 ||
        read_int_token_strict(fp, 1, MAX_N, &ctx.n) != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (2 * ctx.r > ctx.n) {
        fprintf(stderr, "ERROR: capacity bound violated: 2*r=%d > n=%d\n", 2 * ctx.r, ctx.n);
        fclose(fp);
        return 2;
    }
    for (int i = 0; i < ctx.r; i++) {
        for (int j = 0; j < ctx.n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 63, &val) != 0) {
                fprintf(stderr, "ERROR: invalid entry (or CR/NUL) at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            ctx.H[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    if (pg4_complete) {
        int rk_pg4 = compute_rref(&ctx);
        if (rk_pg4 != ctx.r) {
            fprintf(stderr, "ERROR: rank(H)=%d != r=%d\n", rk_pg4, ctx.r);
            return 3;
        }
        return run_pg4_complete(&ctx, rk_pg4, nthreads);
    }

    for (int a = 0; a < ctx.r; a++) {
        for (int b = a; b < ctx.r; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < ctx.n; j++) {
                acc ^= gf64_mul[ctx.H[a][j]][gf64_frob[ctx.H[b][j]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT Hermitian self-orthogonal at (%d,%d)\n", a, b);
                return 2;
            }
        }
    }

    int rk = compute_rref(&ctx);
    if (rk != ctx.r) {
        fprintf(stderr, "ERROR: rank(H)=%d != r=%d\n", rk, ctx.r);
        return 3;
    }

    for (int j = 0; j < ctx.n; j++) {
        ctx.syn_col[j][0] = 0u;
        for (int c = 1; c < 64; c++) {
            uint64_t s = 0u;
            for (int i = 0; i < ctx.r; i++) {
                uint8_t entry = gf64_mul[gf64_frob[ctx.H[i][j]]][c];
                s |= ((uint64_t)entry) << (unsigned)(6 * i);
            }
            ctx.syn_col[j][c] = s;
        }
    }

    /* Fail-closed upfront check of hash-table capacity bounds for all requested weights. */
    if (max_w >= 6 && ctx.n >= 6) {
        int M = ctx.n / 2;
        if (M >= 3 && ctx.n - M >= 3) {
            uint64_t nL3 = ((uint64_t)M * (uint64_t)(M - 1) * (uint64_t)(M - 2) / 6u) * UINT64_C(3969);
            int crc = ht_check_capacity(nL3);
            if (crc != 0) return crc;
        }
        uint64_t max_p = (ctx.n >= 4) ? (uint64_t)(ctx.n - 4) : 0u;
        uint64_t nL2 = (max_p * (max_p > 0u ? max_p - 1u : 0u) / 2u) * UINT64_C(3969);
        int crc2 = ht_check_capacity(nL2);
        if (crc2 != 0) return crc2;
    }
    if (max_w >= 4 && ctx.n >= 4) {
        uint64_t n2 = ((uint64_t)ctx.n * (uint64_t)(ctx.n - 1) / 2u) * UINT64_C(3969);
        int crc3 = ht_check_capacity(n2);
        if (crc3 != 0) return crc3;
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    WeightResult wres[MAX_W + 1];
    memset(wres, 0, sizeof(wres));
    U128 total_logicals_le = u128_zero();
    for (int w = 1; w <= max_w; w++) {
        int wrc = 0;
        if (w == 1) wrc = check_w1(&ctx, &wres[w]);
        else if (w == 2) wrc = check_w2(&ctx, false, &wres[w]);
        else if (w == 3) wrc = check_w3(&ctx, false, &wres[w]);
        else if (w == 4) wrc = check_w4(&ctx, nthreads, false, &wres[w]);
        else if (w == 5) wrc = check_w5(&ctx, nthreads, false, &wres[w]);
        else if (w == 6) wrc = check_w6(&ctx, nthreads, false, &wres[w]);
        if (wrc != 0) return wrc;
        total_logicals_le = u128_add_u64(total_logicals_le, wres[w].log_proj);
    }

    bool wit_found = false;
    int wit_w = max_w + 1;
    int wit_pos[12] = {0};
    uint8_t wit_val[12] = {0};

    if (find_wit && total_logicals_le.hi == 0u && total_logicals_le.lo == 0u && wit_w <= ctx.n) {
        if (find_witness_by_subset(&ctx, wit_w, wit_pos, wit_val)) {
            wit_found = true;
        } else if (wit_w <= MAX_W) {
            WeightResult wr;
            memset(&wr, 0, sizeof(wr));
            int wrc = 0;
            if (wit_w == 2) wrc = check_w2(&ctx, true, &wr);
            else if (wit_w == 3) wrc = check_w3(&ctx, true, &wr);
            else if (wit_w == 4) wrc = check_w4(&ctx, nthreads, true, &wr);
            else if (wit_w == 5) wrc = check_w5(&ctx, nthreads, true, &wr);
            else if (wit_w == 6) wrc = check_w6(&ctx, nthreads, true, &wr);
            if (wrc != 0) return wrc;
            if (wr.has_witness) {
                wit_found = true;
                for (int t = 0; t < wit_w; t++) {
                    wit_pos[t] = wr.wit_pos[t];
                    wit_val[t] = wr.wit_val[t];
                }
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    int min_stab_wt_le = 0;
    for (int w = 1; w <= max_w; w++) {
        if (wres[w].stab_proj > 0u) { min_stab_wt_le = w; break; }
    }

    printf("{\"r\":%d,\"n\":%d,\"k\":%d,\"rank\":%d,\"max_w\":%d,\"min_stab_wt_le_max_w\":%d,\"elapsed_us\":%" PRIu64 ","
           "\"logicals_le_max_w\":",
           ctx.r, ctx.n, ctx.n - 2 * ctx.r, rk, max_w, min_stab_wt_le, elapsed_us);
    print_u128(u128_mul63(total_logicals_le));
    printf(",\"stab_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(u128_mul_u64_u64(wres[w].stab_proj, UINT64_C(63)));
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(u128_mul_u64_u64(wres[w].log_proj, UINT64_C(63)));
    }
    printf("]");
    if (wit_found) {
        printf(",\"witness\":{\"w\":%d,\"pos\":[", wit_w);
        for (int t = 0; t < wit_w; t++) printf("%s%d", (t ? "," : ""), wit_pos[t]);
        printf("],\"val\":[");
        for (int t = 0; t < wit_w; t++) printf("%s%u", (t ? "," : ""), (unsigned)wit_val[t]);
        printf("]}");
    } else {
        printf(",\"witness\":null");
    }
    printf("}\n");
    return 0;
}
