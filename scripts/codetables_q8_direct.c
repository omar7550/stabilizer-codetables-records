/*
 * Direct Exact Minimum-Weight Syndrome MITM Verifier for GF(64) Hermitian Codes (Engine 2).
 *
 * Completely independent of MacWilliams transforms. Directly operates on the
 * parity-check matrix H_bar = H^{(8)} over GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1).
 *
 * For a given r x n Hermitian self-orthogonal matrix H (r <= 10, n <= 100) and
 * target max_w = d - 1 (1 <= max_w <= 6):
 *   1) Independently verifies GF(64) field axioms, H * (H^{(8)})^T == 0, and rank(H) == r.
 *   2) Computes RREF(H) for exact O(r*n) membership testing v in rowspace(H).
 *   3) Exhaustively partitions all projective nonzero vectors of weight w = 1..max_w
 *      via exact syndrome Meet-in-the-Middle (0 double counting, 0 missed duplicates):
 *        - w=1, 2: direct
 *        - w=3: singleton table + pair probe
 *        - w=4: normalized left-pair table + right-pair probe (3 threads)
 *        - w=5: exact middle-pivot p=i_2 (c_2=1) balancing smaller-side hash + larger-side probe (3 threads)
 *        - w=6: exact 3-case midpoint M=n/2 partition (Case 1: i_2<M<=i_3; Case 2: i_2>=M; Case 3: i_3<M) (3 threads)
 *   4) Counts exact stabilizers stab_A[w] = 63 * stab_proj[w] and nontrivial logicals
 *      log_proj[w] for every 1 <= w <= max_w.
 *   5) Optionally (--find-witness) searches weight max_w + 1 (up to 7 via randomized
 *      or systematic single-witness search, or exact weight d<=6 early-exit) to output
 *      an explicit verified weight-(max_w+1) logical witness v in C \ C^\perp_H.
 *
 * Build with strict UBSan:
 *   gcc -std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined \
 *       -fno-sanitize-recover=undefined -pthread scripts/codetables_q8_direct.c \
 *       -o q8_direct
 */

#include <ctype.h>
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
#define MAX_THREADS 3
#define GF64_POLY 0x5Bu
#define EMPTY_SYN UINT64_MAX

static uint8_t gf64_mul[64][64];
static uint8_t gf64_inv[64];
static uint8_t gf64_frob[64];

static void init_gf64(void) {
    for (unsigned a = 0; a < 64; a++) {
        for (unsigned b = 0; b < 64; b++) {
            unsigned res = 0, aa = a, bb = b;
            for (int i = 0; i < 6; i++) {
                if (bb & 1u) res ^= aa;
                aa <<= 1;
                if (aa & 64u) aa ^= GF64_POLY;
                bb >>= 1;
            }
            gf64_mul[a][b] = (uint8_t)res;
        }
    }
    gf64_inv[0] = 0;
    for (unsigned a = 1; a < 64; a++) {
        uint8_t inv = 0;
        for (unsigned b = 1; b < 64; b++) {
            if (gf64_mul[a][b] == 1) {
                inv = (uint8_t)b;
                break;
            }
        }
        if (inv == 0) {
            fprintf(stderr, "FATAL: GF(64) inverse failed for %u\n", a);
            exit(10);
        }
        gf64_inv[a] = inv;
    }
    for (unsigned a = 0; a < 64; a++) {
        uint8_t a2 = gf64_mul[a][a];
        uint8_t a4 = gf64_mul[a2][a2];
        gf64_frob[a] = gf64_mul[a4][a4];
    }
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    return x;
}

/* Pack up to 3 (idx, val) pairs: 13 bits each (7-bit idx, 6-bit val) */
static inline uint64_t pack1(int i0, int c0) {
    return ((uint64_t)i0) | ((uint64_t)c0 << 7);
}
static inline uint64_t pack2(int i0, int c0, int i1, int c1) {
    return pack1(i0, c0) | (((uint64_t)i1 | ((uint64_t)c1 << 7)) << 13);
}
static inline uint64_t pack3(int i0, int c0, int i1, int c1, int i2, int c2) {
    return pack2(i0, c0, i1, c1) | (((uint64_t)i2 | ((uint64_t)c2 << 7)) << 26);
}
static inline void unpack_k(uint64_t p, int k, int *idxs, uint8_t *vals) {
    for (int t = 0; t < k; t++) {
        uint64_t chunk = (p >> (13 * t)) & 0x1FFFu;
        idxs[t] = (int)(chunk & 0x7Fu);
        vals[t] = (uint8_t)((chunk >> 7) & 0x3Fu);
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
    U128 z = {0, 0};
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
    U128 bv = {0, b};
    return u128_add(a, bv);
}

static inline U128 u128_mul_u64_u64(uint64_t x, uint64_t m) {
    uint64_t x_lo = x & UINT64_C(0xFFFFFFFF);
    uint64_t x_hi = x >> 32;
    uint64_t m_lo = m & UINT64_C(0xFFFFFFFF);
    uint64_t m_hi = m >> 32;
    uint64_t p0 = x_lo * m_lo;
    uint64_t p1 = x_lo * m_hi;
    uint64_t p2 = x_hi * m_lo;
    uint64_t p3 = x_hi * m_hi;
    uint64_t mid = (p0 >> 32) + (p1 & UINT64_C(0xFFFFFFFF)) + (p2 & UINT64_C(0xFFFFFFFF));
    U128 r;
    r.lo = (p0 & UINT64_C(0xFFFFFFFF)) | (mid << 32);
    r.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return r;
}

static inline U128 u128_mul63(U128 a) {
    U128 r = u128_mul_u64_u64(a.lo, UINT64_C(63));
    r.hi += a.hi * UINT64_C(63);
    return r;
}

static void print_u128(U128 v) {
    if (v.hi == 0) {
        printf("%" PRIu64, v.lo);
        return;
    }
    char buf[40];
    int len = 0;
    while (v.hi != 0 || v.lo != 0) {
        uint64_t rem = 0;
        uint32_t limbs[4] = {
            (uint32_t)(v.hi >> 32),
            (uint32_t)(v.hi & UINT64_C(0xFFFFFFFF)),
            (uint32_t)(v.lo >> 32),
            (uint32_t)(v.lo & UINT64_C(0xFFFFFFFF)),
        };
        uint32_t q[4];
        for (int i = 0; i < 4; i++) {
            uint64_t cur = (rem << 32) | (uint64_t)limbs[i];
            q[i] = (uint32_t)(cur / 10u);
            rem = cur % 10u;
        }
        buf[len++] = (char)('0' + rem);
        v.hi = ((uint64_t)q[0] << 32) | (uint64_t)q[1];
        v.lo = ((uint64_t)q[2] << 32) | (uint64_t)q[3];
    }
    for (int i = len - 1; i >= 0; i--) putchar(buf[i]);
}

static int ht_init(HashTable *ht, size_t expected_items) {
    if (expected_items > (SIZE_MAX - 16u) / 2u) return -1;
    size_t need = expected_items * 2u + 16u;
    size_t cap = 1024;
    while (cap < need) {
        if (cap > SIZE_MAX / 2u) return -1;
        cap <<= 1;
    }
    if (cap > SIZE_MAX / sizeof(HTEntry)) return -1;
    ht->entries = (HTEntry *)malloc(cap * sizeof(HTEntry));
    if (!ht->entries) return -1;
    for (size_t i = 0; i < cap; i++) ht->entries[i].syn = EMPTY_SYN;
    ht->cap = cap;
    ht->mask = cap - 1;
    ht->count = 0;
    return 0;
}

static void ht_free(HashTable *ht) {
    free(ht->entries);
    ht->entries = NULL;
    ht->cap = 0;
    ht->mask = 0;
    ht->count = 0;
}

static inline void ht_insert(HashTable *ht, uint64_t syn, uint64_t payload) {
    size_t idx = (size_t)(mix64(syn) & ht->mask);
    while (ht->entries[idx].syn != EMPTY_SYN) {
        idx = (idx + 1) & ht->mask;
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
            if (ctx->rref[i][col] != 0) {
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
        uint8_t acc = 0;
        for (int t = 0; t < w; t++) {
            /* H * (v^{(8)})^T == 0 */
            acc ^= gf64_mul[ctx->H[i][pos[t]]][gf64_frob[val[t]]];
        }
        if (acc != 0) return false;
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

static void check_w1(const CodeCtx *ctx, WeightResult *res) {
    for (int i0 = 0; i0 < ctx->n; i0++) {
        if (ctx->syn_col[i0][1] == 0) {
            int pos[1] = {i0};
            uint8_t val[1] = {1};
            record_candidate(ctx, 1, pos, val, res);
        }
    }
}

static void check_w2(const CodeCtx *ctx, bool stop_on_logical, WeightResult *res) {
    for (int i0 = 0; i0 < ctx->n; i0++) {
        uint64_t s0 = ctx->syn_col[i0][1];
        for (int i1 = i0 + 1; i1 < ctx->n; i1++) {
            for (int c1 = 1; c1 < 64; c1++) {
                if (s0 == ctx->syn_col[i1][c1]) {
                    int pos[2] = {i0, i1};
                    uint8_t val[2] = {1, (uint8_t)c1};
                    record_candidate(ctx, 2, pos, val, res);
                    if (stop_on_logical && res->has_witness) return;
                }
            }
        }
    }
}

static void check_w3(const CodeCtx *ctx, bool stop_on_logical, WeightResult *res) {
    HashTable ht;
    if (ht_init(&ht, (size_t)ctx->n * 63u) != 0) exit(11);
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
                            uint8_t val[3] = {1, (uint8_t)c1, c2[0]};
                            record_candidate(ctx, 3, pos, val, res);
                            if (stop_on_logical && res->has_witness) {
                                ht_free(&ht);
                                return;
                            }
                        }
                    }
                    idx = (idx + 1) & ht.mask;
                }
            }
        }
    }
    ht_free(&ht);
}

/* ---------- w = 4 (3 threads) ---------- */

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
                        idx = (idx + 1) & ht->mask;
                    }
                }
            }
        }
    }
    return NULL;
}

static void check_w4(const CodeCtx *ctx, int nthreads, bool stop_on_logical, WeightResult *res) {
    size_t n_left = ((size_t)ctx->n * (size_t)(ctx->n - 1) / 2u) * 63u;
    HashTable ht;
    if (ht_init(&ht, n_left) != 0) exit(11);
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
    for (int t = 0; t < nthreads; t++) {
        args[t].ctx = ctx;
        args[t].ht = &ht;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        args[t].stop_on_logical = stop_on_logical;
        if (pthread_create(&th[t], NULL, w4_worker, &args[t]) != 0) exit(12);
    }
    for (int t = 0; t < nthreads; t++) {
        if (pthread_join(th[t], NULL) != 0) exit(12);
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

/* ---------- w = 5 (exact middle pivot p = i_2, c_2 = 1, 3 threads) ---------- */

typedef struct {
    const CodeCtx *ctx;
    const HashTable *ht;
    int p;
    int probe_lo;
    int probe_hi; /* exclusive */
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
                                val[0] = hv[0]; val[1] = hv[1]; val[2] = 1; val[3] = (uint8_t)ca; val[4] = (uint8_t)cb;
                            } else {
                                pos[0] = a; pos[1] = b; pos[2] = p; pos[3] = hi[0]; pos[4] = hi[1];
                                val[0] = (uint8_t)ca; val[1] = (uint8_t)cb; val[2] = 1; val[3] = hv[0]; val[4] = hv[1];
                            }
                            record_candidate(ctx, 5, pos, val, &arg->res);
                            if (arg->stop_on_logical && arg->res.has_witness) return NULL;
                        }
                        idx = (idx + 1) & ht->mask;
                    }
                }
            }
        }
    }
    return NULL;
}

static void check_w5(const CodeCtx *ctx, int nthreads, bool stop_on_logical, WeightResult *res) {
    const int n = ctx->n;
    for (int p = 2; p <= n - 3; p++) {
        if (stop_on_logical && res->has_witness) return;
        int nL = p;
        int nR = n - 1 - p;
        bool hash_left = (nL <= nR);
        int h_lo = hash_left ? 0 : (p + 1);
        int h_hi = hash_left ? p : n;
        int p_lo = hash_left ? (p + 1) : 0;
        int p_hi = hash_left ? n : p;
        size_t h_cnt = ((size_t)(h_hi - h_lo) * (size_t)(h_hi - h_lo - 1) / 2u) * 3969u;

        HashTable ht;
        if (ht_init(&ht, h_cnt) != 0) exit(11);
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
            if (pthread_create(&th[t], NULL, w5_worker, &args[t]) != 0) exit(12);
        }
        for (int t = 0; t < nthreads; t++) {
            if (pthread_join(th[t], NULL) != 0) exit(12);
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
}

/* ---------- w = 6 (exact 3-case midpoint M = n/2 partition, 3 threads) ---------- */

typedef struct {
    const CodeCtx *ctx;
    const HashTable *ht;
    int mode; /* 1: Case1 (probe R triples, hash L triples); 2: Case2 (probe R triples >p, hash L pairs <p); 3: Case3 (probe L triples <p, hash R pairs >p) */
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
                                        val[0] = lv[0]; val[1] = lv[1]; val[2] = 1;
                                        val[3] = (uint8_t)ca; val[4] = (uint8_t)cb; val[5] = (uint8_t)cc;
                                    } else {
                                        int ri[2];
                                        uint8_t rv[2];
                                        unpack_k(ht->entries[idx].payload, 2, ri, rv);
                                        pos[0] = a; pos[1] = b; pos[2] = c;
                                        pos[3] = arg->p; pos[4] = ri[0]; pos[5] = ri[1];
                                        val[0] = (uint8_t)ca; val[1] = (uint8_t)cb; val[2] = (uint8_t)cc;
                                        val[3] = 1; val[4] = rv[0]; val[5] = rv[1];
                                    }
                                    record_candidate(ctx, 6, pos, val, &arg->res);
                                    if (arg->stop_on_logical && arg->res.has_witness) return NULL;
                                }
                                idx = (idx + 1) & ht->mask;
                            }
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

static void run_w6_phase(
    const CodeCtx *ctx, const HashTable *ht, int mode, int p,
    int probe_lo, int probe_hi, int nthreads, bool stop_on_logical, WeightResult *res
) {
    pthread_t th[MAX_THREADS];
    W6Arg args[MAX_THREADS];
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
        if (pthread_create(&th[t], NULL, w6_worker, &args[t]) != 0) exit(12);
    }
    for (int t = 0; t < nthreads; t++) {
        if (pthread_join(th[t], NULL) != 0) exit(12);
        res->stab_proj += args[t].res.stab_proj;
        res->log_proj += args[t].res.log_proj;
        if (args[t].res.has_witness && !res->has_witness) {
            res->has_witness = true;
            res->wit_w = args[t].res.wit_w;
            memcpy(res->wit_pos, args[t].res.wit_pos, sizeof(res->wit_pos));
            memcpy(res->wit_val, args[t].res.wit_val, sizeof(res->wit_val));
        }
    }
}

static void check_w6(const CodeCtx *ctx, int nthreads, bool stop_on_logical, WeightResult *res) {
    const int n = ctx->n;
    if (n < 6) return;
    const int M = n / 2;

    /* Case 1: i_2 < M <= i_3 (c_0 = 1) */
    if (M >= 3 && n - M >= 3) {
        size_t nL3 = ((size_t)M * (size_t)(M - 1) * (size_t)(M - 2) / 6u) * 3969u;
        HashTable ht;
        if (ht_init(&ht, nL3) != 0) exit(11);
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
        run_w6_phase(ctx, &ht, 1, 0, M, n, nthreads, stop_on_logical, res);
        ht_free(&ht);
        if (stop_on_logical && res->has_witness) return;
    }

    /* Case 2: i_2 >= M, pivot p = i_2 in [max(2, M) .. n - 4], c_2 = 1 */
    int p2_start = (M > 2) ? M : 2;
    for (int p = p2_start; p <= n - 4; p++) {
        size_t nL2 = ((size_t)p * (size_t)(p - 1) / 2u) * 3969u;
        HashTable ht;
        if (ht_init(&ht, nL2) != 0) exit(11);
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
        run_w6_phase(ctx, &ht, 2, p, p + 1, n, nthreads, stop_on_logical, res);
        ht_free(&ht);
        if (stop_on_logical && res->has_witness) return;
    }

    /* Case 3: i_3 < M, pivot p = i_3 in [3 .. min(M - 1, n - 3)], c_3 = 1 */
    int p3_end = (M - 1 < n - 3) ? (M - 1) : (n - 3);
    for (int p = 3; p <= p3_end; p++) {
        int nR = n - 1 - p;
        size_t nR2 = ((size_t)nR * (size_t)(nR - 1) / 2u) * 3969u;
        HashTable ht;
        if (ht_init(&ht, nR2) != 0) exit(11);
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
        run_w6_phase(ctx, &ht, 3, p, 0, p, nthreads, stop_on_logical, res);
        ht_free(&ht);
        if (stop_on_logical && res->has_witness) return;
    }
}

/* Find a weight-d witness (for d = 7 or any d <= min(n, 12)) via direct random-column-subset RREF nullspace solve */
static bool find_witness_by_subset(const CodeCtx *ctx, int target_w, int *out_pos, uint8_t *out_val) {
    if (target_w < 1 || target_w > ctx->n || target_w > 12) return false;
    /* Try deterministic xorshift64 random subsets of size target_w */
    uint64_t rng = UINT64_C(0x9e3779b97f4a7c15);
    int perm[MAX_N];
    for (int i = 0; i < ctx->n; i++) perm[i] = i;

    for (int trial = 0; trial < 200000; trial++) {
        /* Partial Fisher-Yates for target_w columns */
        for (int k = 0; k < target_w; k++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            int j = k + (int)(rng % (uint64_t)(ctx->n - k));
            int tmp = perm[k]; perm[k] = perm[j]; perm[j] = tmp;
        }
        /* Solve H_bar[:, subset] * x = 0 over GF(64) */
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
            /* Find a free column */
            bool is_piv[12] = {false};
            for (int i = 0; i < row; i++) is_piv[piv_c[i]] = true;
            for (int fcol = 0; fcol < target_w; fcol++) {
                if (is_piv[fcol]) continue;
                uint8_t x[12] = {0};
                x[fcol] = 1;
                for (int i = 0; i < row; i++) x[piv_c[i]] = M[i][fcol];
                /* Check exact weight == target_w */
                int wt = 0;
                for (int k = 0; k < target_w; k++) if (x[k]) wt++;
                if (wt != target_w) continue;
                /* Sort (perm[k], x[k]) by column index */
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
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < min_v || v > max_v) return -1;
    *out = (int)v;
    return 0;
}

static int read_int_token(FILE *fp, int min_v, int max_v, int *out) {
    int c;
    do {
        c = fgetc(fp);
        if (c == EOF) return -1;
    } while (isspace((unsigned char)c));

    char buf[64];
    size_t len = 0;
    while (c != EOF && !isspace((unsigned char)c)) {
        if (len + 1 >= sizeof(buf)) return -1;
        if (c < '0' || c > '9') return -1;
        buf[len++] = (char)c;
        c = fgetc(fp);
    }
    buf[len] = '\0';
    return parse_int_strict(buf, min_v, max_v, out);
}

static int check_eof_strict(FILE *fp) {
    int c;
    do {
        c = fgetc(fp);
        if (c == EOF) return 0;
    } while (isspace((unsigned char)c));
    return -1;
}

int main(int argc, char **argv) {
    init_gf64();
    const char *path = NULL;
    int max_w = 0;
    int nthreads = 3;
    bool find_wit = false;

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
        } else if (argv[i][0] != '-') {
            path = argv[i];
        } else {
            fprintf(stderr, "ERROR: unknown arg %s\n", argv[i]);
            return 1;
        }
    }
    if (!path || max_w == 0) {
        fprintf(stderr, "Usage: %s --max-w <1..6> [--threads 1..3] [--find-witness] <matrix_file>\n", argv[0]);
        return 1;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    CodeCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (read_int_token(fp, 1, MAX_R, &ctx.r) != 0 || read_int_token(fp, 1, MAX_N, &ctx.n) != 0) {
        fprintf(stderr, "ERROR: invalid header\n");
        fclose(fp);
        return 1;
    }
    for (int i = 0; i < ctx.r; i++) {
        for (int j = 0; j < ctx.n; j++) {
            int val = -1;
            if (read_int_token(fp, 0, 63, &val) != 0) {
                fprintf(stderr, "ERROR: invalid entry at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            ctx.H[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    /* Verify Hermitian self-orthogonality */
    for (int a = 0; a < ctx.r; a++) {
        for (int b = a; b < ctx.r; b++) {
            uint8_t acc = 0;
            for (int j = 0; j < ctx.n; j++) {
                acc ^= gf64_mul[ctx.H[a][j]][gf64_frob[ctx.H[b][j]]];
            }
            if (acc != 0) {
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

    /* Precompute packed syndrome table for H_bar = H^{(8)} */
    for (int j = 0; j < ctx.n; j++) {
        ctx.syn_col[j][0] = 0;
        for (int c = 1; c < 64; c++) {
            uint64_t s = 0;
            for (int i = 0; i < ctx.r; i++) {
                uint8_t entry = gf64_mul[gf64_frob[ctx.H[i][j]]][c];
                s |= ((uint64_t)entry) << (6 * i);
            }
            ctx.syn_col[j][c] = s;
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    WeightResult wres[MAX_W + 1];
    memset(wres, 0, sizeof(wres));
    U128 total_logicals_le = u128_zero();
    for (int w = 1; w <= max_w; w++) {
        if (w == 1) check_w1(&ctx, &wres[w]);
        else if (w == 2) check_w2(&ctx, false, &wres[w]);
        else if (w == 3) check_w3(&ctx, false, &wres[w]);
        else if (w == 4) check_w4(&ctx, nthreads, false, &wres[w]);
        else if (w == 5) check_w5(&ctx, nthreads, false, &wres[w]);
        else if (w == 6) check_w6(&ctx, nthreads, false, &wres[w]);
        total_logicals_le = u128_add_u64(total_logicals_le, wres[w].log_proj);
    }

    bool wit_found = false;
    int wit_w = max_w + 1;
    int wit_pos[12] = {0};
    uint8_t wit_val[12] = {0};

    if (find_wit && total_logicals_le.hi == 0 && total_logicals_le.lo == 0 && wit_w <= ctx.n) {
        /* Try fast subset nullspace finder first, then exact exhaustive early-exit for all w <= 6 */
        if (find_witness_by_subset(&ctx, wit_w, wit_pos, wit_val)) {
            wit_found = true;
        } else if (wit_w <= MAX_W) {
            WeightResult wr;
            memset(&wr, 0, sizeof(wr));
            if (wit_w == 2) check_w2(&ctx, true, &wr);
            else if (wit_w == 3) check_w3(&ctx, true, &wr);
            else if (wit_w == 4) check_w4(&ctx, nthreads, true, &wr);
            else if (wit_w == 5) check_w5(&ctx, nthreads, true, &wr);
            else if (wit_w == 6) check_w6(&ctx, nthreads, true, &wr);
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
    double elapsed = (double)(t1.tv_sec - t0.tv_sec) + 1e-9 * (double)(t1.tv_nsec - t0.tv_nsec);

    printf("{\"r\":%d,\"n\":%d,\"k\":%d,\"rank\":%d,\"max_w\":%d,\"elapsed_s\":%.6f,"
           "\"logicals_le_max_w\":",
           ctx.r, ctx.n, ctx.n - 2 * ctx.r, rk, max_w, elapsed);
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
        for (int t = 0; t < wit_w; t++) printf("%s%u", (t ? "," : ""), wit_val[t]);
        printf("]}");
    } else {
        printf(",\"witness\":null");
    }
    printf("}\n");
    return 0;
}
