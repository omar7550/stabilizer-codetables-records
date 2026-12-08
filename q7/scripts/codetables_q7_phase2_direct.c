/*
 * Direct Exact Minimum-Weight Syndrome MITM Verifier for Septenary (q=7, GF(49)/GF(7))
 * Stabilizer Codes — Phase 2 (Engine 2).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 *
 * Completely independent of MacWilliams transforms and bit-slicing. Supports three modes:
 *   1) f49 (default): r x n Hermitian self-orthogonal matrix H over
 *      GF(49) = GF(7)[i]/(i^2 + 1), u = a + 7*b, conj(u) = u^7.
 *      Verifies H * (H^{(7)})^T == 0 and rank(H) == r via RREF, exhaustively partitions
 *      all projective nonzero vectors of weight w = 1..max_w (max_w <= 6) via exact
 *      disjoint-partition syndrome MITM (1..4 POSIX threads), and optionally (--find-witness)
 *      locates and verifies an explicit weight-(max_w+1) logical witness v in S^{perp_H} \ S.
 *   2) gf7 (--gf7): s x 2n GF(7)-linear symplectic stabilizer matrix H = [X | Z]
 *      (1 <= s <= 20, 1 <= n <= 64). Verifies H J H^T == 0 (mod 7) and rank(H) == s via RREF,
 *      exhaustively verifies weight w = 1..max_w (max_w <= 5) via disjoint-partition MITM,
 *      and optionally (--find-witness) produces an explicit weight-(max_w+1) witness in S^{perp_s} \ S.
 *   3) pg4_complete (--pg4-complete): exhaustively checks completeness of a 5 x n column set
 *      in PG(4, 49) across all (49^5 - 1)/48 = 5,884,901 normalized projective points under
 *      <= 3-column spans (1..4 POSIX threads).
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
#define MAX_W 6
#define MAX_THREADS 4
#define EMPTY_SYN UINT64_MAX
/* Cap single hash table at 2^25 slots (512 MiB) to fail-closed cleanly before OOM. */
#define MAX_HT_CAP (UINT64_C(1) << 25u)

static uint8_t f49_add[49][49];
static uint8_t f49_sub[49][49];
static uint8_t f49_mul[49][49];
static uint8_t f49_inv[49];
static uint8_t f49_conj[49];
static uint8_t f49_neg[49];
static const uint8_t f7_inv[7] = {0u, 1u, 4u, 5u, 2u, 3u, 6u};

static void init_f49(void) {
    for (unsigned u = 0u; u < 49u; u++) {
        unsigned a = u % 7u;
        unsigned b = u / 7u;
        f49_conj[u] = (uint8_t)(a + 7u * ((7u - b) % 7u));
        f49_neg[u] = (uint8_t)(((7u - a) % 7u) + 7u * ((7u - b) % 7u));
        for (unsigned v = 0u; v < 49u; v++) {
            unsigned c = v % 7u;
            unsigned d = v / 7u;
            f49_add[u][v] = (uint8_t)(((a + c) % 7u) + 7u * ((b + d) % 7u));
            f49_sub[u][v] = (uint8_t)(((a + 7u - c) % 7u) + 7u * ((b + 7u - d) % 7u));
            unsigned re = (a * c + 49u - b * d) % 7u;
            unsigned im = (a * d + b * c) % 7u;
            f49_mul[u][v] = (uint8_t)(re + 7u * im);
        }
    }
    f49_inv[0] = 0u;
    for (unsigned u = 1u; u < 49u; u++) {
        uint8_t inv = 0u;
        for (unsigned v = 1u; v < 49u; v++) {
            if (f49_mul[u][v] == 1u) { inv = (uint8_t)v; break; }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(49) inverse failed for %u\n", u);
            exit(3);
        }
        f49_inv[u] = inv;
    }
}

/* ---------- Strict ASCII whitespace-token parser (LF/space/tab only) ---------- */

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

/* ---------- Portable 128-bit unsigned integer (no __int128) ---------- */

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

static inline U128 u128_mul_small(U128 a, uint64_t m) {
    U128 r = u128_mul_u64_u64(a.lo, m);
    r.hi += a.hi * m;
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

/* ---------- Open-addressing hash table with fail-closed capacity guard ---------- */

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30u;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27u;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31u;
    return x;
}

/* Payload packing: each (pos:7 | val:6) uses 13 bits; up to 4 coords in uint64_t (52 bits). */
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
static inline int unpack_idx_at(uint64_t p, int t) {
    return (int)((p >> (unsigned)(13 * t)) & UINT64_C(0x7F));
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

/* ---------- GF(49) syndrome helpers (6 bits per row, r <= 10) ---------- */

static inline uint64_t syn_add_f49(uint64_t a, uint64_t b, int r) {
    uint64_t out = 0u;
    for (int row = 0; row < r; row++) {
        unsigned sh = (unsigned)(6 * row);
        uint8_t va = (uint8_t)((a >> sh) & UINT64_C(0x3F));
        uint8_t vb = (uint8_t)((b >> sh) & UINT64_C(0x3F));
        out |= ((uint64_t)f49_add[va][vb]) << sh;
    }
    return out;
}

static inline uint64_t syn_neg_f49(uint64_t a, int r) {
    uint64_t out = 0u;
    for (int row = 0; row < r; row++) {
        unsigned sh = (unsigned)(6 * row);
        uint8_t va = (uint8_t)((a >> sh) & UINT64_C(0x3F));
        out |= ((uint64_t)f49_neg[va]) << sh;
    }
    return out;
}

typedef struct {
    int r;
    int n;
    uint8_t H[MAX_R][MAX_N];
    uint8_t rref[MAX_R][MAX_N];
    int piv_col[MAX_R];
    uint64_t syn_col[MAX_N][49];
    uint64_t neg_syn_col[MAX_N][49];
} F49Ctx;

static int compute_rref_f49(F49Ctx *ctx) {
    memcpy(ctx->rref, ctx->H, sizeof(ctx->H));
    int row = 0;
    for (int col = 0; col < ctx->n && row < ctx->r; col++) {
        int piv = -1;
        for (int i = row; i < ctx->r; i++) {
            if (ctx->rref[i][col] != 0u) { piv = i; break; }
        }
        if (piv < 0) continue;
        if (piv != row) {
            for (int j = 0; j < ctx->n; j++) {
                uint8_t tmp = ctx->rref[row][j];
                ctx->rref[row][j] = ctx->rref[piv][j];
                ctx->rref[piv][j] = tmp;
            }
        }
        uint8_t inv = f49_inv[ctx->rref[row][col]];
        for (int j = 0; j < ctx->n; j++) ctx->rref[row][j] = f49_mul[ctx->rref[row][j]][inv];
        for (int i = 0; i < ctx->r; i++) {
            if (i == row) continue;
            uint8_t f = ctx->rref[i][col];
            if (!f) continue;
            for (int j = 0; j < ctx->n; j++) {
                ctx->rref[i][j] = f49_sub[ctx->rref[i][j]][f49_mul[f][ctx->rref[row][j]]];
            }
        }
        ctx->piv_col[row] = col;
        row++;
    }
    return row;
}

static bool is_in_rowspace_f49(const F49Ctx *ctx, int w, const int *pos, const uint8_t *val) {
    uint8_t v[MAX_N];
    memset(v, 0, (size_t)ctx->n);
    for (int t = 0; t < w; t++) v[pos[t]] = val[t];

    uint8_t recon[MAX_N];
    memset(recon, 0, (size_t)ctx->n);
    for (int i = 0; i < ctx->r; i++) {
        uint8_t coeff = v[ctx->piv_col[i]];
        if (!coeff) continue;
        for (int j = 0; j < ctx->n; j++) {
            recon[j] = f49_add[recon[j]][f49_mul[coeff][ctx->rref[i][j]]];
        }
    }
    return memcmp(v, recon, (size_t)ctx->n) == 0;
}

static bool verify_syndrome_f49(const F49Ctx *ctx, int w, const int *pos, const uint8_t *val) {
    for (int i = 0; i < ctx->r; i++) {
        uint8_t acc = 0u;
        for (int t = 0; t < w; t++) {
            acc = f49_add[acc][f49_mul[ctx->H[i][pos[t]]][f49_conj[val[t]]]];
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

static inline void record_f49(const F49Ctx *ctx, int w, const int *pos, const uint8_t *val, WeightResult *res) {
    if (is_in_rowspace_f49(ctx, w, pos, val)) {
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

static void merge_result(WeightResult *dst, const WeightResult *src) {
    dst->stab_proj += src->stab_proj;
    dst->log_proj += src->log_proj;
    if (!dst->has_witness && src->has_witness) {
        dst->has_witness = true;
        dst->wit_w = src->wit_w;
        for (int t = 0; t < src->wit_w; t++) {
            dst->wit_pos[t] = src->wit_pos[t];
            dst->wit_val[t] = src->wit_val[t];
        }
    }
}

/* ---------- f49 exact MITM weights w = 1..6 ---------- */

static int check_f49_w1(const F49Ctx *ctx, WeightResult *res) {
    for (int i0 = 0; i0 < ctx->n; i0++) {
        if (ctx->syn_col[i0][1] == 0u) {
            int pos[1] = {i0};
            uint8_t val[1] = {1u};
            record_f49(ctx, 1, pos, val, res);
        }
    }
    return 0;
}

static int check_f49_w2(const F49Ctx *ctx, WeightResult *res) {
    const int r = ctx->r;
    for (int i0 = 0; i0 < ctx->n; i0++) {
        uint64_t neg0 = syn_neg_f49(ctx->syn_col[i0][1], r);
        for (int i1 = i0 + 1; i1 < ctx->n; i1++) {
            for (int c1 = 1; c1 < 49; c1++) {
                if (ctx->syn_col[i1][c1] == neg0) {
                    int pos[2] = {i0, i1};
                    uint8_t val[2] = {1u, (uint8_t)c1};
                    record_f49(ctx, 2, pos, val, res);
                }
            }
        }
    }
    return 0;
}

static int check_f49_w3(const F49Ctx *ctx, WeightResult *res) {
    const int n = ctx->n;
    const int r = ctx->r;
    if (n < 3) return 0;
    HashTable ht;
    int hrc = ht_init(&ht, (uint64_t)n * UINT64_C(48));
    if (hrc != 0) return hrc;
    for (int i2 = 2; i2 < n; i2++) {
        for (int c2 = 1; c2 < 49; c2++) {
            ht_insert(&ht, ctx->syn_col[i2][c2], pack1(i2, c2));
        }
    }
    for (int i0 = 0; i0 < n - 2; i0++) {
        uint64_t s0 = ctx->syn_col[i0][1];
        for (int i1 = i0 + 1; i1 < n - 1; i1++) {
            for (int c1 = 1; c1 < 49; c1++) {
                uint64_t target = syn_neg_f49(syn_add_f49(s0, ctx->syn_col[i1][c1], r), r);
                size_t idx = (size_t)(mix64(target) & ht.mask);
                while (ht.entries[idx].syn != EMPTY_SYN) {
                    if (ht.entries[idx].syn == target) {
                        int i2;
                        uint8_t c2;
                        unpack_k(ht.entries[idx].payload, 1, &i2, &c2);
                        if (i2 > i1) {
                            int pos[3] = {i0, i1, i2};
                            uint8_t val[3] = {1u, (uint8_t)c1, c2};
                            record_f49(ctx, 3, pos, val, res);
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

/* Threaded w = 4 (3-case midpoint split at M = n / 2) */
typedef struct {
    const F49Ctx *ctx;
    const HashTable *ht;
    int M;
    int mode; /* 1 = Case 1 (2+2), 2 = Case 2 (1+1+2), 3 = Case 3 (2+1+1) */
    int tid;
    int nthreads;
    WeightResult res;
} W4WorkerArg;

static void *w4_worker_fn(void *arg_void) {
    W4WorkerArg *a = (W4WorkerArg *)arg_void;
    const F49Ctx *ctx = a->ctx;
    const HashTable *ht = a->ht;
    const int n = ctx->n;
    const int r = ctx->r;
    const int M = a->M;
    memset(&a->res, 0, sizeof(a->res));

    if (a->mode == 1) {
        int task = 0;
        for (int i0 = 0; i0 < M; i0++) {
            uint64_t s0 = ctx->syn_col[i0][1];
            for (int i1 = i0 + 1; i1 < M; i1++) {
                if ((task++ % a->nthreads) != a->tid) continue;
                for (int c1 = 1; c1 < 49; c1++) {
                    uint64_t target = syn_neg_f49(syn_add_f49(s0, ctx->syn_col[i1][c1], r), r);
                    size_t idx = (size_t)(mix64(target) & ht->mask);
                    while (ht->entries[idx].syn != EMPTY_SYN) {
                        if (ht->entries[idx].syn == target) {
                            int rpos[2];
                            uint8_t rval[2];
                            unpack_k(ht->entries[idx].payload, 2, rpos, rval);
                            int pos[4] = {i0, i1, rpos[0], rpos[1]};
                            uint8_t val[4] = {1u, (uint8_t)c1, rval[0], rval[1]};
                            record_f49(ctx, 4, pos, val, &a->res);
                        }
                        idx = (idx + 1u) & ht->mask;
                    }
                }
            }
        }
    } else if (a->mode == 2) {
        /* 2nd coord p in [M, n-3] with v_p = 1; i0 in [0, p) in ht; i2 < i3 in (p, n) */
        int task = 0;
        for (int p = M; p <= n - 3; p++) {
            uint64_t sp = ctx->syn_col[p][1];
            for (int i2 = p + 1; i2 <= n - 2; i2++) {
                if ((task++ % a->nthreads) != a->tid) continue;
                for (int i3 = i2 + 1; i3 < n; i3++) {
                    for (int c2 = 1; c2 < 49; c2++) {
                        uint64_t sp2 = syn_add_f49(sp, ctx->syn_col[i2][c2], r);
                        for (int c3 = 1; c3 < 49; c3++) {
                            uint64_t target = syn_neg_f49(syn_add_f49(sp2, ctx->syn_col[i3][c3], r), r);
                            size_t idx = (size_t)(mix64(target) & ht->mask);
                            while (ht->entries[idx].syn != EMPTY_SYN) {
                                if (ht->entries[idx].syn == target) {
                                    int i0 = unpack_idx_at(ht->entries[idx].payload, 0);
                                    if (i0 < p) {
                                        int lpos[1];
                                        uint8_t lval[1];
                                        unpack_k(ht->entries[idx].payload, 1, lpos, lval);
                                        int pos[4] = {lpos[0], p, i2, i3};
                                        uint8_t val[4] = {lval[0], 1u, (uint8_t)c2, (uint8_t)c3};
                                        record_f49(ctx, 4, pos, val, &a->res);
                                    }
                                }
                                idx = (idx + 1u) & ht->mask;
                            }
                        }
                    }
                }
            }
        }
    } else {
        /* 3rd coord p in [2, M-1] with v_p = 1; i3 in (p, n) in ht; i0 < i1 in [0, p) */
        int task = 0;
        for (int p = 2; p < M; p++) {
            uint64_t sp = ctx->syn_col[p][1];
            for (int i0 = 0; i0 < p - 1; i0++) {
                if ((task++ % a->nthreads) != a->tid) continue;
                for (int i1 = i0 + 1; i1 < p; i1++) {
                    for (int c0 = 1; c0 < 49; c0++) {
                        uint64_t sp0 = syn_add_f49(sp, ctx->syn_col[i0][c0], r);
                        for (int c1 = 1; c1 < 49; c1++) {
                            uint64_t target = syn_neg_f49(syn_add_f49(sp0, ctx->syn_col[i1][c1], r), r);
                            size_t idx = (size_t)(mix64(target) & ht->mask);
                            while (ht->entries[idx].syn != EMPTY_SYN) {
                                if (ht->entries[idx].syn == target) {
                                    int i3 = unpack_idx_at(ht->entries[idx].payload, 0);
                                    if (i3 > p) {
                                        int rpos[1];
                                        uint8_t rval[1];
                                        unpack_k(ht->entries[idx].payload, 1, rpos, rval);
                                        int pos[4] = {i0, i1, p, rpos[0]};
                                        uint8_t val[4] = {(uint8_t)c0, (uint8_t)c1, 1u, rval[0]};
                                        record_f49(ctx, 4, pos, val, &a->res);
                                    }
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

static int run_w4_stage(const F49Ctx *ctx, const HashTable *ht, int M, int mode, int nthreads, WeightResult *res) {
    pthread_t threads[MAX_THREADS];
    W4WorkerArg args[MAX_THREADS];
    int started = 0;
    for (int t = 0; t < nthreads; t++) {
        args[t].ctx = ctx;
        args[t].ht = ht;
        args[t].M = M;
        args[t].mode = mode;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        int rc = pthread_create(&threads[t], NULL, w4_worker_fn, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
            for (int j = 0; j < started; j++) {
                if (pthread_join(threads[j], NULL) != 0) return 3;
            }
            return 3;
        }
        started++;
    }
    for (int t = 0; t < nthreads; t++) {
        int rc = pthread_join(threads[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
            return 3;
        }
        merge_result(res, &args[t].res);
    }
    return 0;
}

static int check_f49_w4(const F49Ctx *ctx, int nthreads, WeightResult *res) {
    const int n = ctx->n;
    const int r = ctx->r;
    if (n < 4) return 0;
    const int M = n / 2;
    const int nR = n - M;

    /* Case 1: 2 in [0, M) + 2 in [M, n) */
    if (M >= 2 && nR >= 2) {
        uint64_t pairs_R = ((uint64_t)nR * (uint64_t)(nR - 1) / 2u) * UINT64_C(2304);
        HashTable ht;
        int hrc = ht_init(&ht, pairs_R);
        if (hrc != 0) return hrc;
        for (int i2 = M; i2 < n - 1; i2++) {
            for (int i3 = i2 + 1; i3 < n; i3++) {
                for (int c2 = 1; c2 < 49; c2++) {
                    uint64_t s2 = ctx->syn_col[i2][c2];
                    for (int c3 = 1; c3 < 49; c3++) {
                        ht_insert(&ht, syn_add_f49(s2, ctx->syn_col[i3][c3], r), pack2(i2, c2, i3, c3));
                    }
                }
            }
        }
        int rc = run_w4_stage(ctx, &ht, M, 1, nthreads, res);
        ht_free(&ht);
        if (rc != 0) return rc;
    }

    /* Case 2: 2nd coord p in [M, n-3] */
    if (M <= n - 3) {
        HashTable ht;
        int hrc = ht_init(&ht, (uint64_t)n * UINT64_C(48));
        if (hrc != 0) return hrc;
        for (int i0 = 0; i0 < n - 3; i0++) {
            for (int c0 = 1; c0 < 49; c0++) {
                ht_insert(&ht, ctx->syn_col[i0][c0], pack1(i0, c0));
            }
        }
        int rc = run_w4_stage(ctx, &ht, M, 2, nthreads, res);
        ht_free(&ht);
        if (rc != 0) return rc;
    }

    /* Case 3: 3rd coord p in [2, M-1] */
    if (M >= 3) {
        HashTable ht;
        int hrc = ht_init(&ht, (uint64_t)n * UINT64_C(48));
        if (hrc != 0) return hrc;
        for (int i3 = 3; i3 < n; i3++) {
            for (int c3 = 1; c3 < 49; c3++) {
                ht_insert(&ht, ctx->syn_col[i3][c3], pack1(i3, c3));
            }
        }
        int rc = run_w4_stage(ctx, &ht, M, 3, nthreads, res);
        ht_free(&ht);
        if (rc != 0) return rc;
    }
    return 0;
}

/* Threaded w = 5: exact midpoint-pivot m in [2, n-3] with v_m = 1 */
typedef struct {
    const F49Ctx *ctx;
    const HashTable *ht;
    int tid;
    int nthreads;
    WeightResult res;
} W5WorkerArg;

static void *w5_worker_fn(void *arg_void) {
    W5WorkerArg *a = (W5WorkerArg *)arg_void;
    const F49Ctx *ctx = a->ctx;
    const HashTable *ht = a->ht;
    const int n = ctx->n;
    const int r = ctx->r;
    memset(&a->res, 0, sizeof(a->res));

    int task = 0;
    for (int m = 2; m <= n - 3; m++) {
        uint64_t nsm = ctx->neg_syn_col[m][1];
        for (int i3 = m + 1; i3 <= n - 2; i3++) {
            if ((task++ % a->nthreads) != a->tid) continue;
            for (int i4 = i3 + 1; i4 < n; i4++) {
                for (int c3 = 1; c3 < 49; c3++) {
                    uint64_t nsm3 = syn_add_f49(nsm, ctx->neg_syn_col[i3][c3], r);
                    for (int c4 = 1; c4 < 49; c4++) {
                        uint64_t target = syn_add_f49(nsm3, ctx->neg_syn_col[i4][c4], r);
                        size_t idx = (size_t)(mix64(target) & ht->mask);
                        while (ht->entries[idx].syn != EMPTY_SYN) {
                            if (ht->entries[idx].syn == target) {
                                int i1 = unpack_idx_at(ht->entries[idx].payload, 1);
                                if (i1 < m) {
                                    int lpos[2];
                                    uint8_t lval[2];
                                    unpack_k(ht->entries[idx].payload, 2, lpos, lval);
                                    int pos[5] = {lpos[0], lpos[1], m, i3, i4};
                                    uint8_t val[5] = {lval[0], lval[1], 1u, (uint8_t)c3, (uint8_t)c4};
                                    record_f49(ctx, 5, pos, val, &a->res);
                                }
                            }
                            idx = (idx + 1u) & ht->mask;
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

static int check_f49_w5(const F49Ctx *ctx, int nthreads, WeightResult *res) {
    const int n = ctx->n;
    const int r = ctx->r;
    if (n < 5) return 0;
    int left_n = n - 3;
    uint64_t pairs_L = ((uint64_t)left_n * (uint64_t)(left_n - 1) / 2u) * UINT64_C(2304);
    HashTable ht;
    int hrc = ht_init(&ht, pairs_L);
    if (hrc != 0) return hrc;

    for (int i0 = 0; i0 < left_n - 1; i0++) {
        for (int i1 = i0 + 1; i1 < left_n; i1++) {
            for (int c0 = 1; c0 < 49; c0++) {
                uint64_t s0 = ctx->syn_col[i0][c0];
                for (int c1 = 1; c1 < 49; c1++) {
                    ht_insert(&ht, syn_add_f49(s0, ctx->syn_col[i1][c1], r), pack2(i0, c0, i1, c1));
                }
            }
        }
    }

    pthread_t threads[MAX_THREADS];
    W5WorkerArg args[MAX_THREADS];
    int started = 0;
    for (int t = 0; t < nthreads; t++) {
        args[t].ctx = ctx;
        args[t].ht = &ht;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        int rc = pthread_create(&threads[t], NULL, w5_worker_fn, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
            for (int j = 0; j < started; j++) {
                if (pthread_join(threads[j], NULL) != 0) { ht_free(&ht); return 3; }
            }
            ht_free(&ht);
            return 3;
        }
        started++;
    }
    for (int t = 0; t < nthreads; t++) {
        int rc = pthread_join(threads[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
            ht_free(&ht);
            return 3;
        }
        merge_result(res, &args[t].res);
    }
    ht_free(&ht);
    return 0;
}

static int check_f49_w6(const F49Ctx *ctx, WeightResult *res) {
    const int n = ctx->n;
    const int r = ctx->r;
    if (n < 6) return 0;
    const int M = n / 2;
    const int nR = n - M;
    uint64_t triples_R = ((uint64_t)nR * (uint64_t)(nR - 1) * (uint64_t)(nR - 2) / 6u) * UINT64_C(110592);
    int crc = ht_check_capacity(triples_R);
    if (crc != 0) return crc;

    /* For small n where triples_R fits inside MAX_HT_CAP, use exact 3-case midpoint split */
    HashTable ht;
    int hrc = ht_init(&ht, triples_R);
    if (hrc != 0) return hrc;
    for (int i3 = M; i3 < n - 2; i3++) {
        for (int i4 = i3 + 1; i4 < n - 1; i4++) {
            for (int i5 = i4 + 1; i5 < n; i5++) {
                for (int c3 = 1; c3 < 49; c3++) {
                    uint64_t s3 = ctx->syn_col[i3][c3];
                    for (int c4 = 1; c4 < 49; c4++) {
                        uint64_t s34 = syn_add_f49(s3, ctx->syn_col[i4][c4], r);
                        for (int c5 = 1; c5 < 49; c5++) {
                            ht_insert(&ht, syn_add_f49(s34, ctx->syn_col[i5][c5], r), pack3(i3, c3, i4, c4, i5, c5));
                        }
                    }
                }
            }
        }
    }
    /* Case 1: 3 in [0, M) + 3 in [M, n) */
    for (int i0 = 0; i0 < M - 2; i0++) {
        uint64_t s0 = ctx->syn_col[i0][1];
        for (int i1 = i0 + 1; i1 < M - 1; i1++) {
            for (int i2 = i1 + 1; i2 < M; i2++) {
                for (int c1 = 1; c1 < 49; c1++) {
                    uint64_t s01 = syn_add_f49(s0, ctx->syn_col[i1][c1], r);
                    for (int c2 = 1; c2 < 49; c2++) {
                        uint64_t target = syn_neg_f49(syn_add_f49(s01, ctx->syn_col[i2][c2], r), r);
                        size_t idx = (size_t)(mix64(target) & ht.mask);
                        while (ht.entries[idx].syn != EMPTY_SYN) {
                            if (ht.entries[idx].syn == target) {
                                int rpos[3]; uint8_t rval[3];
                                unpack_k(ht.entries[idx].payload, 3, rpos, rval);
                                int pos[6] = {i0, i1, i2, rpos[0], rpos[1], rpos[2]};
                                uint8_t val[6] = {1u, (uint8_t)c1, (uint8_t)c2, rval[0], rval[1], rval[2]};
                                record_f49(ctx, 6, pos, val, res);
                            }
                            idx = (idx + 1u) & ht.mask;
                        }
                    }
                }
            }
        }
    }
    ht_free(&ht);

    /* Case 2: 3rd coord p in [M, n-4] with v_p=1; 2 in [0, p), 3 in (p, n) */
    int ln2 = n - 4;
    if (M <= n - 4 && ln2 >= 2) {
        uint64_t pairs2 = ((uint64_t)ln2 * (uint64_t)(ln2 - 1) / 2u) * UINT64_C(2304);
        hrc = ht_init(&ht, pairs2);
        if (hrc != 0) return hrc;
        for (int i0 = 0; i0 < ln2 - 1; i0++)
            for (int i1 = i0 + 1; i1 < ln2; i1++)
                for (int c0 = 1; c0 < 49; c0++)
                    for (int c1 = 1; c1 < 49; c1++)
                        ht_insert(&ht, syn_add_f49(ctx->syn_col[i0][c0], ctx->syn_col[i1][c1], r), pack2(i0, c0, i1, c1));
        for (int p = M; p <= n - 4; p++) {
            uint64_t sp = ctx->syn_col[p][1];
            for (int i3 = p + 1; i3 < n - 2; i3++)
                for (int i4 = i3 + 1; i4 < n - 1; i4++)
                    for (int i5 = i4 + 1; i5 < n; i5++)
                        for (int c3 = 1; c3 < 49; c3++) {
                            uint64_t sp3 = syn_add_f49(sp, ctx->syn_col[i3][c3], r);
                            for (int c4 = 1; c4 < 49; c4++) {
                                uint64_t sp34 = syn_add_f49(sp3, ctx->syn_col[i4][c4], r);
                                for (int c5 = 1; c5 < 49; c5++) {
                                    uint64_t target = syn_neg_f49(syn_add_f49(sp34, ctx->syn_col[i5][c5], r), r);
                                    size_t idx = (size_t)(mix64(target) & ht.mask);
                                    while (ht.entries[idx].syn != EMPTY_SYN) {
                                        if (ht.entries[idx].syn == target && unpack_idx_at(ht.entries[idx].payload, 1) < p) {
                                            int lp[2]; uint8_t lv[2];
                                            unpack_k(ht.entries[idx].payload, 2, lp, lv);
                                            int pos[6] = {lp[0], lp[1], p, i3, i4, i5};
                                            uint8_t val[6] = {lv[0], lv[1], 1u, (uint8_t)c3, (uint8_t)c4, (uint8_t)c5};
                                            record_f49(ctx, 6, pos, val, res);
                                        }
                                        idx = (idx + 1u) & ht.mask;
                                    }
                                }
                            }
                        }
        }
        ht_free(&ht);
    }

    /* Case 3: 4th coord p in [3, M-1] with v_p=1; 3 in [0, p), 2 in (p, n) */
    if (M >= 4) {
        int rn3 = n - 4;
        uint64_t pairs3 = ((uint64_t)rn3 * (uint64_t)(rn3 - 1) / 2u) * UINT64_C(2304);
        hrc = ht_init(&ht, pairs3);
        if (hrc != 0) return hrc;
        for (int i4 = 4; i4 < n - 1; i4++)
            for (int i5 = i4 + 1; i5 < n; i5++)
                for (int c4 = 1; c4 < 49; c4++)
                    for (int c5 = 1; c5 < 49; c5++)
                        ht_insert(&ht, syn_add_f49(ctx->syn_col[i4][c4], ctx->syn_col[i5][c5], r), pack2(i4, c4, i5, c5));
        for (int p = 3; p < M; p++) {
            uint64_t sp = ctx->syn_col[p][1];
            for (int i0 = 0; i0 < p - 2; i0++)
                for (int i1 = i0 + 1; i1 < p - 1; i1++)
                    for (int i2 = i1 + 1; i2 < p; i2++)
                        for (int c0 = 1; c0 < 49; c0++) {
                            uint64_t sp0 = syn_add_f49(sp, ctx->syn_col[i0][c0], r);
                            for (int c1 = 1; c1 < 49; c1++) {
                                uint64_t sp01 = syn_add_f49(sp0, ctx->syn_col[i1][c1], r);
                                for (int c2 = 1; c2 < 49; c2++) {
                                    uint64_t target = syn_neg_f49(syn_add_f49(sp01, ctx->syn_col[i2][c2], r), r);
                                    size_t idx = (size_t)(mix64(target) & ht.mask);
                                    while (ht.entries[idx].syn != EMPTY_SYN) {
                                        if (ht.entries[idx].syn == target && unpack_idx_at(ht.entries[idx].payload, 0) > p) {
                                            int rp[2]; uint8_t rv[2];
                                            unpack_k(ht.entries[idx].payload, 2, rp, rv);
                                            int pos[6] = {i0, i1, i2, p, rp[0], rp[1]};
                                            uint8_t val[6] = {(uint8_t)c0, (uint8_t)c1, (uint8_t)c2, 1u, rv[0], rv[1]};
                                            record_f49(ctx, 6, pos, val, res);
                                        }
                                        idx = (idx + 1u) & ht.mask;
                                    }
                                }
                            }
                        }
        }
        ht_free(&ht);
    }
    return 0;
}

/* Exact nullspace-based weight-w witness finder for f49 mode */
static bool try_subset_witness_f49(const F49Ctx *ctx, int w, const int *pos, WeightResult *wit) {
    /* Solve H[:, pos] * u == 0 over GF(49), then v[t] = conj(u[t]) so H * v^{(7)} == 0 */
    const int r = ctx->r;
    uint8_t M[MAX_R][8];
    for (int i = 0; i < r; i++) {
        for (int t = 0; t < w; t++) M[i][t] = ctx->H[i][pos[t]];
    }
    int piv_col[MAX_R];
    bool is_piv[8] = {false, false, false, false, false, false, false, false};
    int rk = 0;
    for (int col = 0; col < w && rk < r; col++) {
        int piv = -1;
        for (int i = rk; i < r; i++) {
            if (M[i][col] != 0u) { piv = i; break; }
        }
        if (piv < 0) continue;
        if (piv != rk) {
            for (int j = col; j < w; j++) {
                uint8_t tmp = M[rk][j]; M[rk][j] = M[piv][j]; M[piv][j] = tmp;
            }
        }
        uint8_t inv = f49_inv[M[rk][col]];
        for (int j = col; j < w; j++) M[rk][j] = f49_mul[M[rk][j]][inv];
        for (int i = 0; i < r; i++) {
            if (i == rk) continue;
            uint8_t f = M[i][col];
            if (!f) continue;
            for (int j = col; j < w; j++) M[i][j] = f49_sub[M[i][j]][f49_mul[f][M[rk][j]]];
        }
        piv_col[rk] = col;
        is_piv[col] = true;
        rk++;
    }
    if (rk == w) return false; /* trivial nullspace */
    int free_cols[8], nf = 0;
    for (int c = 0; c < w; c++) if (!is_piv[c]) free_cols[nf++] = c;

    /* Try deterministic nonzero assignments to free_cols (up to 48^(min(nf-1,2))) */
    uint8_t u[8];
    uint8_t val[8];
    if (nf == 1) {
        memset(u, 0, sizeof(u));
        u[free_cols[0]] = 1u;
        for (int i = 0; i < rk; i++) {
            u[piv_col[i]] = f49_neg[M[i][free_cols[0]]];
        }
        for (int t = 0; t < w; t++) {
            if (u[t] == 0u) return false;
            val[t] = f49_conj[u[t]];
        }
        if (verify_syndrome_f49(ctx, w, pos, val) && !is_in_rowspace_f49(ctx, w, pos, val)) {
            wit->has_witness = true;
            wit->wit_w = w;
            for (int t = 0; t < w; t++) { wit->wit_pos[t] = pos[t]; wit->wit_val[t] = val[t]; }
            return true;
        }
        return false;
    }

    /* nf >= 2: fix free_cols[0]=1 and sweep simple deterministic tuples for remaining free cols */
    for (int trial = 0; trial < 256; trial++) {
        memset(u, 0, sizeof(u));
        u[free_cols[0]] = 1u;
        unsigned seed = (unsigned)(trial + 1);
        for (int f = 1; f < nf; f++) {
            seed = seed * 1103515245u + 12345u;
            u[free_cols[f]] = (uint8_t)(1u + (seed % 48u));
        }
        bool all_nz = true;
        for (int i = 0; i < rk; i++) {
            uint8_t acc = 0u;
            for (int f = 0; f < nf; f++) {
                acc = f49_add[acc][f49_mul[M[i][free_cols[f]]][u[free_cols[f]]]];
            }
            u[piv_col[i]] = f49_neg[acc];
            if (u[piv_col[i]] == 0u) { all_nz = false; break; }
        }
        if (!all_nz) continue;
        for (int t = 0; t < w; t++) val[t] = f49_conj[u[t]];
        if (verify_syndrome_f49(ctx, w, pos, val) && !is_in_rowspace_f49(ctx, w, pos, val)) {
            wit->has_witness = true;
            wit->wit_w = w;
            for (int t = 0; t < w; t++) { wit->wit_pos[t] = pos[t]; wit->wit_val[t] = val[t]; }
            return true;
        }
    }
    return false;
}

static void find_witness_f49(const F49Ctx *ctx, int wit_w, WeightResult *wit) {
    memset(wit, 0, sizeof(*wit));
    if (wit_w < 1 || wit_w > ctx->n || wit_w > 7) return;
    int pos[8];
    for (int i = 0; i < wit_w; i++) pos[i] = i;
    uint64_t tested = 0u;
    const uint64_t limit = UINT64_C(500000);
    for (;;) {
        if (try_subset_witness_f49(ctx, wit_w, pos, wit)) return;
        tested++;
        if (tested >= limit) return;
        int k = wit_w - 1;
        while (k >= 0 && pos[k] == ctx->n - wit_w + k) k--;
        if (k < 0) break;
        pos[k]++;
        for (int j = k + 1; j < wit_w; j++) pos[j] = pos[j - 1] + 1;
    }
}

static int finish_stdout(void) {
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}

static int run_f49_mode(const char *path, int max_w, int nthreads, bool find_witness) {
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

    F49Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.r = r;
    ctx.n = n;
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 48, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(49) entry (or CR/NUL) at (%d,%d)\n", i, j);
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

    for (int a = 0; a < r; a++) {
        for (int b = a; b < r; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc = f49_add[acc][f49_mul[ctx.H[a][j]][f49_conj[ctx.H[b][j]]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT Hermitian self-orthogonal at (%d,%d): %u\n", a, b, (unsigned)acc);
                return 2;
            }
        }
    }
    int rk = compute_rref_f49(&ctx);
    if (rk != r) {
        fprintf(stderr, "ERROR: H is rank-deficient over GF(49): rank=%d < r=%d\n", rk, r);
        return 3;
    }

    /* Upfront fail-closed capacity checks for all weights 1..max_w before running any MITM stage. */
    if (max_w >= 4 && n >= 4) {
        int M4 = n / 2;
        int nR4 = n - M4;
        uint64_t pairs_R4 = ((uint64_t)nR4 * (uint64_t)(nR4 - 1) / 2u) * UINT64_C(2304);
        int crc4 = ht_check_capacity(pairs_R4);
        if (crc4 != 0) return crc4;
    }
    if (max_w >= 5 && n >= 5) {
        int left_n5 = n - 3;
        uint64_t pairs_L5 = ((uint64_t)left_n5 * (uint64_t)(left_n5 - 1) / 2u) * UINT64_C(2304);
        int crc5 = ht_check_capacity(pairs_L5);
        if (crc5 != 0) return crc5;
    }
    if (max_w >= 6 && n >= 6) {
        int M6 = n / 2;
        int nR6 = n - M6;
        uint64_t triples_R6 = ((uint64_t)nR6 * (uint64_t)(nR6 - 1) * (uint64_t)(nR6 - 2) / 6u) * UINT64_C(110592);
        int crc6 = ht_check_capacity(triples_R6);
        if (crc6 != 0) return crc6;
    }

    /* Precompute column syndromes H[:, j] * conj(c) and their negations packed 6 bits/row */
    for (int j = 0; j < n; j++) {
        for (int c = 0; c < 49; c++) {
            uint8_t cc = f49_conj[c];
            uint64_t syn = 0u;
            uint64_t nsyn = 0u;
            for (int i = 0; i < r; i++) {
                uint8_t entry = f49_mul[ctx.H[i][j]][cc];
                syn |= ((uint64_t)entry) << (unsigned)(6 * i);
                nsyn |= ((uint64_t)f49_neg[entry]) << (unsigned)(6 * i);
            }
            ctx.syn_col[j][c] = syn;
            ctx.neg_syn_col[j][c] = nsyn;
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    U128 stab_counts[MAX_W + 1];
    U128 log_counts[MAX_W + 1];
    for (int w = 1; w <= max_w; w++) {
        WeightResult wr;
        memset(&wr, 0, sizeof(wr));
        int rc = 0;
        if (w == 1) rc = check_f49_w1(&ctx, &wr);
        else if (w == 2) rc = check_f49_w2(&ctx, &wr);
        else if (w == 3) rc = check_f49_w3(&ctx, &wr);
        else if (w == 4) rc = check_f49_w4(&ctx, nthreads, &wr);
        else if (w == 5) rc = check_f49_w5(&ctx, nthreads, &wr);
        else if (w == 6) rc = check_f49_w6(&ctx, &wr);
        if (rc != 0) return rc;
        stab_counts[w] = u128_mul_small(u128_add_u64(u128_zero(), wr.stab_proj), UINT64_C(48));
        log_counts[w] = u128_mul_small(u128_add_u64(u128_zero(), wr.log_proj), UINT64_C(48));
    }

    WeightResult wit;
    memset(&wit, 0, sizeof(wit));
    if (find_witness) {
        find_witness_f49(&ctx, max_w + 1, &wit);
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    printf("{\"mode\":\"f49\",\"r\":%d,\"n\":%d,\"max_w\":%d,\"threads\":%d,\"stab_counts\":[",
           r, n, max_w, nthreads);
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(log_counts[w]);
    }
    printf("],\"witness\":");
    if (wit.has_witness) {
        printf("{\"weight\":%d,\"pos\":[", wit.wit_w);
        for (int t = 0; t < wit.wit_w; t++) printf("%s%d", t ? "," : "", wit.wit_pos[t]);
        printf("],\"val\":[");
        for (int t = 0; t < wit.wit_w; t++) printf("%s%u", t ? "," : "", (unsigned)wit.wit_val[t]);
        printf("]}");
    } else {
        printf("null");
    }
    printf(",\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

/* ---------- GF(7) symplectic direct MITM mode (--gf7) ---------- */

static inline uint64_t syn_add_gf7(uint64_t a, uint64_t b, int s) {
    uint64_t out = 0u;
    for (int i = 0; i < s; i++) {
        unsigned sh = (unsigned)(3 * i);
        unsigned va = (unsigned)((a >> sh) & UINT64_C(7));
        unsigned vb = (unsigned)((b >> sh) & UINT64_C(7));
        unsigned sum = va + vb;
        if (sum >= 7u) sum -= 7u;
        out |= ((uint64_t)sum) << sh;
    }
    return out;
}

static inline uint64_t syn_neg_gf7(uint64_t a, int s) {
    uint64_t out = 0u;
    for (int i = 0; i < s; i++) {
        unsigned sh = (unsigned)(3 * i);
        unsigned va = (unsigned)((a >> sh) & UINT64_C(7));
        unsigned neg = (va == 0u) ? 0u : (7u - va);
        out |= ((uint64_t)neg) << sh;
    }
    return out;
}

typedef struct {
    int s;
    int n;
    uint8_t X[MAX_S][64];
    uint8_t Z[MAX_S][64];
    uint8_t rref[MAX_S][128];
    int piv_col[MAX_S];
    /* col_syn[j][v] where v = vx + 7*vz in 1..48 */
    uint64_t col_syn[64][49];
} GF7Ctx;

static int compute_rref_gf7(GF7Ctx *ctx) {
    int cols = 2 * ctx->n;
    for (int i = 0; i < ctx->s; i++) {
        for (int j = 0; j < ctx->n; j++) {
            ctx->rref[i][j] = ctx->X[i][j];
            ctx->rref[i][ctx->n + j] = ctx->Z[i][j];
        }
    }
    int row = 0;
    for (int col = 0; col < cols && row < ctx->s; col++) {
        int piv = -1;
        for (int i = row; i < ctx->s; i++) {
            if (ctx->rref[i][col] != 0u) { piv = i; break; }
        }
        if (piv < 0) continue;
        if (piv != row) {
            for (int j = 0; j < cols; j++) {
                uint8_t tmp = ctx->rref[row][j];
                ctx->rref[row][j] = ctx->rref[piv][j];
                ctx->rref[piv][j] = tmp;
            }
        }
        uint8_t inv = f7_inv[ctx->rref[row][col]];
        for (int j = 0; j < cols; j++) ctx->rref[row][j] = (uint8_t)((ctx->rref[row][j] * inv) % 7u);
        for (int i = 0; i < ctx->s; i++) {
            if (i == row) continue;
            uint8_t f = ctx->rref[i][col];
            if (!f) continue;
            for (int j = 0; j < cols; j++) {
                unsigned v = (unsigned)ctx->rref[i][j] + 7u - (unsigned)((f * ctx->rref[row][j]) % 7u);
                ctx->rref[i][j] = (uint8_t)(v % 7u);
            }
        }
        ctx->piv_col[row] = col;
        row++;
    }
    return row;
}

static bool is_in_rowspace_gf7(const GF7Ctx *ctx, int w, const int *pos, const uint8_t *val) {
    uint8_t vec[128];
    int cols = 2 * ctx->n;
    memset(vec, 0, (size_t)cols);
    for (int t = 0; t < w; t++) {
        vec[pos[t]] = val[t] % 7u;
        vec[ctx->n + pos[t]] = val[t] / 7u;
    }
    uint8_t recon[128];
    memset(recon, 0, (size_t)cols);
    for (int i = 0; i < ctx->s; i++) {
        uint8_t coeff = vec[ctx->piv_col[i]];
        if (!coeff) continue;
        for (int j = 0; j < cols; j++) {
            recon[j] = (uint8_t)((recon[j] + coeff * ctx->rref[i][j]) % 7u);
        }
    }
    return memcmp(vec, recon, (size_t)cols) == 0;
}

static bool verify_syndrome_gf7(const GF7Ctx *ctx, int w, const int *pos, const uint8_t *val) {
    for (int i = 0; i < ctx->s; i++) {
        unsigned acc = 0u;
        for (int t = 0; t < w; t++) {
            unsigned vx = val[t] % 7u;
            unsigned vz = val[t] / 7u;
            acc += (unsigned)ctx->X[i][pos[t]] * vz + 49u - (unsigned)ctx->Z[i][pos[t]] * vx;
        }
        if (acc % 7u != 0u) return false;
    }
    return true;
}

/* 8 canonical GF(7)* projective reps for a nonzero (vx, vz) pair in GF(7)^2 \ {(0,0)}:
 * (1, 0), (1, 1), ..., (1, 6), and (0, 1) -> val = vx + 7*vz */
static const uint8_t GF7_PROJ_REPS[8] = {1u, 8u, 15u, 22u, 29u, 36u, 43u, 7u};

static inline void record_gf7(const GF7Ctx *ctx, int w, const int *pos, const uint8_t *val, WeightResult *res) {
    if (is_in_rowspace_gf7(ctx, w, pos, val)) {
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

static int check_gf7_weight(const GF7Ctx *ctx, int w, bool stop_on_wit, WeightResult *res) {
    /* Exact recursive DFS / MITM for small baseline n (n <= 20, w <= 5):
     * w = 1, 2, 3 direct; w = 4, 5 via 2-side MITM with GF(7)* projective rep on first coord. */
    const int n = ctx->n;
    const int s = ctx->s;
    if (w > n) return 0;

    if (w == 1) {
        for (int i0 = 0; i0 < n; i0++) {
            for (int r0 = 0; r0 < 8; r0++) {
                uint8_t c0 = GF7_PROJ_REPS[r0];
                if (ctx->col_syn[i0][c0] == 0u) {
                    int pos[1] = {i0}; uint8_t val[1] = {c0};
                    record_gf7(ctx, 1, pos, val, res);
                    if (stop_on_wit && res->has_witness) return 0;
                }
            }
        }
        return 0;
    }
    if (w == 2) {
        for (int i0 = 0; i0 < n - 1; i0++) {
            for (int r0 = 0; r0 < 8; r0++) {
                uint8_t c0 = GF7_PROJ_REPS[r0];
                uint64_t target = syn_neg_gf7(ctx->col_syn[i0][c0], s);
                for (int i1 = i0 + 1; i1 < n; i1++) {
                    for (int c1 = 1; c1 < 49; c1++) {
                        if (ctx->col_syn[i1][c1] == target) {
                            int pos[2] = {i0, i1}; uint8_t val[2] = {c0, (uint8_t)c1};
                            record_gf7(ctx, 2, pos, val, res);
                            if (stop_on_wit && res->has_witness) return 0;
                        }
                    }
                }
            }
        }
        return 0;
    }
    if (w == 3) {
        HashTable ht;
        int hrc = ht_init(&ht, (uint64_t)n * UINT64_C(48));
        if (hrc != 0) return hrc;
        for (int i2 = 2; i2 < n; i2++)
            for (int c2 = 1; c2 < 49; c2++)
                ht_insert(&ht, ctx->col_syn[i2][c2], pack1(i2, c2));
        for (int i0 = 0; i0 < n - 2; i0++) {
            for (int r0 = 0; r0 < 8; r0++) {
                uint8_t c0 = GF7_PROJ_REPS[r0];
                uint64_t s0 = ctx->col_syn[i0][c0];
                for (int i1 = i0 + 1; i1 < n - 1; i1++) {
                    for (int c1 = 1; c1 < 49; c1++) {
                        uint64_t target = syn_neg_gf7(syn_add_gf7(s0, ctx->col_syn[i1][c1], s), s);
                        size_t idx = (size_t)(mix64(target) & ht.mask);
                        while (ht.entries[idx].syn != EMPTY_SYN) {
                            if (ht.entries[idx].syn == target && unpack_idx_at(ht.entries[idx].payload, 0) > i1) {
                                int i2; uint8_t c2;
                                unpack_k(ht.entries[idx].payload, 1, &i2, &c2);
                                int pos[3] = {i0, i1, i2}; uint8_t val[3] = {c0, (uint8_t)c1, c2};
                                record_gf7(ctx, 3, pos, val, res);
                                if (stop_on_wit && res->has_witness) { ht_free(&ht); return 0; }
                            }
                            idx = (idx + 1u) & ht.mask;
                        }
                    }
                }
            }
        }
        ht_free(&ht);
        return 0;
    }
    if (w == 4 || w == 5) {
        /* Hash all pairs (i_{w-2} < i_{w-1}) in [w-2, n), probe left (w-2)-tuples with proj rep on i0 */
        int rstart = w - 2;
        int rn = n - rstart;
        uint64_t pairs = ((uint64_t)rn * (uint64_t)(rn - 1) / 2u) * UINT64_C(2304);
        HashTable ht;
        int hrc = ht_init(&ht, pairs);
        if (hrc != 0) return hrc;
        for (int ia = rstart; ia < n - 1; ia++)
            for (int ib = ia + 1; ib < n; ib++)
                for (int ca = 1; ca < 49; ca++)
                    for (int cb = 1; cb < 49; cb++)
                        ht_insert(&ht, syn_add_gf7(ctx->col_syn[ia][ca], ctx->col_syn[ib][cb], s), pack2(ia, ca, ib, cb));

        if (w == 4) {
            for (int i0 = 0; i0 < n - 3; i0++) {
                for (int r0 = 0; r0 < 8; r0++) {
                    uint8_t c0 = GF7_PROJ_REPS[r0];
                    uint64_t s0 = ctx->col_syn[i0][c0];
                    for (int i1 = i0 + 1; i1 < n - 2; i1++) {
                        for (int c1 = 1; c1 < 49; c1++) {
                            uint64_t target = syn_neg_gf7(syn_add_gf7(s0, ctx->col_syn[i1][c1], s), s);
                            size_t idx = (size_t)(mix64(target) & ht.mask);
                            while (ht.entries[idx].syn != EMPTY_SYN) {
                                if (ht.entries[idx].syn == target && unpack_idx_at(ht.entries[idx].payload, 0) > i1) {
                                    int rp[2]; uint8_t rv[2];
                                    unpack_k(ht.entries[idx].payload, 2, rp, rv);
                                    int pos[4] = {i0, i1, rp[0], rp[1]};
                                    uint8_t val[4] = {c0, (uint8_t)c1, rv[0], rv[1]};
                                    record_gf7(ctx, 4, pos, val, res);
                                    if (stop_on_wit && res->has_witness) { ht_free(&ht); return 0; }
                                }
                                idx = (idx + 1u) & ht.mask;
                            }
                        }
                    }
                }
            }
        } else {
            for (int i0 = 0; i0 < n - 4; i0++) {
                for (int r0 = 0; r0 < 8; r0++) {
                    uint8_t c0 = GF7_PROJ_REPS[r0];
                    uint64_t s0 = ctx->col_syn[i0][c0];
                    for (int i1 = i0 + 1; i1 < n - 3; i1++) {
                        for (int c1 = 1; c1 < 49; c1++) {
                            uint64_t s01 = syn_add_gf7(s0, ctx->col_syn[i1][c1], s);
                            for (int i2 = i1 + 1; i2 < n - 2; i2++) {
                                for (int c2 = 1; c2 < 49; c2++) {
                                    uint64_t target = syn_neg_gf7(syn_add_gf7(s01, ctx->col_syn[i2][c2], s), s);
                                    size_t idx = (size_t)(mix64(target) & ht.mask);
                                    while (ht.entries[idx].syn != EMPTY_SYN) {
                                        if (ht.entries[idx].syn == target && unpack_idx_at(ht.entries[idx].payload, 0) > i2) {
                                            int rp[2]; uint8_t rv[2];
                                            unpack_k(ht.entries[idx].payload, 2, rp, rv);
                                            int pos[5] = {i0, i1, i2, rp[0], rp[1]};
                                            uint8_t val[5] = {c0, (uint8_t)c1, (uint8_t)c2, rv[0], rv[1]};
                                            record_gf7(ctx, 5, pos, val, res);
                                            if (stop_on_wit && res->has_witness) { ht_free(&ht); return 0; }
                                        }
                                        idx = (idx + 1u) & ht.mask;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        ht_free(&ht);
        return 0;
    }
    return 2;
}

static int run_gf7_mode(const char *path, int max_w, int nthreads, bool find_witness) {
    (void)nthreads;
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int s = 0, n = 0;
    int rc_s = read_int_token_strict(fp, 1, MAX_S, &s);
    int rc_n = (rc_s == 0) ? read_int_token_strict(fp, 1, 64, &n) : rc_s;
    if (rc_s != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid GF(7) header (or CR/NUL byte) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (s > n) {
        fprintf(stderr, "ERROR: capacity bound violated: s=%d > n=%d\n", s, n);
        fclose(fp);
        return 2;
    }
    if (max_w > 5) {
        fprintf(stderr, "ERROR: --gf7 max_w=%d exceeds bound 5\n", max_w);
        fclose(fp);
        return 2;
    }

    GF7Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.s = s;
    ctx.n = n;
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 6, &val) != 0) { fclose(fp); return 1; }
            ctx.X[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 6, &val) != 0) { fclose(fp); return 1; }
            ctx.Z[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) { fclose(fp); return 1; }
    fclose(fp);

    for (int a = 0; a < s; a++) {
        for (int b = a + 1; b < s; b++) {
            unsigned acc = 0u;
            for (int j = 0; j < n; j++) {
                acc += (unsigned)ctx.X[a][j] * (unsigned)ctx.Z[b][j] + 49u - (unsigned)ctx.Z[a][j] * (unsigned)ctx.X[b][j];
            }
            if (acc % 7u != 0u) {
                fprintf(stderr, "ERROR: GF(7) stabilizer rows (%d,%d) do not commute\n", a, b);
                return 2;
            }
        }
    }
    int rk = compute_rref_gf7(&ctx);
    if (rk != s) {
        fprintf(stderr, "ERROR: GF(7) matrix rank-deficient: rank=%d < s=%d\n", rk, s);
        return 3;
    }

    for (int j = 0; j < n; j++) {
        for (int v = 1; v < 49; v++) {
            unsigned vx = (unsigned)v % 7u;
            unsigned vz = (unsigned)v / 7u;
            uint64_t syn = 0u;
            for (int i = 0; i < s; i++) {
                unsigned entry = ((unsigned)ctx.X[i][j] * vz + 49u - (unsigned)ctx.Z[i][j] * vx) % 7u;
                syn |= ((uint64_t)entry) << (unsigned)(3 * i);
            }
            ctx.col_syn[j][v] = syn;
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    U128 stab_counts[6];
    U128 log_counts[6];
    for (int w = 1; w <= max_w; w++) {
        WeightResult wr;
        memset(&wr, 0, sizeof(wr));
        int rc = check_gf7_weight(&ctx, w, false, &wr);
        if (rc != 0) return rc;
        stab_counts[w] = u128_mul_small(u128_add_u64(u128_zero(), wr.stab_proj), UINT64_C(6));
        log_counts[w] = u128_mul_small(u128_add_u64(u128_zero(), wr.log_proj), UINT64_C(6));
    }

    WeightResult wit;
    memset(&wit, 0, sizeof(wit));
    if (find_witness && max_w + 1 <= n && max_w + 1 <= 5) {
        int rc = check_gf7_weight(&ctx, max_w + 1, true, &wit);
        if (rc != 0) return rc;
        if (wit.has_witness && !verify_syndrome_gf7(&ctx, wit.wit_w, wit.wit_pos, wit.wit_val)) {
            fprintf(stderr, "FATAL: GF(7) witness syndrome verification failed\n");
            return 3;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    printf("{\"mode\":\"gf7\",\"s\":%d,\"n\":%d,\"max_w\":%d,\"stab_counts\":[", s, n, max_w);
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(log_counts[w]);
    }
    printf("],\"witness\":");
    if (wit.has_witness) {
        uint8_t wx[64], wz[64];
        memset(wx, 0, sizeof(wx));
        memset(wz, 0, sizeof(wz));
        for (int t = 0; t < wit.wit_w; t++) {
            wx[wit.wit_pos[t]] = wit.wit_val[t] % 7u;
            wz[wit.wit_pos[t]] = wit.wit_val[t] / 7u;
        }
        printf("{\"weight\":%d,\"x\":[", wit.wit_w);
        for (int j = 0; j < n; j++) printf("%s%u", j ? "," : "", (unsigned)wx[j]);
        printf("],\"z\":[");
        for (int j = 0; j < n; j++) printf("%s%u", j ? "," : "", (unsigned)wz[j]);
        printf("]}");
    } else {
        printf("null");
    }
    printf(",\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

/* ---------- Live PG(4, 49) completeness scanner (--pg4-complete) ---------- */

#define PG4_TOTAL_PTS (UINT32_C(1) + UINT32_C(49) + UINT32_C(2401) + UINT32_C(117649) + UINT32_C(5764801))
_Static_assert(PG4_TOTAL_PTS == UINT32_C(5884901), "PG(4, 49) has exactly (49^5 - 1)/48 = 5,884,901 points");
#define PG4_BM_BYTES ((PG4_TOTAL_PTS + 7u) / 8u)
static const uint32_t PG4_OFF[5] = {0u, 1u, 50u, 2451u, 120100u};

static inline uint32_t pg4_proj_idx(const uint8_t v[5]) {
    int lead = -1;
    for (int i = 4; i >= 0; i--) {
        if (v[i] != 0u) { lead = i; break; }
    }
    if (lead < 0) return UINT32_MAX;
    uint8_t inv = f49_inv[v[lead]];
    uint32_t idx = 0u;
    for (int i = lead - 1; i >= 0; i--) {
        idx = idx * 49u + (uint32_t)f49_mul[v[i]][inv];
    }
    uint32_t out = PG4_OFF[lead] + idx;
    if (out >= PG4_TOTAL_PTS) {
        fprintf(stderr, "FATAL: PG(4,49) index %" PRIu32 " out of bounds\n", out);
        exit(3);
    }
    return out;
}

static void pg4_idx_to_vec(uint32_t id, uint8_t v[5]) {
    memset(v, 0, 5);
    int lead = 4;
    while (lead > 0 && id < PG4_OFF[lead]) lead--;
    uint32_t rem = id - PG4_OFF[lead];
    v[lead] = 1u;
    for (int i = 0; i < lead; i++) {
        v[i] = (uint8_t)(rem % 49u);
        rem /= 49u;
    }
}

typedef struct {
    const uint8_t (*pts)[5];
    int n;
    int tid;
    int nthreads;
    uint8_t *bm;
} PG4WorkerArg;

static void *pg4_worker_fn(void *arg_void) {
    PG4WorkerArg *a = (PG4WorkerArg *)arg_void;
    const uint8_t (*pts)[5] = a->pts;
    const int n = a->n;
    uint8_t *bm = a->bm;

    if (a->tid == 0) {
        for (int i = 0; i < n; i++) {
            uint32_t id = pg4_proj_idx(pts[i]);
            if (id != UINT32_MAX) bm[id >> 3u] |= (uint8_t)(1u << (id & 7u));
            for (int j = i + 1; j < n; j++) {
                for (int c1 = 1; c1 < 49; c1++) {
                    uint8_t v2[5];
                    for (int t = 0; t < 5; t++) v2[t] = f49_add[pts[i][t]][f49_mul[c1][pts[j][t]]];
                    uint32_t id2 = pg4_proj_idx(v2);
                    if (id2 != UINT32_MAX) bm[id2 >> 3u] |= (uint8_t)(1u << (id2 & 7u));
                }
            }
        }
    }

    int task = 0;
    for (int i = 0; i < n - 2; i++) {
        for (int j = i + 1; j < n - 1; j++) {
            if ((task++ % a->nthreads) != a->tid) continue;
            for (int k = j + 1; k < n; k++) {
                for (int c1 = 1; c1 < 49; c1++) {
                    uint8_t p12[5];
                    for (int t = 0; t < 5; t++) p12[t] = f49_add[pts[i][t]][f49_mul[c1][pts[j][t]]];
                    for (int c2 = 1; c2 < 49; c2++) {
                        uint8_t v3[5];
                        for (int t = 0; t < 5; t++) v3[t] = f49_add[p12[t]][f49_mul[c2][pts[k][t]]];
                        uint32_t id3 = pg4_proj_idx(v3);
                        if (id3 != UINT32_MAX) bm[id3 >> 3u] |= (uint8_t)(1u << (id3 & 7u));
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_pg4_complete_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int r = 0, n = 0;
    int rc_r = read_int_token_strict(fp, 1, MAX_R, &r);
    int rc_n = (rc_r == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_r;
    if (rc_r != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (r != 5) {
        fprintf(stderr, "ERROR: --pg4-complete requires r == 5, got %d\n", r);
        fclose(fp);
        return 2;
    }
    uint8_t pts[MAX_N][5];
    for (int row = 0; row < 5; row++) {
        for (int col = 0; col < n; col++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 48, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(49) entry at (%d,%d)\n", row, col);
                fclose(fp);
                return 1;
            }
            pts[col][row] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    pthread_t threads[MAX_THREADS];
    PG4WorkerArg args[MAX_THREADS];
    uint8_t *bms[MAX_THREADS];
    for (int t = 0; t < MAX_THREADS; t++) bms[t] = NULL;

    for (int t = 0; t < nthreads; t++) {
        bms[t] = (uint8_t *)calloc((size_t)PG4_BM_BYTES, 1u);
        if (!bms[t]) {
            fprintf(stderr, "ERROR: bitmap allocation failed\n");
            for (int j = 0; j < t; j++) free(bms[j]);
            return 3;
        }
    }

    int started = 0;
    for (int t = 0; t < nthreads; t++) {
        args[t].pts = (const uint8_t (*)[5])pts;
        args[t].n = n;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        args[t].bm = bms[t];
        int rc = pthread_create(&threads[t], NULL, pg4_worker_fn, &args[t]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
            for (int j = 0; j < started; j++) {
                if (pthread_join(threads[j], NULL) != 0) {
                    for (int k = 0; k < nthreads; k++) free(bms[k]);
                    return 3;
                }
            }
            for (int k = 0; k < nthreads; k++) free(bms[k]);
            return 3;
        }
        started++;
    }
    for (int t = 0; t < nthreads; t++) {
        int rc = pthread_join(threads[t], NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
            for (int k = 0; k < nthreads; k++) free(bms[k]);
            return 3;
        }
    }

    uint8_t *merged = bms[0];
    for (int t = 1; t < nthreads; t++) {
        for (uint32_t i = 0u; i < PG4_BM_BYTES; i++) merged[i] |= bms[t][i];
        free(bms[t]);
    }

    uint32_t missing = 0u;
    uint32_t uncov[128];
    uint32_t uncov_stored = 0u;
    for (uint32_t id = 0u; id < PG4_TOTAL_PTS; id++) {
        if (!(merged[id >> 3u] & (uint8_t)(1u << (id & 7u)))) {
            if (uncov_stored < 128u) uncov[uncov_stored++] = id;
            missing++;
        }
    }
    free(merged);

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);
    uint32_t covered = PG4_TOTAL_PTS - missing;

    printf("{\"mode\":\"pg4_complete\",\"r\":5,\"n\":%d,\"threads\":%d,\"projective_points\":%" PRIu32
           ",\"covered\":%" PRIu32 ",\"missing\":%" PRIu32 ",\"complete\":%s,\"uncovered_points\":[",
           n, nthreads, PG4_TOTAL_PTS, covered, missing, missing == 0u ? "true" : "false");
    for (uint32_t i = 0u; i < uncov_stored; i++) {
        uint8_t v[5];
        pg4_idx_to_vec(uncov[i], v);
        printf("%s[%u,%u,%u,%u,%u]", i ? "," : "", (unsigned)v[0], (unsigned)v[1],
               (unsigned)v[2], (unsigned)v[3], (unsigned)v[4]);
    }
    printf("],\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

int main(int argc, char **argv) {
    init_f49();
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <matrix_file> [--max-w 1..6] [--threads 1..4] [--find-witness] [--gf7] [--pg4-complete]\n", argv[0]);
        return 1;
    }
    const char *path = argv[1];
    int max_w = 4;
    int nthreads = 1;
    bool find_witness = false;
    bool gf7_mode = false;
    bool pg4_mode = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--max-w") == 0) {
            if (i + 1 >= argc || parse_int_strict(argv[i + 1], 1, MAX_W, &max_w) != 0) {
                fprintf(stderr, "ERROR: invalid --max-w value\n");
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc || parse_int_strict(argv[i + 1], 1, MAX_THREADS, &nthreads) != 0) {
                fprintf(stderr, "ERROR: invalid --threads value\n");
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "--find-witness") == 0) {
            find_witness = true;
        } else if (strcmp(argv[i], "--gf7") == 0) {
            gf7_mode = true;
        } else if (strcmp(argv[i], "--pg4-complete") == 0) {
            pg4_mode = true;
        } else {
            fprintf(stderr, "ERROR: unknown argument %s\n", argv[i]);
            return 1;
        }
    }
    if (gf7_mode && pg4_mode) {
        fprintf(stderr, "ERROR: --gf7 and --pg4-complete are mutually exclusive\n");
        return 1;
    }
    if (pg4_mode) {
        return run_pg4_complete_mode(path, nthreads);
    }
    if (gf7_mode) {
        return run_gf7_mode(path, max_w, nthreads, find_witness);
    }
    return run_f49_mode(path, max_w, nthreads, find_witness);
}
