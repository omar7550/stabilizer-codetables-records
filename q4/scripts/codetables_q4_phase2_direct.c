/*
 * Independent Direct Syndrome MITM, Witness Finder & Projective Line-Completeness Scanner
 * for Ququart (q=4, GF(16) / GF(4)-additive) Stabilizer Codes — Phase 2 (Engine 2).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 * Zero MacWilliams: verifies weight-bounded centralizer elements directly against H.
 *
 * Modes:
 *   1) f16 (default): Direct Hermitian syndrome MITM + RREF membership + logical witness finder.
 *   2) gf4 (--gf4): Direct GF(4)-symplectic syndrome MITM + RREF membership + logical witness finder.
 *   3) pg-line-complete (--gf4 --pg-line-complete): Exact projective bitmap scan of PG(s4-1, 4)
 *      for s4=5 (|PG(4,4)|=341, 1-line spans) or s4=11 (|PG(10,4)|=1,398,101, <=3-line spans),
 *      certifying exact uncovered projective point count and uncovered line count.
 *
 * Exit codes:
 *   0: success
 *   1: CLI, I/O, syntax, CR/CRLF, NUL, or trailing-token error
 *   2: non-Hermitian / non-commuting matrix or safe capacity bound exceeded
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
#define MAX_R 8
#define MAX_S4 14
#define MAX_W 6
#define MAX_THREADS 4
#define MAX_HT_CAP (UINT64_C(1) << 22u) /* 4,194,304 max MITM table entries */

_Static_assert(((UINT64_C(1) << 10u) - UINT64_C(1)) / UINT64_C(3) == UINT64_C(341),
               "PG(4,4) projective cardinality must be 341");
_Static_assert(((UINT64_C(1) << 22u) - UINT64_C(1)) / UINT64_C(3) == UINT64_C(1398101),
               "PG(10,4) projective cardinality must be 1398101");

static uint8_t f16_mul_tbl[16][16];
static uint8_t f16_inv_tbl[16];
static uint8_t f16_conj_tbl[16];

static const uint8_t f4_mul_tbl[4][4] = {
    {0u, 0u, 0u, 0u},
    {0u, 1u, 2u, 3u},
    {0u, 2u, 3u, 1u},
    {0u, 3u, 1u, 2u}
};
static const uint8_t f4_inv_tbl[4] = {0u, 1u, 3u, 2u};
static const uint8_t gf4_proj5[5] = {1u, 4u, 5u, 6u, 7u}; /* (1,0),(0,1),(1,1),(2,1),(3,1) */

static void init_f16_tables(void) {
    for (unsigned x = 0u; x < 16u; x++) {
        for (unsigned y = 0u; y < 16u; y++) {
            uint8_t p = 0u, a = (uint8_t)x, b = (uint8_t)y;
            for (int k = 0; k < 4; k++) {
                if (b & 1u) {
                    p ^= a;
                }
                uint8_t hi = (uint8_t)(a & 8u);
                a = (uint8_t)((a << 1u) & 15u);
                if (hi) {
                    a ^= 3u;
                }
                b >>= 1u;
            }
            f16_mul_tbl[x][y] = p;
        }
    }
    f16_inv_tbl[0] = 0u;
    for (unsigned x = 1u; x < 16u; x++) {
        uint8_t inv = 0u;
        for (unsigned y = 1u; y < 16u; y++) {
            if (f16_mul_tbl[x][y] == 1u) {
                inv = (uint8_t)y;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(16) inverse failed\n");
            exit(3);
        }
        f16_inv_tbl[x] = inv;
    }
    for (unsigned x = 0u; x < 16u; x++) {
        uint8_t x2 = f16_mul_tbl[x][x];
        f16_conj_tbl[x] = f16_mul_tbl[x2][x2];
    }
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

/* ---------- Overflow-safe binomial * 15^k estimator ---------- */

static int estimate_mitm_entries(int side_len, int k, uint64_t *out_entries) {
    if (k == 0) {
        *out_entries = 1u;
        return 1;
    }
    if (k < 0 || k > side_len) {
        *out_entries = 0u;
        return 1;
    }
    uint64_t c = 1u;
    for (int i = 1; i <= k; i++) {
        uint64_t num = (uint64_t)(side_len - k + i);
        if (c > UINT64_MAX / num) {
            return 0;
        }
        c = (c * num) / (uint64_t)i;
    }
    for (int i = 0; i < k; i++) {
        if (c > UINT64_MAX / UINT64_C(15)) {
            return 0;
        }
        c *= UINT64_C(15);
    }
    *out_entries = c;
    return 1;
}

/* ---------- Packed syndrome hash table (chaining via flat arrays, zero collisions lost!) ---------- */

typedef struct {
    uint32_t syn;
    uint32_t next;
    uint8_t k;
    uint8_t pos[3];
    uint8_t val[3];
} MitmNode;

typedef struct {
    uint32_t *buckets;
    uint32_t mask;
    MitmNode *nodes;
    uint32_t count;
    uint32_t cap;
} MitmTable;

static inline uint32_t hash_syn32(uint32_t x, uint32_t mask) {
    x ^= x >> 16u;
    x *= UINT32_C(0x7feb352d);
    x ^= x >> 15u;
    x *= UINT32_C(0x846ca68b);
    x ^= x >> 16u;
    return x & mask;
}

static int mitm_table_init(MitmTable *ht, uint64_t cap_entries) {
    if (cap_entries > MAX_HT_CAP) {
        return -2;
    }
    uint32_t nb = 16u;
    while ((uint64_t)nb < cap_entries * UINT64_C(2) && nb < (UINT32_C(1) << 23u)) {
        nb <<= 1u;
    }
    ht->buckets = (uint32_t *)malloc((size_t)nb * sizeof(uint32_t));
    ht->nodes = (MitmNode *)malloc((size_t)(cap_entries + 1u) * sizeof(MitmNode));
    if (!ht->buckets || !ht->nodes) {
        free(ht->buckets);
        free(ht->nodes);
        ht->buckets = NULL;
        ht->nodes = NULL;
        return -3;
    }
    memset(ht->buckets, 0, (size_t)nb * sizeof(uint32_t));
    ht->mask = nb - 1u;
    ht->count = 0u;
    ht->cap = (uint32_t)cap_entries;
    return 0;
}

static void mitm_table_free(MitmTable *ht) {
    free(ht->buckets);
    free(ht->nodes);
    ht->buckets = NULL;
    ht->nodes = NULL;
}

static inline void mitm_table_insert(MitmTable *ht, uint32_t syn, uint8_t k,
                                     const uint8_t pos[3], const uint8_t val[3]) {
    if (ht->count >= ht->cap) {
        return;
    }
    uint32_t idx = ++ht->count; /* 1-based; 0 = empty sentinel */
    uint32_t b = hash_syn32(syn, ht->mask);
    MitmNode *nd = &ht->nodes[idx];
    nd->syn = syn;
    nd->next = ht->buckets[b];
    nd->k = k;
    nd->pos[0] = pos[0]; nd->pos[1] = pos[1]; nd->pos[2] = pos[2];
    nd->val[0] = val[0]; nd->val[1] = val[1]; nd->val[2] = val[2];
    ht->buckets[b] = idx;
}

/* ============================================================================
 * MODE 1: GF(16) Hermitian Direct Syndrome MITM & Witness Finder
 * ============================================================================ */

typedef struct {
    int r;
    int n;
    uint8_t H[MAX_R][MAX_N];
    uint8_t rref[MAX_R][MAX_N];
    int piv_col[MAX_R];
    uint32_t col_sc[MAX_N][16];
} F16Ctx;

static int f16_verify_and_rref(F16Ctx *ctx) {
    int r = ctx->r, n = ctx->n;
    for (int i = 0; i < r; i++) {
        for (int k = i; k < r; k++) {
            uint8_t s = 0u;
            for (int j = 0; j < n; j++) {
                s ^= f16_mul_tbl[ctx->H[i][j]][f16_conj_tbl[ctx->H[k][j]]];
            }
            if (s != 0u) {
                return 2;
            }
        }
    }
    for (int i = 0; i < r; i++) {
        memcpy(ctx->rref[i], ctx->H[i], (size_t)n);
    }
    int cur = 0;
    for (int col = 0; col < n && cur < r; col++) {
        int piv = -1;
        for (int i = cur; i < r; i++) {
            if (ctx->rref[i][col] != 0u) {
                piv = i;
                break;
            }
        }
        if (piv < 0) {
            continue;
        }
        if (piv != cur) {
            for (int j = 0; j < n; j++) {
                uint8_t tmp = ctx->rref[cur][j];
                ctx->rref[cur][j] = ctx->rref[piv][j];
                ctx->rref[piv][j] = tmp;
            }
        }
        uint8_t inv = f16_inv_tbl[ctx->rref[cur][col]];
        for (int j = 0; j < n; j++) {
            ctx->rref[cur][j] = f16_mul_tbl[ctx->rref[cur][j]][inv];
        }
        for (int i = 0; i < r; i++) {
            if (i != cur && ctx->rref[i][col] != 0u) {
                uint8_t f = ctx->rref[i][col];
                for (int j = 0; j < n; j++) {
                    ctx->rref[i][j] ^= f16_mul_tbl[f][ctx->rref[cur][j]];
                }
            }
        }
        ctx->piv_col[cur++] = col;
    }
    if (cur != r) {
        return 3;
    }
    for (int j = 0; j < n; j++) {
        ctx->col_sc[j][0] = 0u;
        for (unsigned u = 1u; u < 16u; u++) {
            uint32_t syn = 0u;
            for (int i = 0; i < r; i++) {
                syn |= ((uint32_t)f16_mul_tbl[ctx->H[i][j]][u]) << (unsigned)(4 * i);
            }
            ctx->col_sc[j][u] = syn;
        }
    }
    return 0;
}

/* Given sparse v (in actual GF(16) error coords, v = conj(u)), check if v in rowspan_{16}(H) */
static int f16_in_rowspace(const F16Ctx *ctx, const uint8_t *pos, const uint8_t *v_val, int w) {
    uint8_t vec[MAX_N];
    memset(vec, 0, (size_t)ctx->n);
    for (int i = 0; i < w; i++) {
        vec[pos[i]] = v_val[i];
    }
    uint8_t coeffs[MAX_R];
    for (int i = 0; i < ctx->r; i++) {
        coeffs[i] = vec[ctx->piv_col[i]];
    }
    for (int j = 0; j < ctx->n; j++) {
        uint8_t acc = 0u;
        for (int i = 0; i < ctx->r; i++) {
            if (coeffs[i] != 0u) {
                acc ^= f16_mul_tbl[coeffs[i]][ctx->rref[i][j]];
            }
        }
        if (acc != vec[j]) {
            return 0;
        }
    }
    return 1;
}

static void f16_fill_table_rec(const F16Ctx *ctx, MitmTable *ht, int start, int end, int k_left,
                               int depth, uint32_t syn, uint8_t pos[3], uint8_t val[3]) {
    if (k_left == 0) {
        mitm_table_insert(ht, syn, (uint8_t)depth, pos, val);
        return;
    }
    for (int j = start; j <= end - k_left; j++) {
        pos[depth] = (uint8_t)j;
        for (unsigned u = 1u; u < 16u; u++) {
            val[depth] = (uint8_t)u;
            f16_fill_table_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                               syn ^ ctx->col_sc[j][u], pos, val);
        }
    }
}

typedef struct {
    int tid;
    int nthreads;
    const F16Ctx *ctx;
    const MitmTable *ht;
    int probe_start;
    int probe_end;
    int k_probe;
    int k_tab;
    uint64_t stab_hits;
    uint64_t log_hits;
} F16ProbeWorker;

static void f16_probe_rec(F16ProbeWorker *pw, int start, int k_left, int depth,
                          uint32_t syn, uint8_t p_pos[MAX_W], uint8_t p_val[MAX_W]) {
    if (k_left == 0) {
        uint32_t b = hash_syn32(syn, pw->ht->mask);
        uint32_t idx = pw->ht->buckets[b];
        uint8_t pivot = p_pos[0];
        while (idx != 0u) {
            const MitmNode *nd = &pw->ht->nodes[idx];
            if (nd->syn == syn && (nd->k == 0u || nd->pos[nd->k - 1u] < pivot)) {
                uint8_t all_pos[MAX_W];
                uint8_t all_v[MAX_W];
                int w = 0;
                for (int i = 0; i < (int)nd->k; i++) {
                    all_pos[w] = nd->pos[i];
                    all_v[w] = f16_conj_tbl[nd->val[i]];
                    w++;
                }
                for (int i = 0; i < depth; i++) {
                    all_pos[w] = p_pos[i];
                    all_v[w] = f16_conj_tbl[p_val[i]];
                    w++;
                }
                if (f16_in_rowspace(pw->ctx, all_pos, all_v, w)) {
                    pw->stab_hits += UINT64_C(15);
                } else {
                    pw->log_hits += UINT64_C(15);
                }
            }
            idx = nd->next;
        }
        return;
    }
    int end = pw->probe_end;
    for (int j = start; j <= end - k_left; j++) {
        p_pos[depth] = (uint8_t)j;
        for (unsigned u = 1u; u < 16u; u++) {
            p_val[depth] = (uint8_t)u;
            f16_probe_rec(pw, j + 1, k_left - 1, depth + 1,
                          syn ^ pw->ctx->col_sc[j][u], p_pos, p_val);
        }
    }
}

static void *f16_probe_worker_fn(void *arg_void) {
    F16ProbeWorker *pw = (F16ProbeWorker *)arg_void;
    pw->stab_hits = 0u;
    pw->log_hits = 0u;
    uint8_t p_pos[MAX_W];
    uint8_t p_val[MAX_W];
    int p_end = pw->probe_end;
    int kp = pw->k_probe;
    /* Fix first nonzero entry on probe side to u = 1 (projective 15x reduction, exact!) */
    int max_p0 = p_end - kp;
    for (int p0 = pw->probe_start + pw->tid; p0 <= max_p0; p0 += pw->nthreads) {
        p_pos[0] = (uint8_t)p0;
        p_val[0] = 1u;
        f16_probe_rec(pw, p0 + 1, kp - 1, 1, pw->ctx->col_sc[p0][1], p_pos, p_val);
    }
    return NULL;
}

typedef struct {
    int found;
    int w;
    uint8_t pos[MAX_W + 1];
    uint8_t val[MAX_W + 1];
} F16Witness;

static void f16_fill_witness_tab_rec(const F16Ctx *ctx, MitmTable *ht, int start, int end,
                                     int k_left, int depth, uint32_t syn,
                                     uint8_t pos[3], uint8_t val[3]) {
    if (ht->count >= ht->cap) {
        return;
    }
    if (k_left == 0) {
        mitm_table_insert(ht, syn, (uint8_t)depth, pos, val);
        return;
    }
    for (int j = start; j <= end - k_left && ht->count < ht->cap; j++) {
        pos[depth] = (uint8_t)j;
        for (unsigned u = 1u; u < 16u && ht->count < ht->cap; u++) {
            val[depth] = (uint8_t)u;
            f16_fill_witness_tab_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                                     syn ^ ctx->col_sc[j][u], pos, val);
        }
    }
}

static void f16_find_witness_probe_rec(const F16Ctx *ctx, const MitmTable *ht, int start, int end,
                                       int k_left, int depth, uint32_t syn,
                                       uint8_t p_pos[4], uint8_t p_val[4], int require_lt_pivot,
                                       F16Witness *wit) {
    if (wit->found) {
        return;
    }
    if (k_left == 0) {
        uint32_t b = hash_syn32(syn, ht->mask);
        uint32_t idx = ht->buckets[b];
        uint8_t pivot = p_pos[0];
        while (idx != 0u) {
            const MitmNode *nd = &ht->nodes[idx];
            if (nd->syn == syn && (!require_lt_pivot || nd->k == 0u || nd->pos[nd->k - 1u] < pivot)) {
                uint8_t all_pos[MAX_W + 1];
                uint8_t all_v[MAX_W + 1];
                int w = 0;
                for (int i = 0; i < (int)nd->k; i++) {
                    all_pos[w] = nd->pos[i];
                    all_v[w] = f16_conj_tbl[nd->val[i]];
                    w++;
                }
                for (int i = 0; i < depth; i++) {
                    all_pos[w] = p_pos[i];
                    all_v[w] = f16_conj_tbl[p_val[i]];
                    w++;
                }
                if (!f16_in_rowspace(ctx, all_pos, all_v, w)) {
                    /* Normalize so last coord has value 1, and sort by pos ascending */
                    for (int a = 0; a < w; a++) {
                        for (int c = a + 1; c < w; c++) {
                            if (all_pos[c] < all_pos[a]) {
                                uint8_t tp = all_pos[a]; all_pos[a] = all_pos[c]; all_pos[c] = tp;
                                uint8_t tv = all_v[a]; all_v[a] = all_v[c]; all_v[c] = tv;
                            }
                        }
                    }
                    uint8_t inv_last = f16_inv_tbl[all_v[w - 1]];
                    for (int i = 0; i < w; i++) {
                        all_v[i] = f16_mul_tbl[all_v[i]][inv_last];
                    }
                    /* Direct verification against H */
                    for (int row = 0; row < ctx->r; row++) {
                        uint8_t acc = 0u;
                        for (int i = 0; i < w; i++) {
                            acc ^= f16_mul_tbl[ctx->H[row][all_pos[i]]][f16_conj_tbl[all_v[i]]];
                        }
                        if (acc != 0u) {
                            return;
                        }
                    }
                    wit->found = 1;
                    wit->w = w;
                    memcpy(wit->pos, all_pos, (size_t)w);
                    memcpy(wit->val, all_v, (size_t)w);
                    return;
                }
            }
            idx = nd->next;
        }
        return;
    }
    for (int j = start; j <= end - k_left && !wit->found; j++) {
        p_pos[depth] = (uint8_t)j;
        unsigned u_max = (depth == 0) ? 1u : 15u;
        for (unsigned u = 1u; u <= u_max && !wit->found; u++) {
            p_val[depth] = (uint8_t)u;
            f16_find_witness_probe_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                                       syn ^ ctx->col_sc[j][u], p_pos, p_val,
                                       require_lt_pivot, wit);
        }
    }
}

static int f16_find_witness(const F16Ctx *ctx, int target_w, F16Witness *wit) {
    memset(wit, 0, sizeof(*wit));
    if (target_w < 1 || target_w > ctx->n || target_w > MAX_W + 1) {
        return 0;
    }
    if (target_w == 1) {
        for (int j = 0; j < ctx->n; j++) {
            if (ctx->col_sc[j][1] == 0u) {
                uint8_t p1 = (uint8_t)j;
                uint8_t v1 = 1u;
                if (!f16_in_rowspace(ctx, &p1, &v1, 1)) {
                    wit->found = 1;
                    wit->w = 1;
                    wit->pos[0] = p1;
                    wit->val[0] = v1;
                    return 0;
                }
            }
        }
        return 0;
    }
    if (target_w <= 5) {
        int k_L = target_w / 2;
        int k_R = target_w - 1 - k_L;
        int tab_end = ctx->n - 1 - k_R;
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_end, k_L, &est) || est > MAX_HT_CAP) {
            return 2;
        }
        if (est == 0u) {
            return 0;
        }
        MitmTable ht;
        int rc = mitm_table_init(&ht, est);
        if (rc != 0) {
            return (rc == -2) ? 2 : 3;
        }
        uint8_t pos[3] = {0, 0, 0}, val[3] = {0, 0, 0};
        f16_fill_witness_tab_rec(ctx, &ht, 0, tab_end, k_L, 0, 0u, pos, val);
        uint8_t p_pos[4] = {0, 0, 0, 0}, p_val[4] = {0, 0, 0, 0};
        f16_find_witness_probe_rec(ctx, &ht, k_L, ctx->n, k_R + 1, 0, 0u, p_pos, p_val, 1, wit);
        mitm_table_free(&ht);
        return 0;
    }
    /* target_w == 6 (or 7): fast balanced 3+3 passes with 2M table cap */
    int mid = ctx->n / 2;
    int pass_cfg[3][6] = {
        {0, mid, 3, mid, ctx->n, 0},
        {mid, ctx->n, 3, 0, mid, 0},
        {0, ctx->n - (target_w - 3), 3, 3, ctx->n, 1}
    };
    int kp = target_w - 3;
    if (kp > 4) {
        return 0;
    }
    for (int pass = 0; pass < 3 && !wit->found; pass++) {
        int tab_s = pass_cfg[pass][0];
        int tab_e = pass_cfg[pass][1];
        int kt = pass_cfg[pass][2];
        int pr_s = pass_cfg[pass][3];
        int pr_e = pass_cfg[pass][4];
        int req_lt = pass_cfg[pass][5];
        if (tab_e - tab_s < kt || pr_e - pr_s < kp) {
            continue;
        }
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_e - tab_s, kt, &est) || est > UINT64_C(2000000)) {
            est = UINT64_C(2000000);
        }
        if (est == 0u) {
            continue;
        }
        MitmTable ht;
        int rc = mitm_table_init(&ht, est);
        if (rc != 0) {
            return (rc == -2) ? 2 : 3;
        }
        uint8_t pos[3] = {0, 0, 0}, val[3] = {0, 0, 0};
        f16_fill_witness_tab_rec(ctx, &ht, tab_s, tab_e, kt, 0, 0u, pos, val);
        uint8_t p_pos[4] = {0, 0, 0, 0}, p_val[4] = {0, 0, 0, 0};
        f16_find_witness_probe_rec(ctx, &ht, pr_s, pr_e, kp, 0, 0u, p_pos, p_val, req_lt, wit);
        mitm_table_free(&ht);
    }
    return 0;
}

static int run_f16_direct(const char *path, int max_w, int nthreads, int find_witness) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    StrictReader sr = {fp, 0};
    uint64_t r_u = 0u, n_u = 0u;
    if (read_next_uint(&sr, MAX_R, &r_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid header (r, n) in %s\n", path);
        return 1;
    }
    F16Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.r = (int)r_u;
    ctx.n = (int)n_u;
    if (ctx.r < 1 || ctx.r > MAX_R || ctx.n < 2 || ctx.n > MAX_N || 2 * ctx.r > ctx.n) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid dimensions r=%d n=%d\n", ctx.r, ctx.n);
        return 1;
    }
    for (int i = 0; i < ctx.r; i++) {
        for (int j = 0; j < ctx.n; j++) {
            uint64_t val = 0u;
            if (read_next_uint(&sr, 15u, &val) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(16) entry at (%d, %d)\n", i, j);
                return 1;
            }
            ctx.H[i][j] = (uint8_t)val;
        }
    }
    if (!ensure_clean_eof(&sr)) {
        fclose(fp);
        fprintf(stderr, "ERROR: trailing data or invalid framing in %s\n", path);
        return 1;
    }
    fclose(fp);

    int vrc = f16_verify_and_rref(&ctx);
    if (vrc == 2) {
        fprintf(stderr, "ERROR: matrix is NOT Hermitian self-orthogonal over GF(16)\n");
        return 2;
    }
    if (vrc == 3) {
        fprintf(stderr, "ERROR: matrix does not have full GF(16) rank %d\n", ctx.r);
        return 3;
    }

    uint64_t t0 = monotonic_us();
    uint64_t stab_counts[MAX_W + 1];
    uint64_t log_counts[MAX_W + 1];
    memset(stab_counts, 0, sizeof(stab_counts));
    memset(log_counts, 0, sizeof(log_counts));

    /* Pre-check safe table capacity across all requested weights (fail closed immediately) */
    for (int w = 2; w <= max_w && w <= ctx.n; w++) {
        int k_L = w / 2;
        int k_R = w - 1 - k_L;
        int tab_end = ctx.n - 1 - k_R;
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_end, k_L, &est) || est > MAX_HT_CAP) {
            fprintf(stderr, "ERROR: MITM table size for w=%d (k_tab=%d, side=%d) exceeds safe capacity bound (%" PRIu64 ")\n",
                    w, k_L, tab_end, MAX_HT_CAP);
            return 2;
        }
    }

    for (int w = 1; w <= max_w && w <= ctx.n; w++) {
        if (w == 1) {
            for (int j = 0; j < ctx.n; j++) {
                if (ctx.col_sc[j][1] == 0u) {
                    uint8_t p1 = (uint8_t)j;
                    uint8_t v1 = 1u;
                    if (f16_in_rowspace(&ctx, &p1, &v1, 1)) {
                        stab_counts[1] += UINT64_C(15);
                    } else {
                        log_counts[1] += UINT64_C(15);
                    }
                }
            }
            continue;
        }
        /* Exact pivot-coordinate MITM: p_0 < ... < p_{k_L-1} < m < p_{k_L+1} < ... < p_{w-1} */
        int k_L = w / 2;
        int k_R = w - 1 - k_L;
        int tab_end = ctx.n - 1 - k_R;
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_end, k_L, &est) || est > MAX_HT_CAP) {
            fprintf(stderr, "ERROR: MITM table size for w=%d (k_tab=%d, side=%d) exceeds safe capacity bound (%" PRIu64 ")\n",
                    w, k_L, tab_end, MAX_HT_CAP);
            return 2;
        }
        MitmTable ht;
        int trc = mitm_table_init(&ht, est);
        if (trc != 0) {
            fprintf(stderr, "ERROR: MITM table allocation failed\n");
            return (trc == -2) ? 2 : 3;
        }
        uint8_t pos[3] = {0, 0, 0}, val[3] = {0, 0, 0};
        f16_fill_table_rec(&ctx, &ht, 0, tab_end, k_L, 0, 0u, pos, val);

        int probe_start = k_L;
        int probe_end = ctx.n;
        int k_probe = k_R + 1;
        int p_span = (probe_end - probe_start) - k_probe + 1;
        int nt = nthreads;
        if (nt > p_span) {
            nt = p_span;
        }
        if (nt < 1) {
            nt = 1;
        }
        F16ProbeWorker ws[MAX_THREADS];
        for (int t = 0; t < nt; t++) {
            ws[t].tid = t;
            ws[t].nthreads = nt;
            ws[t].ctx = &ctx;
            ws[t].ht = &ht;
            ws[t].probe_start = probe_start;
            ws[t].probe_end = probe_end;
            ws[t].k_probe = k_probe;
            ws[t].k_tab = k_L;
        }
        if (nt == 1) {
            f16_probe_worker_fn(&ws[0]);
        } else {
            pthread_t th[MAX_THREADS];
            int spawned = 0, cerr = 0;
            for (int t = 0; t < nt; t++) {
                int rc = pthread_create(&th[t], NULL, f16_probe_worker_fn, &ws[t]);
                if (rc != 0) {
                    cerr = rc;
                    break;
                }
                spawned++;
            }
            if (cerr != 0) {
                for (int t = 0; t < spawned; t++) {
                    (void)pthread_join(th[t], NULL);
                }
                mitm_table_free(&ht);
                fprintf(stderr, "ERROR: pthread_create failed (rc=%d: %s)\n", cerr, strerror(cerr));
                return 3;
            }
            for (int t = 0; t < spawned; t++) {
                int jrc = pthread_join(th[t], NULL);
                if (jrc != 0) {
                    mitm_table_free(&ht);
                    fprintf(stderr, "ERROR: pthread_join failed (rc=%d: %s)\n", jrc, strerror(jrc));
                    return 3;
                }
            }
        }
        for (int t = 0; t < nt; t++) {
            stab_counts[w] += ws[t].stab_hits;
            log_counts[w] += ws[t].log_hits;
        }
        mitm_table_free(&ht);
    }

    F16Witness wit;
    memset(&wit, 0, sizeof(wit));
    if (find_witness) {
        int wrc = f16_find_witness(&ctx, max_w + 1, &wit);
        if (wrc != 0) {
            return wrc;
        }
    }

    uint64_t elapsed_us = monotonic_us() - t0;
    printf("{\"mode\":\"f16\",\"r\":%d,\"n\":%d,\"max_w\":%d,\"threads\":%d,\"stab_counts\":[",
           ctx.r, ctx.n, max_w, nthreads);
    for (int w = 1; w <= max_w; w++) {
        printf("%s%" PRIu64, (w == 1) ? "" : ",", stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        printf("%s%" PRIu64, (w == 1) ? "" : ",", log_counts[w]);
    }
    printf("],\"witness\":");
    if (wit.found) {
        printf("{\"w\":%d,\"pos\":[", wit.w);
        for (int i = 0; i < wit.w; i++) {
            printf("%s%u", (i == 0) ? "" : ",", (unsigned)wit.pos[i]);
        }
        printf("],\"val\":[");
        for (int i = 0; i < wit.w; i++) {
            printf("%s%u", (i == 0) ? "" : ",", (unsigned)wit.val[i]);
        }
        printf("]}");
    } else {
        printf("null");
    }
    printf(",\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

/* ============================================================================
 * MODE 2: GF(4)-Additive Direct Syndrome MITM & Witness Finder (--gf4)
 * ============================================================================ */

typedef struct {
    int s4;
    int n;
    uint8_t X[MAX_S4][MAX_N];
    uint8_t Z[MAX_S4][MAX_N];
    uint8_t rref[MAX_S4][2 * MAX_N];
    int piv_col[MAX_S4];
    uint32_t col_syn[MAX_N][16]; /* packed 2*s4-bit syndrome for local error p = ex | (ez<<2) */
} GF4Ctx;

static int gf4_verify_and_rref(GF4Ctx *ctx) {
    int s4 = ctx->s4, n = ctx->n;
    for (int i = 0; i < s4; i++) {
        for (int k = i + 1; k < s4; k++) {
            uint8_t s = 0u;
            for (int j = 0; j < n; j++) {
                s ^= f4_mul_tbl[ctx->X[i][j]][ctx->Z[k][j]] ^ f4_mul_tbl[ctx->Z[i][j]][ctx->X[k][j]];
            }
            if (s != 0u) {
                return 2;
            }
        }
    }
    int cols = 2 * n;
    for (int i = 0; i < s4; i++) {
        memcpy(ctx->rref[i], ctx->X[i], (size_t)n);
        memcpy(ctx->rref[i] + n, ctx->Z[i], (size_t)n);
    }
    int cur = 0;
    for (int col = 0; col < cols && cur < s4; col++) {
        int piv = -1;
        for (int i = cur; i < s4; i++) {
            if (ctx->rref[i][col] != 0u) {
                piv = i;
                break;
            }
        }
        if (piv < 0) {
            continue;
        }
        if (piv != cur) {
            for (int j = 0; j < cols; j++) {
                uint8_t tmp = ctx->rref[cur][j];
                ctx->rref[cur][j] = ctx->rref[piv][j];
                ctx->rref[piv][j] = tmp;
            }
        }
        uint8_t inv = f4_inv_tbl[ctx->rref[cur][col]];
        for (int j = 0; j < cols; j++) {
            ctx->rref[cur][j] = f4_mul_tbl[ctx->rref[cur][j]][inv];
        }
        for (int i = 0; i < s4; i++) {
            if (i != cur && ctx->rref[i][col] != 0u) {
                uint8_t f = ctx->rref[i][col];
                for (int j = 0; j < cols; j++) {
                    ctx->rref[i][j] ^= f4_mul_tbl[f][ctx->rref[cur][j]];
                }
            }
        }
        ctx->piv_col[cur++] = col;
    }
    if (cur != s4) {
        return 3;
    }
    for (int j = 0; j < n; j++) {
        ctx->col_syn[j][0] = 0u;
        for (unsigned p = 1u; p < 16u; p++) {
            uint8_t ex = (uint8_t)(p & 3u);
            uint8_t ez = (uint8_t)(p >> 2u);
            uint32_t syn = 0u;
            for (int i = 0; i < s4; i++) {
                uint8_t si = (uint8_t)(f4_mul_tbl[ctx->X[i][j]][ez] ^ f4_mul_tbl[ctx->Z[i][j]][ex]);
                syn |= ((uint32_t)si) << (unsigned)(2 * i);
            }
            ctx->col_syn[j][p] = syn;
        }
    }
    return 0;
}

static int gf4_in_rowspace(const GF4Ctx *ctx, const uint8_t *pos, const uint8_t *p_val, int w) {
    uint8_t vec[2 * MAX_N];
    memset(vec, 0, (size_t)(2 * ctx->n));
    for (int i = 0; i < w; i++) {
        vec[pos[i]] = (uint8_t)(p_val[i] & 3u);
        vec[ctx->n + pos[i]] = (uint8_t)(p_val[i] >> 2u);
    }
    uint8_t coeffs[MAX_S4];
    for (int i = 0; i < ctx->s4; i++) {
        coeffs[i] = vec[ctx->piv_col[i]];
    }
    int cols = 2 * ctx->n;
    for (int j = 0; j < cols; j++) {
        uint8_t acc = 0u;
        for (int i = 0; i < ctx->s4; i++) {
            if (coeffs[i] != 0u) {
                acc ^= f4_mul_tbl[coeffs[i]][ctx->rref[i][j]];
            }
        }
        if (acc != vec[j]) {
            return 0;
        }
    }
    return 1;
}

static void gf4_fill_table_rec(const GF4Ctx *ctx, MitmTable *ht, int start, int end, int k_left,
                               int depth, uint32_t syn, uint8_t pos[3], uint8_t val[3]) {
    if (k_left == 0) {
        mitm_table_insert(ht, syn, (uint8_t)depth, pos, val);
        return;
    }
    for (int j = start; j <= end - k_left; j++) {
        pos[depth] = (uint8_t)j;
        for (unsigned p = 1u; p < 16u; p++) {
            val[depth] = (uint8_t)p;
            gf4_fill_table_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                               syn ^ ctx->col_syn[j][p], pos, val);
        }
    }
}

typedef struct {
    int tid;
    int nthreads;
    const GF4Ctx *ctx;
    const MitmTable *ht;
    int probe_start;
    int probe_end;
    int k_probe;
    uint64_t stab_hits;
    uint64_t log_hits;
} GF4ProbeWorker;

static void gf4_probe_rec(GF4ProbeWorker *pw, int start, int k_left, int depth,
                          uint32_t syn, uint8_t p_pos[MAX_W], uint8_t p_val[MAX_W]) {
    if (k_left == 0) {
        uint32_t b = hash_syn32(syn, pw->ht->mask);
        uint32_t idx = pw->ht->buckets[b];
        uint8_t pivot = p_pos[0];
        while (idx != 0u) {
            const MitmNode *nd = &pw->ht->nodes[idx];
            if (nd->syn == syn && (nd->k == 0u || nd->pos[nd->k - 1u] < pivot)) {
                uint8_t all_pos[MAX_W];
                uint8_t all_p[MAX_W];
                int w = 0;
                for (int i = 0; i < (int)nd->k; i++) {
                    all_pos[w] = nd->pos[i];
                    all_p[w] = nd->val[i];
                    w++;
                }
                for (int i = 0; i < depth; i++) {
                    all_pos[w] = p_pos[i];
                    all_p[w] = p_val[i];
                    w++;
                }
                if (gf4_in_rowspace(pw->ctx, all_pos, all_p, w)) {
                    pw->stab_hits += UINT64_C(3);
                } else {
                    pw->log_hits += UINT64_C(3);
                }
            }
            idx = nd->next;
        }
        return;
    }
    for (int j = start; j <= pw->probe_end - k_left; j++) {
        p_pos[depth] = (uint8_t)j;
        for (unsigned p = 1u; p < 16u; p++) {
            p_val[depth] = (uint8_t)p;
            gf4_probe_rec(pw, j + 1, k_left - 1, depth + 1,
                          syn ^ pw->ctx->col_syn[j][p], p_pos, p_val);
        }
    }
}

static void *gf4_probe_worker_fn(void *arg_void) {
    GF4ProbeWorker *pw = (GF4ProbeWorker *)arg_void;
    pw->stab_hits = 0u;
    pw->log_hits = 0u;
    uint8_t p_pos[MAX_W];
    uint8_t p_val[MAX_W];
    int max_p0 = pw->probe_end - pw->k_probe;
    for (int p0 = pw->probe_start + pw->tid; p0 <= max_p0; p0 += pw->nthreads) {
        p_pos[0] = (uint8_t)p0;
        for (int pi = 0; pi < 5; pi++) {
            uint8_t p = gf4_proj5[pi];
            p_val[0] = p;
            gf4_probe_rec(pw, p0 + 1, pw->k_probe - 1, 1, pw->ctx->col_syn[p0][p], p_pos, p_val);
        }
    }
    return NULL;
}

typedef struct {
    int found;
    int w;
    uint8_t pos[MAX_W + 1];
    uint8_t x[MAX_W + 1];
    uint8_t z[MAX_W + 1];
} GF4Witness;

static void gf4_fill_wit_tab_rec(const GF4Ctx *ctx, MitmTable *ht, int start, int end,
                                 int k_left, int depth, uint32_t syn,
                                 uint8_t pos[3], uint8_t val[3]) {
    if (ht->count >= ht->cap) {
        return;
    }
    if (k_left == 0) {
        mitm_table_insert(ht, syn, (uint8_t)depth, pos, val);
        return;
    }
    for (int j = start; j <= end - k_left && ht->count < ht->cap; j++) {
        pos[depth] = (uint8_t)j;
        for (unsigned p = 1u; p < 16u && ht->count < ht->cap; p++) {
            val[depth] = (uint8_t)p;
            gf4_fill_wit_tab_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                                 syn ^ ctx->col_syn[j][p], pos, val);
        }
    }
}

static void gf4_find_wit_probe_rec(const GF4Ctx *ctx, const MitmTable *ht, int start, int end,
                                   int k_left, int depth, uint32_t syn,
                                   uint8_t p_pos[4], uint8_t p_val[4], int require_lt_pivot,
                                   GF4Witness *wit) {
    if (wit->found) {
        return;
    }
    if (k_left == 0) {
        uint32_t b = hash_syn32(syn, ht->mask);
        uint32_t idx = ht->buckets[b];
        uint8_t pivot = p_pos[0];
        while (idx != 0u) {
            const MitmNode *nd = &ht->nodes[idx];
            if (nd->syn == syn && (!require_lt_pivot || nd->k == 0u || nd->pos[nd->k - 1u] < pivot)) {
                uint8_t all_pos[MAX_W + 1];
                uint8_t all_p[MAX_W + 1];
                int w = 0;
                for (int i = 0; i < (int)nd->k; i++) {
                    all_pos[w] = nd->pos[i];
                    all_p[w] = nd->val[i];
                    w++;
                }
                for (int i = 0; i < depth; i++) {
                    all_pos[w] = p_pos[i];
                    all_p[w] = p_val[i];
                    w++;
                }
                if (!gf4_in_rowspace(ctx, all_pos, all_p, w)) {
                    for (int a = 0; a < w; a++) {
                        for (int c = a + 1; c < w; c++) {
                            if (all_pos[c] < all_pos[a]) {
                                uint8_t tp = all_pos[a]; all_pos[a] = all_pos[c]; all_pos[c] = tp;
                                uint8_t tv = all_p[a]; all_p[a] = all_p[c]; all_p[c] = tv;
                            }
                        }
                    }
                    /* Verify symplectic commutation with all s4 rows */
                    for (int row = 0; row < ctx->s4; row++) {
                        uint8_t acc = 0u;
                        for (int i = 0; i < w; i++) {
                            uint8_t ex = (uint8_t)(all_p[i] & 3u);
                            uint8_t ez = (uint8_t)(all_p[i] >> 2u);
                            acc ^= (uint8_t)(f4_mul_tbl[ctx->X[row][all_pos[i]]][ez]
                                           ^ f4_mul_tbl[ctx->Z[row][all_pos[i]]][ex]);
                        }
                        if (acc != 0u) {
                            return;
                        }
                    }
                    wit->found = 1;
                    wit->w = w;
                    for (int i = 0; i < w; i++) {
                        wit->pos[i] = all_pos[i];
                        wit->x[i] = (uint8_t)(all_p[i] & 3u);
                        wit->z[i] = (uint8_t)(all_p[i] >> 2u);
                    }
                    return;
                }
            }
            idx = nd->next;
        }
        return;
    }
    for (int j = start; j <= end - k_left && !wit->found; j++) {
        p_pos[depth] = (uint8_t)j;
        if (depth == 0) {
            for (int pi = 0; pi < 5 && !wit->found; pi++) {
                uint8_t p = gf4_proj5[pi];
                p_val[depth] = p;
                gf4_find_wit_probe_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                                       syn ^ ctx->col_syn[j][p], p_pos, p_val,
                                       require_lt_pivot, wit);
            }
        } else {
            for (unsigned p = 1u; p < 16u && !wit->found; p++) {
                p_val[depth] = (uint8_t)p;
                gf4_find_wit_probe_rec(ctx, ht, j + 1, end, k_left - 1, depth + 1,
                                       syn ^ ctx->col_syn[j][p], p_pos, p_val,
                                       require_lt_pivot, wit);
            }
        }
    }
}

static int gf4_find_witness(const GF4Ctx *ctx, int target_w, GF4Witness *wit) {
    memset(wit, 0, sizeof(*wit));
    if (target_w < 1 || target_w > ctx->n || target_w > MAX_W + 1) {
        return 0;
    }
    if (target_w == 1) {
        for (int j = 0; j < ctx->n; j++) {
            for (int pi = 0; pi < 5; pi++) {
                uint8_t p = gf4_proj5[pi];
                if (ctx->col_syn[j][p] == 0u) {
                    uint8_t pos1 = (uint8_t)j;
                    if (!gf4_in_rowspace(ctx, &pos1, &p, 1)) {
                        wit->found = 1;
                        wit->w = 1;
                        wit->pos[0] = pos1;
                        wit->x[0] = (uint8_t)(p & 3u);
                        wit->z[0] = (uint8_t)(p >> 2u);
                        return 0;
                    }
                }
            }
        }
        return 0;
    }
    if (target_w <= 5) {
        int k_L = target_w / 2;
        int k_R = target_w - 1 - k_L;
        int tab_end = ctx->n - 1 - k_R;
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_end, k_L, &est) || est > MAX_HT_CAP) {
            return 2;
        }
        if (est == 0u) {
            return 0;
        }
        MitmTable ht;
        int rc = mitm_table_init(&ht, est);
        if (rc != 0) {
            return (rc == -2) ? 2 : 3;
        }
        uint8_t pos[3] = {0, 0, 0}, val[3] = {0, 0, 0};
        gf4_fill_wit_tab_rec(ctx, &ht, 0, tab_end, k_L, 0, 0u, pos, val);
        uint8_t p_pos[4] = {0, 0, 0, 0}, p_val[4] = {0, 0, 0, 0};
        gf4_find_wit_probe_rec(ctx, &ht, k_L, ctx->n, k_R + 1, 0, 0u, p_pos, p_val, 1, wit);
        mitm_table_free(&ht);
        return 0;
    }
    int mid = ctx->n / 2;
    int pass_cfg[3][6] = {
        {0, mid, 3, mid, ctx->n, 0},
        {mid, ctx->n, 3, 0, mid, 0},
        {0, ctx->n - (target_w - 3), 3, 3, ctx->n, 1}
    };
    int kp = target_w - 3;
    if (kp > 4) {
        return 0;
    }
    for (int pass = 0; pass < 3 && !wit->found; pass++) {
        int tab_s = pass_cfg[pass][0];
        int tab_e = pass_cfg[pass][1];
        int kt = pass_cfg[pass][2];
        int pr_s = pass_cfg[pass][3];
        int pr_e = pass_cfg[pass][4];
        int req_lt = pass_cfg[pass][5];
        if (tab_e - tab_s < kt || pr_e - pr_s < kp) {
            continue;
        }
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_e - tab_s, kt, &est) || est > UINT64_C(2000000)) {
            est = UINT64_C(2000000);
        }
        if (est == 0u) {
            continue;
        }
        MitmTable ht;
        int rc = mitm_table_init(&ht, est);
        if (rc != 0) {
            return (rc == -2) ? 2 : 3;
        }
        uint8_t pos[3] = {0, 0, 0}, val[3] = {0, 0, 0};
        gf4_fill_wit_tab_rec(ctx, &ht, tab_s, tab_e, kt, 0, 0u, pos, val);
        uint8_t p_pos[4] = {0, 0, 0, 0}, p_val[4] = {0, 0, 0, 0};
        gf4_find_wit_probe_rec(ctx, &ht, pr_s, pr_e, kp, 0, 0u, p_pos, p_val, req_lt, wit);
        mitm_table_free(&ht);
    }
    return 0;
}

static int read_gf4_file(const char *path, GF4Ctx *ctx) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    StrictReader sr = {fp, 0};
    uint64_t s_u = 0u, n_u = 0u;
    if (read_next_uint(&sr, MAX_S4, &s_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid header (s4, n) in %s\n", path);
        return 1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->s4 = (int)s_u;
    ctx->n = (int)n_u;
    if (ctx->s4 < 1 || ctx->s4 > MAX_S4 || ctx->n < 1 || ctx->n > MAX_N || ctx->s4 > ctx->n) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid dimensions s4=%d n=%d\n", ctx->s4, ctx->n);
        return 1;
    }
    for (int i = 0; i < ctx->s4; i++) {
        for (int j = 0; j < ctx->n; j++) {
            uint64_t val = 0u;
            if (read_next_uint(&sr, 3u, &val) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(4) X entry at (%d, %d)\n", i, j);
                return 1;
            }
            ctx->X[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < ctx->n; j++) {
            uint64_t val = 0u;
            if (read_next_uint(&sr, 3u, &val) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(4) Z entry at (%d, %d)\n", i, j);
                return 1;
            }
            ctx->Z[i][j] = (uint8_t)val;
        }
    }
    if (!ensure_clean_eof(&sr)) {
        fclose(fp);
        fprintf(stderr, "ERROR: trailing data or invalid framing in %s\n", path);
        return 1;
    }
    fclose(fp);
    int vrc = gf4_verify_and_rref(ctx);
    if (vrc == 2) {
        fprintf(stderr, "ERROR: matrix is NOT symplectic isotropic over GF(4)\n");
        return 2;
    }
    if (vrc == 3) {
        fprintf(stderr, "ERROR: matrix does not have full GF(4) rank %d\n", ctx->s4);
        return 3;
    }
    return 0;
}

static int run_gf4_direct(const char *path, int max_w, int nthreads, int find_witness) {
    GF4Ctx ctx;
    int rrc = read_gf4_file(path, &ctx);
    if (rrc != 0) {
        return rrc;
    }
    uint64_t t0 = monotonic_us();
    uint64_t stab_counts[MAX_W + 1];
    uint64_t log_counts[MAX_W + 1];
    memset(stab_counts, 0, sizeof(stab_counts));
    memset(log_counts, 0, sizeof(log_counts));

    /* Pre-check safe table capacity across all requested weights */
    for (int w = 2; w <= max_w && w <= ctx.n; w++) {
        int k_L = w / 2;
        int k_R = w - 1 - k_L;
        int tab_end = ctx.n - 1 - k_R;
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_end, k_L, &est) || est > MAX_HT_CAP) {
            fprintf(stderr, "ERROR: MITM table size exceeds safe capacity bound (%" PRIu64 ")\n", MAX_HT_CAP);
            return 2;
        }
    }

    for (int w = 1; w <= max_w && w <= ctx.n; w++) {
        if (w == 1) {
            for (int j = 0; j < ctx.n; j++) {
                for (int pi = 0; pi < 5; pi++) {
                    uint8_t p = gf4_proj5[pi];
                    if (ctx.col_syn[j][p] == 0u) {
                        uint8_t pos1 = (uint8_t)j;
                        if (gf4_in_rowspace(&ctx, &pos1, &p, 1)) {
                            stab_counts[1] += UINT64_C(3);
                        } else {
                            log_counts[1] += UINT64_C(3);
                        }
                    }
                }
            }
            continue;
        }
        int k_L = w / 2;
        int k_R = w - 1 - k_L;
        int tab_end = ctx.n - 1 - k_R;
        uint64_t est = 0u;
        if (!estimate_mitm_entries(tab_end, k_L, &est) || est > MAX_HT_CAP) {
            fprintf(stderr, "ERROR: MITM table size exceeds safe capacity bound (%" PRIu64 ")\n", MAX_HT_CAP);
            return 2;
        }
        MitmTable ht;
        int trc = mitm_table_init(&ht, est);
        if (trc != 0) {
            fprintf(stderr, "ERROR: MITM table allocation failed\n");
            return (trc == -2) ? 2 : 3;
        }
        uint8_t pos[3] = {0, 0, 0}, val[3] = {0, 0, 0};
        gf4_fill_table_rec(&ctx, &ht, 0, tab_end, k_L, 0, 0u, pos, val);

        int probe_start = k_L;
        int probe_end = ctx.n;
        int k_probe = k_R + 1;
        int p_span = (probe_end - probe_start) - k_probe + 1;
        int nt = nthreads;
        if (nt > p_span) {
            nt = p_span;
        }
        if (nt < 1) {
            nt = 1;
        }
        GF4ProbeWorker ws[MAX_THREADS];
        for (int t = 0; t < nt; t++) {
            ws[t].tid = t;
            ws[t].nthreads = nt;
            ws[t].ctx = &ctx;
            ws[t].ht = &ht;
            ws[t].probe_start = probe_start;
            ws[t].probe_end = probe_end;
            ws[t].k_probe = k_probe;
        }
        if (nt == 1) {
            gf4_probe_worker_fn(&ws[0]);
        } else {
            pthread_t th[MAX_THREADS];
            int spawned = 0, cerr = 0;
            for (int t = 0; t < nt; t++) {
                int rc = pthread_create(&th[t], NULL, gf4_probe_worker_fn, &ws[t]);
                if (rc != 0) {
                    cerr = rc;
                    break;
                }
                spawned++;
            }
            if (cerr != 0) {
                for (int t = 0; t < spawned; t++) {
                    (void)pthread_join(th[t], NULL);
                }
                mitm_table_free(&ht);
                fprintf(stderr, "ERROR: pthread_create failed (rc=%d: %s)\n", cerr, strerror(cerr));
                return 3;
            }
            for (int t = 0; t < spawned; t++) {
                int jrc = pthread_join(th[t], NULL);
                if (jrc != 0) {
                    mitm_table_free(&ht);
                    fprintf(stderr, "ERROR: pthread_join failed (rc=%d: %s)\n", jrc, strerror(jrc));
                    return 3;
                }
            }
        }
        for (int t = 0; t < nt; t++) {
            stab_counts[w] += ws[t].stab_hits;
            log_counts[w] += ws[t].log_hits;
        }
        mitm_table_free(&ht);
    }

    GF4Witness wit;
    memset(&wit, 0, sizeof(wit));
    if (find_witness) {
        int wrc = gf4_find_witness(&ctx, max_w + 1, &wit);
        if (wrc != 0) {
            return wrc;
        }
    }

    uint64_t elapsed_us = monotonic_us() - t0;
    printf("{\"mode\":\"gf4\",\"s4\":%d,\"n\":%d,\"max_w\":%d,\"threads\":%d,\"stab_counts\":[",
           ctx.s4, ctx.n, max_w, nthreads);
    for (int w = 1; w <= max_w; w++) {
        printf("%s%" PRIu64, (w == 1) ? "" : ",", stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        printf("%s%" PRIu64, (w == 1) ? "" : ",", log_counts[w]);
    }
    printf("],\"witness\":");
    if (wit.found) {
        printf("{\"w\":%d,\"pos\":[", wit.w);
        for (int i = 0; i < wit.w; i++) {
            printf("%s%u", (i == 0) ? "" : ",", (unsigned)wit.pos[i]);
        }
        printf("],\"x\":[");
        for (int i = 0; i < wit.w; i++) {
            printf("%s%u", (i == 0) ? "" : ",", (unsigned)wit.x[i]);
        }
        printf("],\"z\":[");
        for (int i = 0; i < wit.w; i++) {
            printf("%s%u", (i == 0) ? "" : ",", (unsigned)wit.z[i]);
        }
        printf("]}");
    } else {
        printf("null");
    }
    printf(",\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

/* ============================================================================
 * MODE 3: Live PG(s4-1, 4) Projective Line-Completeness Scanner (--pg-line-complete)
 * Supports s4=5 (PG(4,4), 341 pts, 1-line spans) and s4=11 (PG(10,4), 1,398,101 pts, <=3-line spans)
 * ============================================================================ */

static inline uint32_t scale_gf4_vec(uint32_t v, uint8_t s, int s4) {
    uint32_t r = 0u;
    for (int i = 0; i < s4; i++) {
        uint8_t c = (uint8_t)((v >> (unsigned)(2 * i)) & 3u);
        r |= ((uint32_t)f4_mul_tbl[s][c]) << (unsigned)(2 * i);
    }
    return r;
}

static void build_line_vecs(uint32_t u, uint32_t v, int s4, uint32_t pts5[5], uint32_t vec15[15]) {
    uint32_t u2 = scale_gf4_vec(u, 2u, s4);
    uint32_t u3 = scale_gf4_vec(u, 3u, s4);
    pts5[0] = u;
    pts5[1] = v;
    pts5[2] = v ^ u;
    pts5[3] = v ^ u2;
    pts5[4] = v ^ u3;
    int q = 0;
    for (int p = 0; p < 5; p++) {
        vec15[q++] = pts5[p];
        vec15[q++] = scale_gf4_vec(pts5[p], 2u, s4);
        vec15[q++] = scale_gf4_vec(pts5[p], 3u, s4);
    }
}

typedef struct {
    int tid;
    int nthreads;
    int n;
    uint32_t vec_space;
    uint32_t (*vec15)[15];
    uint8_t *bits; /* bit-packed bitmap of size vec_space / 8 */
} Pg10Worker;

static inline void set_bit(uint8_t *bits, uint32_t idx, uint32_t bound) {
    if (idx >= bound) {
        fprintf(stderr, "FATAL: PG bitmap index out of bounds\n");
        exit(3);
    }
    bits[idx >> 3u] |= (uint8_t)(1u << (idx & 7u));
}

static inline int get_bit(const uint8_t *bits, uint32_t idx) {
    return (int)((bits[idx >> 3u] >> (idx & 7u)) & 1u);
}

static void *pg10_worker_fn(void *arg_void) {
    Pg10Worker *w = (Pg10Worker *)arg_void;
    int n = w->n;
    uint32_t bound = w->vec_space;
    uint8_t *bits = w->bits;
    for (int i = w->tid; i < n; i += w->nthreads) {
        for (int a = 0; a < 15; a++) {
            uint32_t va = w->vec15[i][a];
            set_bit(bits, va, bound);
            for (int j = i + 1; j < n; j++) {
                for (int b = 0; b < 15; b++) {
                    uint32_t vab = va ^ w->vec15[j][b];
                    set_bit(bits, vab, bound);
                    for (int k = j + 1; k < n; k++) {
                        for (int c = 0; c < 15; c++) {
                            set_bit(bits, vab ^ w->vec15[k][c], bound);
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_pg_line_complete(const char *path, int nthreads) {
    GF4Ctx ctx;
    int rrc = read_gf4_file(path, &ctx);
    if (rrc != 0) {
        return rrc;
    }
    if (ctx.s4 != 5 && ctx.s4 != 11) {
        fprintf(stderr, "ERROR: --pg-line-complete supports s4=5 or s4=11 only (got s4=%d)\n", ctx.s4);
        return 1;
    }
    uint64_t t0 = monotonic_us();
    uint32_t vec_space = UINT32_C(1) << (unsigned)(2 * ctx.s4);
    uint64_t proj_pts = ((uint64_t)vec_space - UINT64_C(1)) / UINT64_C(3);
    size_t bmp_bytes = (size_t)(vec_space / UINT32_C(8));

    uint32_t (*vec15)[15] = (uint32_t (*)[15])calloc((size_t)ctx.n, sizeof(*vec15));
    uint8_t *merged = (uint8_t *)calloc(bmp_bytes, 1u);
    if (!vec15 || !merged) {
        free(vec15);
        free(merged);
        fprintf(stderr, "ERROR: allocation failed in --pg-line-complete\n");
        return 3;
    }
    for (int j = 0; j < ctx.n; j++) {
        uint32_t u = 0u, v = 0u;
        for (int i = 0; i < ctx.s4; i++) {
            u |= ((uint32_t)ctx.X[i][j]) << (unsigned)(2 * i);
            v |= ((uint32_t)ctx.Z[i][j]) << (unsigned)(2 * i);
        }
        uint32_t pts5[5];
        build_line_vecs(u, v, ctx.s4, pts5, vec15[j]);
    }

    set_bit(merged, 0u, vec_space);
    if (ctx.s4 == 5) {
        /* 1-line span coverage for partial line spread in PG(4, 4) */
        for (int j = 0; j < ctx.n; j++) {
            for (int a = 0; a < 15; a++) {
                set_bit(merged, vec15[j][a], vec_space);
            }
        }
    } else {
        /* <= 3-line span coverage for 4-independent line-set in PG(10, 4) */
        int nt = nthreads;
        if (nt > ctx.n) {
            nt = ctx.n;
        }
        if (nt < 1) {
            nt = 1;
        }
        Pg10Worker ws[MAX_THREADS];
        memset(ws, 0, sizeof(ws));
        for (int t = 0; t < nt; t++) {
            ws[t].tid = t;
            ws[t].nthreads = nt;
            ws[t].n = ctx.n;
            ws[t].vec_space = vec_space;
            ws[t].vec15 = vec15;
            ws[t].bits = (uint8_t *)calloc(bmp_bytes, 1u);
            if (!ws[t].bits) {
                for (int u = 0; u < t; u++) {
                    free(ws[u].bits);
                }
                free(vec15);
                free(merged);
                fprintf(stderr, "ERROR: worker bitmap allocation failed\n");
                return 3;
            }
        }
        if (nt == 1) {
            pg10_worker_fn(&ws[0]);
        } else {
            pthread_t th[MAX_THREADS];
            int spawned = 0, cerr = 0;
            for (int t = 0; t < nt; t++) {
                int rc = pthread_create(&th[t], NULL, pg10_worker_fn, &ws[t]);
                if (rc != 0) {
                    cerr = rc;
                    break;
                }
                spawned++;
            }
            if (cerr != 0) {
                for (int t = 0; t < spawned; t++) {
                    (void)pthread_join(th[t], NULL);
                }
                for (int t = 0; t < nt; t++) {
                    free(ws[t].bits);
                }
                free(vec15);
                free(merged);
                fprintf(stderr, "ERROR: pthread_create failed (rc=%d: %s)\n", cerr, strerror(cerr));
                return 3;
            }
            for (int t = 0; t < spawned; t++) {
                int jrc = pthread_join(th[t], NULL);
                if (jrc != 0) {
                    for (int u = 0; u < nt; u++) {
                        free(ws[u].bits);
                    }
                    free(vec15);
                    free(merged);
                    fprintf(stderr, "ERROR: pthread_join failed (rc=%d: %s)\n", jrc, strerror(jrc));
                    return 3;
                }
            }
        }
        for (int t = 0; t < nt; t++) {
            for (size_t b = 0; b < bmp_bytes; b++) {
                merged[b] |= ws[t].bits[b];
            }
            free(ws[t].bits);
        }
    }

    /* Count uncovered projective points and uncovered lines */
    uint32_t uncov_cap = 2048u;
    uint32_t *uncov_pts = (uint32_t *)malloc((size_t)uncov_cap * sizeof(uint32_t));
    if (!uncov_pts) {
        free(vec15);
        free(merged);
        return 3;
    }
    uint64_t missing_points = 0u;
    uint32_t stored = 0u;
    for (uint32_t v = 1u; v < vec_space; v++) {
        if (!get_bit(merged, v)) {
            uint32_t v2 = scale_gf4_vec(v, 2u, ctx.s4);
            uint32_t v3 = scale_gf4_vec(v, 3u, ctx.s4);
            if (v < v2 && v < v3) {
                missing_points++;
                if (stored < uncov_cap) {
                    uncov_pts[stored++] = v;
                }
            }
        }
    }
    if (missing_points > (uint64_t)uncov_cap) {
        fprintf(stderr,
                "ERROR: uncovered point count %" PRIu64 " exceeds exact line-counting capacity %" PRIu32 "\n",
                missing_points, uncov_cap);
        free(uncov_pts);
        free(vec15);
        free(merged);
        return 2;
    }
    uint64_t pair_hits = 0u;
    for (uint32_t i = 0u; i < stored; i++) {
        for (uint32_t j = i + 1u; j < stored; j++) {
            uint32_t pts5[5], v15[15];
            build_line_vecs(uncov_pts[i], uncov_pts[j], ctx.s4, pts5, v15);
            int all_uncov = 1;
            for (int p = 0; p < 5; p++) {
                if (get_bit(merged, pts5[p])) {
                    all_uncov = 0;
                    break;
                }
            }
            if (all_uncov) {
                pair_hits++;
            }
        }
    }
    uint64_t missing_lines = pair_hits / UINT64_C(10);
    int complete = (missing_lines == 0u) ? 1 : 0;
    uint64_t elapsed_us = monotonic_us() - t0;

    printf("{\"mode\":\"pg_line_complete\",\"s4\":%d,\"n\":%d,\"projective_points\":%" PRIu64
           ",\"missing_points\":%" PRIu64 ",\"missing_lines\":%" PRIu64
           ",\"complete_for_line_extension\":%s,\"elapsed_us\":%" PRIu64 "}\n",
           ctx.s4, ctx.n, proj_pts, missing_points, missing_lines,
           complete ? "true" : "false", elapsed_us);

    free(uncov_pts);
    free(vec15);
    free(merged);
    return finish_stdout();
}

int main(int argc, char **argv) {
    init_f16_tables();
    const char *path = NULL;
    int gf4_mode = 0;
    int pg_complete = 0;
    int find_witness = 0;
    int max_w = 0;
    int has_max_w = 0;
    int nthreads = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf4") == 0) {
            gf4_mode = 1;
        } else if (strcmp(argv[i], "--pg-line-complete") == 0) {
            pg_complete = 1;
        } else if (strcmp(argv[i], "--find-witness") == 0) {
            find_witness = 1;
        } else if (strcmp(argv[i], "--max-w") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ERROR: --max-w requires an integer argument\n");
                return 1;
            }
            uint64_t mw_u = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_W, &mw_u)) {
                fprintf(stderr, "ERROR: invalid --max-w value (must be 1..%d)\n", MAX_W);
                return 1;
            }
            max_w = (int)mw_u;
            has_max_w = 1;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ERROR: --threads requires an integer argument\n");
                return 1;
            }
            uint64_t t_u = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_THREADS, &t_u)) {
                fprintf(stderr, "ERROR: invalid --threads value (must be 1..%d)\n", MAX_THREADS);
                return 1;
            }
            nthreads = (int)t_u;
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
    if (path == NULL) {
        fprintf(stderr, "Usage: %s [--gf4] [--pg-line-complete | --max-w W [--find-witness]] [--threads T] <matrix_file>\n", argv[0]);
        return 1;
    }
    if (pg_complete) {
        if (!gf4_mode) {
            fprintf(stderr, "ERROR: --pg-line-complete requires --gf4\n");
            return 1;
        }
        return run_pg_line_complete(path, nthreads);
    }
    if (!has_max_w) {
        fprintf(stderr, "ERROR: --max-w is required unless --pg-line-complete is set\n");
        return 1;
    }
    if (gf4_mode) {
        return run_gf4_direct(path, max_w, nthreads, find_witness);
    }
    return run_f16_direct(path, max_w, nthreads, find_witness);
}
