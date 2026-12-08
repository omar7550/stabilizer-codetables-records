/*
 * Independent Direct Syndrome MITM, Witness Finder & PG(5,9) Projective Completeness Scanner
 * for Ternary (q=3, GF(9) / GF(3)-additive) Stabilizer Codes — Phase 2 (Engine 2).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 * Zero MacWilliams: verifies weight-bounded centralizer elements directly against H.
 *
 * Modes:
 *   1) f9 (default): Direct Hermitian syndrome MITM + RREF membership + logical witness finder.
 *   2) gf3 (--gf3): Direct GF(3)-symplectic syndrome MITM + RREF membership + logical witness finder.
 *   3) pg5-complete (--pg5-complete): Exact projective bitmap scan of PG(5, 9)
 *      (|PG(5,9)| = (9^6 - 1)/8 = 66,430, <=3-column spans), certifying exact uncovered
 *      projective point count for r=6 Hermitian matrices.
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
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_N 128
#define MAX_R 10
#define MAX_S3 20
#define MAX_W 6
#define MAX_THREADS 4
#define MAX_HT_CAP (UINT64_C(1) << 22u) /* 4,194,304 max MITM table entries */
#define PG5_9_SIZE 66430
#define MAX_UNCOVERED_LIST 2048

_Static_assert((UINT64_C(531441) - UINT64_C(1)) / UINT64_C(8) == UINT64_C(66430),
               "PG(5,9) projective cardinality must be 66430");

static uint8_t f9_add_tbl[9][9];
static uint8_t f9_sub_tbl[9][9];
static uint8_t f9_mul_tbl[9][9];
static uint8_t f9_inv_tbl[9];
static uint8_t f9_conj_tbl[9];

static const int PG5_OFF[6] = {7381, 820, 91, 10, 1, 0};

/* 8 nonzero GF(3) Pauli symbols (x, z) encoded as x + 3*z in 1..8.
   4 projective leading reps (first nonzero in (x, z) is 1): (1,0)=1, (0,1)=3, (1,1)=4, (1,2)=7. */
static const uint8_t GF3_PROJ4[4] = {1u, 3u, 4u, 7u};

static void init_f9_tables(void) {
    for (int u = 0; u < 9; u++) {
        int ua = u % 3;
        int ub = u / 3;
        f9_conj_tbl[u] = (uint8_t)(ua + 3 * ((3 - ub) % 3));
        for (int v = 0; v < 9; v++) {
            int va = v % 3;
            int vb = v / 3;
            int add_a = (ua + va) % 3;
            int add_b = (ub + vb) % 3;
            int sub_a = (ua - va + 3) % 3;
            int sub_b = (ub - vb + 3) % 3;
            int mul_a = (ua * va - ub * vb) % 3;
            int mul_b = (ua * vb + ub * va) % 3;
            if (mul_a < 0) mul_a += 3;
            if (mul_b < 0) mul_b += 3;
            f9_add_tbl[u][v] = (uint8_t)(add_a + 3 * add_b);
            f9_sub_tbl[u][v] = (uint8_t)(sub_a + 3 * sub_b);
            f9_mul_tbl[u][v] = (uint8_t)(mul_a + 3 * mul_b);
        }
    }
    f9_inv_tbl[0] = 0u;
    for (int u = 1; u < 9; u++) {
        uint8_t inv = 0u;
        for (int v = 1; v < 9; v++) {
            if (f9_mul_tbl[u][v] == 1u) {
                inv = (uint8_t)v;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(9) inverse failed\n");
            exit(3);
        }
        f9_inv_tbl[u] = inv;
    }
}

/* Strict ASCII token reader */
typedef struct {
    FILE *fp;
    bool eof;
} TokenReader;

static int read_uint_token(TokenReader *tr, uint32_t *out, uint32_t max_val) {
    int c;
    for (;;) {
        c = fgetc(tr->fp);
        if (c == EOF) {
            if (ferror(tr->fp)) {
                fprintf(stderr, "ERROR: stream read error\n");
                return -1;
            }
            tr->eof = true;
            return 0;
        }
        if (c == '\r' || c == '\0') {
            fprintf(stderr, "ERROR: disallowed control byte (CR or NUL)\n");
            return -1;
        }
        if (c == ' ' || c == '\t' || c == '\n') {
            continue;
        }
        break;
    }
    if (c < '0' || c > '9') {
        fprintf(stderr, "ERROR: expected decimal digit, got byte 0x%02x\n", (unsigned)c);
        return -1;
    }
    uint64_t acc = (uint64_t)(c - '0');
    for (;;) {
        c = fgetc(tr->fp);
        if (c == EOF) {
            if (ferror(tr->fp)) {
                fprintf(stderr, "ERROR: stream read error\n");
                return -1;
            }
            tr->eof = true;
            break;
        }
        if (c == '\r' || c == '\0') {
            fprintf(stderr, "ERROR: disallowed control byte (CR or NUL)\n");
            return -1;
        }
        if (c == ' ' || c == '\t' || c == '\n') {
            break;
        }
        if (c < '0' || c > '9') {
            fprintf(stderr, "ERROR: invalid character 0x%02x in decimal token\n", (unsigned)c);
            return -1;
        }
        acc = acc * UINT64_C(10) + (uint64_t)(c - '0');
        if (acc > (uint64_t)max_val) {
            fprintf(stderr, "ERROR: decimal token exceeds bound %" PRIu32 "\n", max_val);
            return -1;
        }
    }
    if (acc > (uint64_t)max_val) {
        fprintf(stderr, "ERROR: decimal token exceeds bound %" PRIu32 "\n", max_val);
        return -1;
    }
    *out = (uint32_t)acc;
    return 1;
}

static int verify_no_trailing_tokens(TokenReader *tr) {
    if (tr->eof) return 0;
    for (;;) {
        int c = fgetc(tr->fp);
        if (c == EOF) {
            if (ferror(tr->fp)) {
                fprintf(stderr, "ERROR: stream read error\n");
                return -1;
            }
            return 0;
        }
        if (c == '\r' || c == '\0') {
            fprintf(stderr, "ERROR: disallowed trailing control byte (CR or NUL)\n");
            return -1;
        }
        if (c == ' ' || c == '\t' || c == '\n') continue;
        fprintf(stderr, "ERROR: unexpected trailing token byte 0x%02x\n", (unsigned)c);
        return -1;
    }
}

static int parse_cli_uint(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out) {
    if (s == NULL || *s == '\0') return -1;
    uint64_t acc = 0u;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
        acc = acc * UINT64_C(10) + (uint64_t)(*p - '0');
        if (acc > (uint64_t)max_v) return -1;
    }
    if (acc < (uint64_t)min_v || acc > (uint64_t)max_v) return -1;
    *out = (uint32_t)acc;
    return 0;
}

/* Verification & RREF for GF(9) */
typedef struct {
    int r, n;
    uint8_t rref[MAX_R][MAX_N];
    int piv_col[MAX_R];
    uint8_t col_syn[MAX_N][9][MAX_R]; /* col_syn[j][v][i] = G[i][j] * conj(v) */
} F9Ctx;

static int init_verify_f9(F9Ctx *ctx, uint8_t mat[MAX_R][MAX_N], int r, int n) {
    if (2 * r > n) {
        fprintf(stderr, "ERROR: 2*r=%d > n=%d violates stabilizer bound\n", 2 * r, n);
        return 2;
    }
    for (int i = 0; i < r; i++) {
        for (int j = i; j < r; j++) {
            uint8_t acc = 0u;
            for (int c = 0; c < n; c++) {
                acc = f9_add_tbl[acc][f9_mul_tbl[mat[i][c]][f9_conj_tbl[mat[j][c]]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: non-Hermitian pair (%d, %d): inner=%u\n", i, j, (unsigned)acc);
                return 2;
            }
        }
    }
    ctx->r = r;
    ctx->n = n;
    for (int i = 0; i < r; i++) {
        memcpy(ctx->rref[i], mat[i], (size_t)n);
    }
    int rank = 0;
    for (int col = 0; col < n && rank < r; col++) {
        int piv = -1;
        for (int rr = rank; rr < r; rr++) {
            if (ctx->rref[rr][col] != 0u) { piv = rr; break; }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            for (int c = col; c < n; c++) {
                uint8_t tmp = ctx->rref[rank][c];
                ctx->rref[rank][c] = ctx->rref[piv][c];
                ctx->rref[piv][c] = tmp;
            }
        }
        uint8_t iv = f9_inv_tbl[ctx->rref[rank][col]];
        for (int c = col; c < n; c++) {
            ctx->rref[rank][c] = f9_mul_tbl[ctx->rref[rank][c]][iv];
        }
        for (int rr = 0; rr < r; rr++) {
            if (rr != rank && ctx->rref[rr][col] != 0u) {
                uint8_t factor = ctx->rref[rr][col];
                for (int c = col; c < n; c++) {
                    ctx->rref[rr][c] = f9_sub_tbl[ctx->rref[rr][c]][f9_mul_tbl[factor][ctx->rref[rank][c]]];
                }
            }
        }
        ctx->piv_col[rank] = col;
        rank++;
    }
    if (rank != r) {
        fprintf(stderr, "ERROR: GF(9) matrix rank-deficient (%d < %d)\n", rank, r);
        return 3;
    }
    for (int j = 0; j < n; j++) {
        for (int v = 0; v < 9; v++) {
            uint8_t cv = f9_conj_tbl[v];
            for (int i = 0; i < r; i++) {
                ctx->col_syn[j][v][i] = f9_mul_tbl[mat[i][j]][cv];
            }
        }
    }
    return 0;
}

static bool f9_in_rowspace(const F9Ctx *ctx, const uint8_t vec[MAX_N]) {
    uint8_t rem[MAX_N];
    memcpy(rem, vec, (size_t)ctx->n);
    for (int i = 0; i < ctx->r; i++) {
        int pc = ctx->piv_col[i];
        uint8_t c = rem[pc];
        if (c != 0u) {
            for (int j = pc; j < ctx->n; j++) {
                uint8_t rv = ctx->rref[i][j];
                if (rv != 0u) {
                    rem[j] = f9_sub_tbl[rem[j]][f9_mul_tbl[c][rv]];
                }
            }
        }
    }
    for (int j = 0; j < ctx->n; j++) {
        if (rem[j] != 0u) return false;
    }
    return true;
}

/* Verification & RREF for GF(3)-additive */
typedef struct {
    int s, n;
    uint8_t rref[MAX_S3][2 * MAX_N];
    int piv_col[MAX_S3];
    /* col_syn[j][sym][i] = (X[i][j]*z - Z[i][j]*x) mod 3 for sym = x + 3*z in 0..8 */
    uint8_t col_syn[MAX_N][9][MAX_S3];
} GF3Ctx;

static int init_verify_gf3(GF3Ctx *ctx, uint8_t X[MAX_S3][MAX_N], uint8_t Z[MAX_S3][MAX_N], int s, int n) {
    if (s > n) {
        fprintf(stderr, "ERROR: s=%d > n=%d violates symplectic bound\n", s, n);
        return 2;
    }
    for (int i = 0; i < s; i++) {
        for (int j = i + 1; j < s; j++) {
            int acc = 0;
            for (int c = 0; c < n; c++) {
                acc += (int)X[i][c] * (int)Z[j][c] - (int)Z[i][c] * (int)X[j][c];
            }
            acc %= 3;
            if (acc < 0) acc += 3;
            if (acc != 0) {
                fprintf(stderr, "ERROR: non-commuting GF(3) symplectic pair (%d, %d)\n", i, j);
                return 2;
            }
        }
    }
    ctx->s = s;
    ctx->n = n;
    for (int i = 0; i < s; i++) {
        memcpy(ctx->rref[i], X[i], (size_t)n);
        memcpy(ctx->rref[i] + n, Z[i], (size_t)n);
    }
    int rank = 0;
    for (int col = 0; col < 2 * n && rank < s; col++) {
        int piv = -1;
        for (int rr = rank; rr < s; rr++) {
            if (ctx->rref[rr][col] != 0u) { piv = rr; break; }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            for (int c = col; c < 2 * n; c++) {
                uint8_t tmp = ctx->rref[rank][c];
                ctx->rref[rank][c] = ctx->rref[piv][c];
                ctx->rref[piv][c] = tmp;
            }
        }
        if (ctx->rref[rank][col] == 2u) {
            for (int c = col; c < 2 * n; c++) {
                ctx->rref[rank][c] = (uint8_t)((ctx->rref[rank][c] * 2u) % 3u);
            }
        }
        for (int rr = 0; rr < s; rr++) {
            if (rr != rank && ctx->rref[rr][col] != 0u) {
                uint8_t factor = ctx->rref[rr][col];
                for (int c = col; c < 2 * n; c++) {
                    int val = (int)ctx->rref[rr][c] - (int)factor * (int)ctx->rref[rank][c];
                    val %= 3;
                    if (val < 0) val += 3;
                    ctx->rref[rr][c] = (uint8_t)val;
                }
            }
        }
        ctx->piv_col[rank] = col;
        rank++;
    }
    if (rank != s) {
        fprintf(stderr, "ERROR: GF(3) matrix rank-deficient (%d < %d)\n", rank, s);
        return 3;
    }
    for (int j = 0; j < n; j++) {
        for (int sym = 0; sym < 9; sym++) {
            int x = sym % 3;
            int z = sym / 3;
            for (int i = 0; i < s; i++) {
                int val = (int)X[i][j] * z - (int)Z[i][j] * x;
                val %= 3;
                if (val < 0) val += 3;
                ctx->col_syn[j][sym][i] = (uint8_t)val;
            }
        }
    }
    return 0;
}

static bool gf3_in_rowspace(const GF3Ctx *ctx, const uint8_t sym_vec[MAX_N]) {
    uint8_t rem[2 * MAX_N];
    for (int j = 0; j < ctx->n; j++) {
        rem[j] = (uint8_t)(sym_vec[j] % 3u);
        rem[ctx->n + j] = (uint8_t)(sym_vec[j] / 3u);
    }
    for (int i = 0; i < ctx->s; i++) {
        int pc = ctx->piv_col[i];
        uint8_t c = rem[pc];
        if (c != 0u) {
            for (int j = pc; j < 2 * ctx->n; j++) {
                uint8_t rv = ctx->rref[i][j];
                if (rv != 0u) {
                    int val = (int)rem[j] - (int)c * (int)rv;
                    val %= 3;
                    if (val < 0) val += 3;
                    rem[j] = (uint8_t)val;
                }
            }
        }
    }
    for (int j = 0; j < 2 * ctx->n; j++) {
        if (rem[j] != 0u) return false;
    }
    return true;
}

/* Pack normalized syndrome into uint64_t (0 if all-zero syndrome).
   Also returns leading coordinate index and value via out pointers. */
static inline uint64_t pack_norm_f9_syn(const uint8_t *syn, int r, int *lead_out, uint8_t *lead_val_out) {
    int lead = 0;
    while (lead < r && syn[lead] == 0u) lead++;
    if (lead == r) {
        *lead_out = -1;
        *lead_val_out = 0u;
        return UINT64_C(0);
    }
    uint8_t lv = syn[lead];
    uint8_t iv = f9_inv_tbl[lv];
    uint64_t key = UINT64_C(0);
    for (int i = 0; i < r; i++) {
        key = (key << 4u) | (uint64_t)f9_mul_tbl[syn[i]][iv];
    }
    *lead_out = lead;
    *lead_val_out = lv;
    return key;
}

static inline uint64_t pack_norm_gf3_syn(const uint8_t *syn, int s, int *lead_out, uint8_t *lead_val_out) {
    int lead = 0;
    while (lead < s && syn[lead] == 0u) lead++;
    if (lead == s) {
        *lead_out = -1;
        *lead_val_out = 0u;
        return UINT64_C(0);
    }
    uint8_t lv = syn[lead];
    uint64_t key = UINT64_C(0);
    if (lv == 1u) {
        for (int i = 0; i < s; i++) {
            key = (key << 2u) | (uint64_t)syn[i];
        }
    } else {
        for (int i = 0; i < s; i++) {
            uint8_t v = (syn[i] == 0u) ? 0u : (uint8_t)(3u - syn[i]);
            key = (key << 2u) | (uint64_t)v;
        }
    }
    *lead_out = lead;
    *lead_val_out = lv;
    return key;
}

/* Sorted-array / CSR bucket index for MITM right-half entries (weight 1..half_w) */
typedef struct {
    uint64_t key;        /* normalized syndrome key (0 if zero syndrome) */
    uint8_t w;           /* weight 1..3 */
    uint8_t lead_val;    /* original value at leading syndrome coord (0 if key==0) */
    uint8_t pos[3];      /* sorted coordinates pos[0] < pos[1] < pos[2] */
    uint8_t val[3];      /* GF(9) value in 1..8, or GF(3) Pauli sym in 1..8 */
} RightEntry;

static int cmp_right_entry(const void *pa, const void *pb) {
    const RightEntry *a = (const RightEntry *)pa;
    const RightEntry *b = (const RightEntry *)pb;
    if (a->key < b->key) return -1;
    if (a->key > b->key) return 1;
    if (a->pos[0] < b->pos[0]) return -1;
    if (a->pos[0] > b->pos[0]) return 1;
    if (a->w < b->w) return -1;
    if (a->w > b->w) return 1;
    return 0;
}

/* Safe upper bound on right-half MITM entries for weight 1..half_w */
static uint64_t estimate_right_entries(int n, int half_w, bool mode_gf3) {
    uint64_t total = 0u;
    uint64_t mult_lead = mode_gf3 ? UINT64_C(4) : UINT64_C(1);
    uint64_t mult_rest = UINT64_C(8);
    uint64_t comb = 1u;
    for (int w = 1; w <= half_w; w++) {
        if (w > n) break;
        comb = (comb * (uint64_t)(n - w + 1)) / (uint64_t)w;
        uint64_t pw = mult_lead;
        for (int k = 1; k < w; k++) {
            if (pw > MAX_HT_CAP) return MAX_HT_CAP + UINT64_C(1);
            pw *= mult_rest;
        }
        if (comb > MAX_HT_CAP / pw + UINT64_C(1)) return MAX_HT_CAP + UINT64_C(1);
        total += comb * pw;
        if (total > MAX_HT_CAP) return MAX_HT_CAP + UINT64_C(1);
    }
    return total;
}

typedef struct {
    RightEntry *entries;
    uint64_t count;
    /* Open-addressed hash index mapping key -> (start, end) in sorted `entries` */
    uint64_t *ht_keys;
    uint64_t *ht_start;
    uint64_t *ht_end;
    uint64_t ht_mask;
    uint64_t zero_start;
    uint64_t zero_end;
} RightTable;

static inline uint64_t mix64(uint64_t k) {
    k ^= k >> 33u;
    k *= UINT64_C(0xff51afd7ed558ccd);
    k ^= k >> 33u;
    k *= UINT64_C(0xc4ceb9fe1a85ec53);
    k ^= k >> 33u;
    return k;
}

static int build_right_index(RightTable *rt) {
    qsort(rt->entries, (size_t)rt->count, sizeof(RightEntry), cmp_right_entry);
    uint64_t unique_nz = 0u;
    rt->zero_start = 0u;
    rt->zero_end = 0u;
    uint64_t i = 0u;
    while (i < rt->count && rt->entries[i].key == UINT64_C(0)) {
        i++;
    }
    rt->zero_end = i;
    while (i < rt->count) {
        uint64_t k = rt->entries[i].key;
        unique_nz++;
        while (i < rt->count && rt->entries[i].key == k) i++;
    }
    uint64_t cap = UINT64_C(1024);
    while (cap < unique_nz * UINT64_C(2) + UINT64_C(16)) {
        cap <<= 1u;
    }
    rt->ht_keys = (uint64_t *)calloc((size_t)cap, sizeof(uint64_t));
    rt->ht_start = (uint64_t *)malloc((size_t)cap * sizeof(uint64_t));
    rt->ht_end = (uint64_t *)malloc((size_t)cap * sizeof(uint64_t));
    if (rt->ht_keys == NULL || rt->ht_start == NULL || rt->ht_end == NULL) {
        return -1;
    }
    rt->ht_mask = cap - UINT64_C(1);
    i = rt->zero_end;
    while (i < rt->count) {
        uint64_t start = i;
        uint64_t k = rt->entries[i].key;
        while (i < rt->count && rt->entries[i].key == k) i++;
        uint64_t h = mix64(k) & rt->ht_mask;
        while (rt->ht_keys[h] != UINT64_C(0)) {
            h = (h + UINT64_C(1)) & rt->ht_mask;
        }
        rt->ht_keys[h] = k;
        rt->ht_start[h] = start;
        rt->ht_end[h] = i;
    }
    return 0;
}

static inline bool lookup_right_table(const RightTable *rt, uint64_t key, uint64_t *s_out, uint64_t *e_out) {
    if (key == UINT64_C(0)) {
        *s_out = rt->zero_start;
        *e_out = rt->zero_end;
        return rt->zero_start < rt->zero_end;
    }
    uint64_t h = mix64(key) & rt->ht_mask;
    while (rt->ht_keys[h] != UINT64_C(0)) {
        if (rt->ht_keys[h] == key) {
            *s_out = rt->ht_start[h];
            *e_out = rt->ht_end[h];
            return true;
        }
        h = (h + UINT64_C(1)) & rt->ht_mask;
    }
    return false;
}

static void free_right_table(RightTable *rt) {
    free(rt->entries);
    free(rt->ht_keys);
    free(rt->ht_start);
    free(rt->ht_end);
    memset(rt, 0, sizeof(*rt));
}

/* Populate RightTable for weights 1..half_w (half_w in 1..3) */
static int populate_right_table(RightTable *rt, bool mode_gf3, const F9Ctx *f9, const GF3Ctx *gf3, int n, int half_w) {
    uint64_t est = estimate_right_entries(n, half_w, mode_gf3);
    if (est > MAX_HT_CAP) {
        fprintf(stderr, "ERROR: MITM table size %" PRIu64 " exceeds safe capacity bound %" PRIu64 "\n",
                est, (uint64_t)MAX_HT_CAP);
        return 2;
    }
    rt->entries = (RightEntry *)malloc((size_t)(est > 0u ? est : 1u) * sizeof(RightEntry));
    if (rt->entries == NULL) {
        fprintf(stderr, "ERROR: allocation failed for MITM table\n");
        return 3;
    }
    rt->count = 0u;

    int rows = mode_gf3 ? gf3->s : f9->r;
    uint8_t syn1[MAX_S3], syn2[MAX_S3], syn3[MAX_S3];

    int lead_cnt = mode_gf3 ? 4 : 1;
    for (int i0 = 0; i0 < n; i0++) {
        for (int li = 0; li < lead_cnt; li++) {
            uint8_t v0 = mode_gf3 ? GF3_PROJ4[li] : 1u;
            const uint8_t *s0 = mode_gf3 ? gf3->col_syn[i0][v0] : f9->col_syn[i0][v0];
            memcpy(syn1, s0, (size_t)rows);
            int lidx;
            uint8_t lval;
            uint64_t k1 = mode_gf3 ? pack_norm_gf3_syn(syn1, rows, &lidx, &lval)
                                   : pack_norm_f9_syn(syn1, rows, &lidx, &lval);
            RightEntry *e = &rt->entries[rt->count++];
            e->key = k1;
            e->w = 1u;
            e->lead_val = lval;
            e->pos[0] = (uint8_t)i0; e->pos[1] = 0u; e->pos[2] = 0u;
            e->val[0] = v0; e->val[1] = 0u; e->val[2] = 0u;

            if (half_w < 2) continue;
            for (int i1 = i0 + 1; i1 < n; i1++) {
                for (uint8_t v1 = 1u; v1 <= 8u; v1++) {
                    const uint8_t *s1 = mode_gf3 ? gf3->col_syn[i1][v1] : f9->col_syn[i1][v1];
                    if (!mode_gf3) {
                        for (int t = 0; t < rows; t++) syn2[t] = f9_add_tbl[syn1[t]][s1[t]];
                    } else {
                        for (int t = 0; t < rows; t++) {
                            uint8_t sm = (uint8_t)(syn1[t] + s1[t]);
                            syn2[t] = (sm >= 3u) ? (uint8_t)(sm - 3u) : sm;
                        }
                    }
                    uint64_t k2 = mode_gf3 ? pack_norm_gf3_syn(syn2, rows, &lidx, &lval)
                                           : pack_norm_f9_syn(syn2, rows, &lidx, &lval);
                    RightEntry *e2 = &rt->entries[rt->count++];
                    e2->key = k2;
                    e2->w = 2u;
                    e2->lead_val = lval;
                    e2->pos[0] = (uint8_t)i0; e2->pos[1] = (uint8_t)i1; e2->pos[2] = 0u;
                    e2->val[0] = v0; e2->val[1] = v1; e2->val[2] = 0u;

                    if (half_w < 3) continue;
                    for (int i2 = i1 + 1; i2 < n; i2++) {
                        for (uint8_t v2 = 1u; v2 <= 8u; v2++) {
                            const uint8_t *s2 = mode_gf3 ? gf3->col_syn[i2][v2] : f9->col_syn[i2][v2];
                            if (!mode_gf3) {
                                for (int t = 0; t < rows; t++) syn3[t] = f9_add_tbl[syn2[t]][s2[t]];
                            } else {
                                for (int t = 0; t < rows; t++) {
                                    uint8_t sm = (uint8_t)(syn2[t] + s2[t]);
                                    syn3[t] = (sm >= 3u) ? (uint8_t)(sm - 3u) : sm;
                                }
                            }
                            uint64_t k3 = mode_gf3 ? pack_norm_gf3_syn(syn3, rows, &lidx, &lval)
                                                   : pack_norm_f9_syn(syn3, rows, &lidx, &lval);
                            RightEntry *e3 = &rt->entries[rt->count++];
                            e3->key = k3;
                            e3->w = 3u;
                            e3->lead_val = lval;
                            e3->pos[0] = (uint8_t)i0; e3->pos[1] = (uint8_t)i1; e3->pos[2] = (uint8_t)i2;
                            e3->val[0] = v0; e3->val[1] = v1; e3->val[2] = v2;
                        }
                    }
                }
            }
        }
    }
    if (build_right_index(rt) != 0) {
        free_right_table(rt);
        fprintf(stderr, "ERROR: allocation failed for MITM hash index\n");
        return 3;
    }
    return 0;
}

/* Scale a GF(3) Pauli symbol sym = x + 3*z by scalar in {1, 2} mod 3 */
static inline uint8_t gf3_scale_sym(uint8_t sym, uint8_t scalar) {
    if (scalar == 1u) return sym;
    uint8_t x = sym % 3u;
    uint8_t z = sym / 3u;
    uint8_t nx = (x == 0u) ? 0u : (uint8_t)(3u - x);
    uint8_t nz = (z == 0u) ? 0u : (uint8_t)(3u - z);
    return (uint8_t)(nx + 3u * nz);
}

/* MITM parallel worker context for exact nontrivial counts N_1..N_{max_w} */
typedef struct {
    bool mode_gf3;
    const F9Ctx *f9;
    const GF3Ctx *gf3;
    const RightTable *rt;
    int n;
    int rows;
    int max_w;
    int half_w;
    int num_threads;
} MitmCtx;

typedef struct {
    const MitmCtx *ctx;
    int tid;
    uint64_t nontrivial_proj[MAX_W + 1];
} MitmThreadArg;

static void process_left_vec(
    const MitmCtx *ctx,
    int la,
    const uint8_t lpos[4],
    const uint8_t lval[4],
    const uint8_t lsyn[MAX_S3],
    uint64_t counts[MAX_W + 1]
) {
    int last_pos = (int)lpos[la - 1];
    int lidx;
    uint8_t lv;
    uint64_t key = ctx->mode_gf3 ? pack_norm_gf3_syn(lsyn, ctx->rows, &lidx, &lv)
                                 : pack_norm_f9_syn(lsyn, ctx->rows, &lidx, &lv);

    uint8_t full[MAX_N];
    /* 1) Check standalone left vector (weight la <= half_w) if key == 0 */
    if (key == UINT64_C(0) && la <= ctx->half_w) {
        memset(full, 0, (size_t)ctx->n);
        for (int t = 0; t < la; t++) full[lpos[t]] = lval[t];
        bool in_s = ctx->mode_gf3 ? gf3_in_rowspace(ctx->gf3, full)
                                  : f9_in_rowspace(ctx->f9, full);
        if (!in_s) {
            counts[la]++;
        }
    }

    /* 2) Match with right-half entries B having pos[0] > last_pos and la + B.w <= max_w,
          ONLY when B.w == half_w?
          WAIT: For canonical unique split of EVERY weight w in (half_w+1)..max_w:
          - If w <= half_w: handled by standalone left vector above (when la == w, rb == 0)!
          - If w > half_w: uniquely split into la = w - half_w (>= 1) and rb = half_w!
          Check! For la >= 1 and rb == half_w, w = la + half_w runs over (half_w + 1)..max_w,
          and EVERY support j_0 < ... < j_{w-1} has a UNIQUE split into its first (w - half_w) coords
          and its last half_w coords! Zero double counting, zero missed supports! */
    if (la + ctx->half_w > ctx->max_w) {
        return;
    }
    uint64_t start, end;
    if (!lookup_right_table(ctx->rt, key, &start, &end)) {
        return;
    }
    for (uint64_t idx = start; idx < end; idx++) {
        const RightEntry *re = &ctx->rt->entries[idx];
        if ((int)re->w != ctx->half_w) continue;
        if ((int)re->pos[0] <= last_pos) continue;

        int w_tot = la + (int)re->w;
        if (key != UINT64_C(0)) {
            /* Unique scalar s such that lsyn + s * rsyn == 0:
               In f9: lv + conj(s) * re->lead_val == 0  =>  conj(s) = -lv * inv(re->lead_val)  =>  s = conj(-lv * inv(re->lead_val))!
               WAIT A SECOND!! CHECK THAT CONJUGATE CAREFULLY!!
               In f9: col_syn[j][v] = G[i][j] * conj(v), so syn(s * B) = conj(s) * syn(B)!
               So syn(A) + syn(s * B) = lsyn + conj(s) * rsyn == 0  <=>  conj(s) = -lv * inv(re->lead_val)
               <=> s = f9_conj_tbl[f9_sub_tbl[0][f9_mul_tbl[lv][f9_inv_tbl[re->lead_val]]]]!
               In gf3: syn(s * B) = s * syn(B), so lv + s * re->lead_val == 0 mod 3 => s = (3 - (lv * re->lead_val) % 3) % 3! */
            uint8_t s;
            if (!ctx->mode_gf3) {
                uint8_t neg_ratio = f9_sub_tbl[0u][f9_mul_tbl[lv][f9_inv_tbl[re->lead_val]]];
                s = f9_conj_tbl[neg_ratio];
            } else {
                uint8_t prod = (uint8_t)((lv * re->lead_val) % 3u);
                s = (prod == 1u) ? 2u : 1u;
            }
            memset(full, 0, (size_t)ctx->n);
            for (int t = 0; t < la; t++) full[lpos[t]] = lval[t];
            for (int t = 0; t < (int)re->w; t++) {
                full[re->pos[t]] = ctx->mode_gf3 ? gf3_scale_sym(re->val[t], s)
                                                 : f9_mul_tbl[re->val[t]][s];
            }
            bool in_s = ctx->mode_gf3 ? gf3_in_rowspace(ctx->gf3, full)
                                      : f9_in_rowspace(ctx->f9, full);
            if (!in_s) {
                counts[w_tot]++;
            }
        } else {
            /* Both A and B have zero syndrome: ALL nonzero scalars s give zero syndrome */
            uint8_t max_s = ctx->mode_gf3 ? 2u : 8u;
            for (uint8_t s = 1u; s <= max_s; s++) {
                memset(full, 0, (size_t)ctx->n);
                for (int t = 0; t < la; t++) full[lpos[t]] = lval[t];
                for (int t = 0; t < (int)re->w; t++) {
                    full[re->pos[t]] = ctx->mode_gf3 ? gf3_scale_sym(re->val[t], s)
                                                     : f9_mul_tbl[re->val[t]][s];
                }
                bool in_s = ctx->mode_gf3 ? gf3_in_rowspace(ctx->gf3, full)
                                          : f9_in_rowspace(ctx->f9, full);
                if (!in_s) {
                    counts[w_tot]++;
                }
            }
        }
    }
}

static void mitm_dfs_left(
    const MitmCtx *ctx,
    int depth,
    int max_la,
    int next_pos,
    uint8_t lpos[4],
    uint8_t lval[4],
    const uint8_t cur_syn[MAX_S3],
    uint64_t counts[MAX_W + 1]
) {
    process_left_vec(ctx, depth, lpos, lval, cur_syn, counts);
    if (depth == max_la) return;

    uint8_t nsyn[MAX_S3];
    for (int p = next_pos; p < ctx->n; p++) {
        lpos[depth] = (uint8_t)p;
        for (uint8_t v = 1u; v <= 8u; v++) {
            lval[depth] = v;
            const uint8_t *sc = ctx->mode_gf3 ? ctx->gf3->col_syn[p][v]
                                              : ctx->f9->col_syn[p][v];
            if (!ctx->mode_gf3) {
                for (int t = 0; t < ctx->rows; t++) nsyn[t] = f9_add_tbl[cur_syn[t]][sc[t]];
            } else {
                for (int t = 0; t < ctx->rows; t++) {
                    uint8_t sm = (uint8_t)(cur_syn[t] + sc[t]);
                    nsyn[t] = (sm >= 3u) ? (uint8_t)(sm - 3u) : sm;
                }
            }
            mitm_dfs_left(ctx, depth + 1, max_la, p + 1, lpos, lval, nsyn, counts);
        }
    }
}

static void *mitm_worker(void *arg) {
    MitmThreadArg *ta = (MitmThreadArg *)arg;
    const MitmCtx *ctx = ta->ctx;
    memset(ta->nontrivial_proj, 0, sizeof(ta->nontrivial_proj));

    /* Max left weight needed is max(half_w, max_w - half_w) <= 3 */
    int max_la = ctx->max_w - ctx->half_w;
    if (ctx->half_w > max_la) max_la = ctx->half_w;
    if (max_la > ctx->n) max_la = ctx->n;

    int lead_cnt = ctx->mode_gf3 ? 4 : 1;
    uint8_t lpos[4] = {0u, 0u, 0u, 0u};
    uint8_t lval[4] = {0u, 0u, 0u, 0u};
    uint8_t syn0[MAX_S3];

    for (int i0 = ta->tid; i0 < ctx->n; i0 += ctx->num_threads) {
        lpos[0] = (uint8_t)i0;
        for (int li = 0; li < lead_cnt; li++) {
            uint8_t v0 = ctx->mode_gf3 ? GF3_PROJ4[li] : 1u;
            lval[0] = v0;
            const uint8_t *s0 = ctx->mode_gf3 ? ctx->gf3->col_syn[i0][v0]
                                              : ctx->f9->col_syn[i0][v0];
            memcpy(syn0, s0, (size_t)ctx->rows);
            mitm_dfs_left(ctx, 1, max_la, i0 + 1, lpos, lval, syn0, ta->nontrivial_proj);
        }
    }
    return NULL;
}

/* Schedule- and thread-count-independent multi-threaded witness finder at exact weight wit_w = max_w + 1
   using an atomic minimum outer-index watermark `wit_best_j0` initialized to INT_MAX. */
typedef struct {
    bool found;
    int wit_w;
    int found_j0;
    uint8_t vec[MAX_N];
} WitnessResult;

typedef struct {
    const MitmCtx *ctx;
    int wit_w;
    int target_la;
    int target_rb;
    int max_i0;
    int num_threads;
    _Atomic int best_j0;
} WitnessShared;

typedef struct {
    WitnessShared *shared;
    int tid;
    WitnessResult res;
} WitnessThreadArg;

static bool search_witness_dfs(
    const MitmCtx *ctx,
    const _Atomic int *best_j0_ptr,
    int root_i0,
    int depth,
    int target_la,
    int target_rb,
    int next_pos,
    uint8_t lpos[4],
    uint8_t lval[4],
    const uint8_t cur_syn[MAX_S3],
    WitnessResult *out
) {
    if (atomic_load_explicit(best_j0_ptr, memory_order_relaxed) <= root_i0) {
        return false;
    }
    if (depth == target_la) {
        int last_pos = (int)lpos[depth - 1];
        int lidx;
        uint8_t lv;
        uint64_t key = ctx->mode_gf3 ? pack_norm_gf3_syn(cur_syn, ctx->rows, &lidx, &lv)
                                     : pack_norm_f9_syn(cur_syn, ctx->rows, &lidx, &lv);
        if (target_rb == 0) {
            if (key != UINT64_C(0)) return false;
            memset(out->vec, 0, (size_t)ctx->n);
            for (int t = 0; t < depth; t++) out->vec[lpos[t]] = lval[t];
            bool in_s = ctx->mode_gf3 ? gf3_in_rowspace(ctx->gf3, out->vec)
                                      : f9_in_rowspace(ctx->f9, out->vec);
            if (!in_s) {
                out->found = true;
                out->wit_w = depth;
                out->found_j0 = root_i0;
                return true;
            }
            return false;
        }
        uint64_t start, end;
        if (!lookup_right_table(ctx->rt, key, &start, &end)) {
            return false;
        }
        for (uint64_t idx = start; idx < end; idx++) {
            const RightEntry *re = &ctx->rt->entries[idx];
            if ((int)re->w != target_rb) continue;
            if ((int)re->pos[0] <= last_pos) continue;

            if (key != UINT64_C(0)) {
                uint8_t s;
                if (!ctx->mode_gf3) {
                    uint8_t neg_ratio = f9_sub_tbl[0u][f9_mul_tbl[lv][f9_inv_tbl[re->lead_val]]];
                    s = f9_conj_tbl[neg_ratio];
                } else {
                    uint8_t prod = (uint8_t)((lv * re->lead_val) % 3u);
                    s = (prod == 1u) ? 2u : 1u;
                }
                memset(out->vec, 0, (size_t)ctx->n);
                for (int t = 0; t < depth; t++) out->vec[lpos[t]] = lval[t];
                for (int t = 0; t < (int)re->w; t++) {
                    out->vec[re->pos[t]] = ctx->mode_gf3 ? gf3_scale_sym(re->val[t], s)
                                                         : f9_mul_tbl[re->val[t]][s];
                }
                bool in_s = ctx->mode_gf3 ? gf3_in_rowspace(ctx->gf3, out->vec)
                                          : f9_in_rowspace(ctx->f9, out->vec);
                if (!in_s) {
                    out->found = true;
                    out->wit_w = depth + target_rb;
                    out->found_j0 = root_i0;
                    return true;
                }
            } else {
                uint8_t max_s = ctx->mode_gf3 ? 2u : 8u;
                for (uint8_t s = 1u; s <= max_s; s++) {
                    memset(out->vec, 0, (size_t)ctx->n);
                    for (int t = 0; t < depth; t++) out->vec[lpos[t]] = lval[t];
                    for (int t = 0; t < (int)re->w; t++) {
                        out->vec[re->pos[t]] = ctx->mode_gf3 ? gf3_scale_sym(re->val[t], s)
                                                             : f9_mul_tbl[re->val[t]][s];
                    }
                    bool in_s = ctx->mode_gf3 ? gf3_in_rowspace(ctx->gf3, out->vec)
                                              : f9_in_rowspace(ctx->f9, out->vec);
                    if (!in_s) {
                        out->found = true;
                        out->wit_w = depth + target_rb;
                        out->found_j0 = root_i0;
                        return true;
                    }
                }
            }
        }
        return false;
    }

    int rem_after = (target_la - depth - 1) + target_rb;
    int max_p = ctx->n - rem_after;
    uint8_t nsyn[MAX_S3];
    for (int p = next_pos; p < max_p; p++) {
        if (atomic_load_explicit(best_j0_ptr, memory_order_relaxed) <= root_i0) {
            return false;
        }
        lpos[depth] = (uint8_t)p;
        for (uint8_t v = 1u; v <= 8u; v++) {
            lval[depth] = v;
            const uint8_t *sc = ctx->mode_gf3 ? ctx->gf3->col_syn[p][v]
                                              : ctx->f9->col_syn[p][v];
            if (!ctx->mode_gf3) {
                for (int t = 0; t < ctx->rows; t++) nsyn[t] = f9_add_tbl[cur_syn[t]][sc[t]];
            } else {
                for (int t = 0; t < ctx->rows; t++) {
                    uint8_t sm = (uint8_t)(cur_syn[t] + sc[t]);
                    nsyn[t] = (sm >= 3u) ? (uint8_t)(sm - 3u) : sm;
                }
            }
            if (search_witness_dfs(ctx, best_j0_ptr, root_i0, depth + 1, target_la, target_rb, p + 1, lpos, lval, nsyn, out)) {
                return true;
            }
        }
    }
    return false;
}

static void *witness_worker(void *arg) {
    WitnessThreadArg *ta = (WitnessThreadArg *)arg;
    WitnessShared *sh = ta->shared;
    const MitmCtx *ctx = sh->ctx;
    memset(&ta->res, 0, sizeof(ta->res));
    ta->res.found_j0 = INT_MAX;

    int lead_cnt = ctx->mode_gf3 ? 4 : 1;
    uint8_t lpos[4] = {0u, 0u, 0u, 0u};
    uint8_t lval[4] = {0u, 0u, 0u, 0u};
    uint8_t syn0[MAX_S3];

    for (int i0 = ta->tid; i0 < sh->max_i0; i0 += sh->num_threads) {
        if (atomic_load_explicit(&sh->best_j0, memory_order_relaxed) <= i0) {
            break;
        }
        lpos[0] = (uint8_t)i0;
        for (int li = 0; li < lead_cnt; li++) {
            uint8_t v0 = ctx->mode_gf3 ? GF3_PROJ4[li] : 1u;
            lval[0] = v0;
            const uint8_t *s0 = ctx->mode_gf3 ? ctx->gf3->col_syn[i0][v0]
                                              : ctx->f9->col_syn[i0][v0];
            memcpy(syn0, s0, (size_t)ctx->rows);
            if (search_witness_dfs(ctx, &sh->best_j0, i0, 1, sh->target_la, sh->target_rb, i0 + 1, lpos, lval, syn0, &ta->res)) {
                /* Atomically lower the global minimum outer-index watermark */
                int cur = atomic_load_explicit(&sh->best_j0, memory_order_relaxed);
                while (i0 < cur &&
                       !atomic_compare_exchange_weak_explicit(&sh->best_j0, &cur, i0,
                                                              memory_order_release,
                                                              memory_order_relaxed)) {
                }
                return NULL;
            }
        }
    }
    return NULL;
}

static int find_witness(const MitmCtx *ctx, int wit_w, WitnessResult *out) {
    memset(out, 0, sizeof(*out));
    out->found_j0 = INT_MAX;
    if (wit_w < 1 || wit_w > ctx->n) {
        return 0;
    }
    int target_rb = (wit_w > ctx->half_w) ? ctx->half_w : 0;
    int target_la = wit_w - target_rb;
    if (target_la < 1 || target_la > 4) {
        fprintf(stderr, "ERROR: unsupported witness split target_la=%d for wit_w=%d\n", target_la, wit_w);
        return 1;
    }

    int max_i0 = ctx->n - (wit_w - 1);
    int use_threads = ctx->num_threads;
    if (use_threads > max_i0) use_threads = max_i0;
    if (use_threads < 1) use_threads = 1;

    WitnessShared sh;
    sh.ctx = ctx;
    sh.wit_w = wit_w;
    sh.target_la = target_la;
    sh.target_rb = target_rb;
    sh.max_i0 = max_i0;
    sh.num_threads = use_threads;
    atomic_init(&sh.best_j0, INT_MAX);

    WitnessThreadArg targs[MAX_THREADS];
    if (use_threads == 1) {
        targs[0].shared = &sh;
        targs[0].tid = 0;
        witness_worker(&targs[0]);
        if (targs[0].res.found) {
            *out = targs[0].res;
        }
        return 0;
    }

    pthread_t tids[MAX_THREADS];
    int created = 0;
    int create_err = 0;
    for (int t = 0; t < use_threads; t++) {
        targs[t].shared = &sh;
        targs[t].tid = t;
        int rc = pthread_create(&tids[t], NULL, witness_worker, &targs[t]);
        if (rc != 0) {
            create_err = rc;
            fprintf(stderr, "ERROR: pthread_create failed (rc=%d)\n", rc);
            break;
        }
        created++;
    }
    int join_err = 0;
    for (int t = 0; t < created; t++) {
        int jrc = pthread_join(tids[t], NULL);
        if (jrc != 0) {
            join_err = jrc;
            fprintf(stderr, "ERROR: pthread_join failed (rc=%d)\n", jrc);
        }
    }
    if (create_err != 0 || join_err != 0) {
        return 3;
    }
    for (int t = 0; t < created; t++) {
        if (targs[t].res.found && targs[t].res.found_j0 < out->found_j0) {
            *out = targs[t].res;
        }
    }
    return 0;
}

/* PG(5, 9) exact projective completeness scanner (<= 3-column spans of r=6 GF(9) matrix) */
static inline int pg5_norm_idx(const uint8_t v[6]) {
    int lead = 0;
    while (lead < 6 && v[lead] == 0u) lead++;
    if (lead == 6) return -1;
    uint8_t iv = f9_inv_tbl[v[lead]];
    int idx = 0;
    int p = 1;
    for (int t = 5; t > lead; t--) {
        idx += (int)f9_mul_tbl[v[t]][iv] * p;
        p *= 9;
    }
    int res = PG5_OFF[lead] + idx;
    if (res < 0 || res >= PG5_9_SIZE) {
        fprintf(stderr, "FATAL: PG(5,9) index %d out of bounds\n", res);
        exit(3);
    }
    return res;
}

static void pg5_decode_idx(int pick, uint8_t v[6]) {
    memset(v, 0, 6);
    int lead = 5;
    while (lead > 0 && pick >= PG5_OFF[lead - 1]) lead--;
    int rem = pick - PG5_OFF[lead];
    v[lead] = 1u;
    for (int t = 5; t > lead; t--) {
        v[t] = (uint8_t)(rem % 9);
        rem /= 9;
    }
}

typedef struct {
    int n;
    int num_threads;
    uint8_t cols[MAX_N][6];
} PG5Ctx;

typedef struct {
    const PG5Ctx *ctx;
    int tid;
    uint8_t *covered;
} PG5ThreadArg;

static void *pg5_worker(void *arg) {
    PG5ThreadArg *ta = (PG5ThreadArg *)arg;
    const PG5Ctx *ctx = ta->ctx;
    uint8_t *cov = ta->covered;
    uint8_t v2[6], v3[6];

    for (int i = ta->tid; i < ctx->n; i += ctx->num_threads) {
        int id1 = pg5_norm_idx(ctx->cols[i]);
        if (id1 >= 0) cov[id1] = 1u;
        for (int j = i + 1; j < ctx->n; j++) {
            for (int a = 1; a < 9; a++) {
                for (int t = 0; t < 6; t++) {
                    v2[t] = f9_add_tbl[ctx->cols[i][t]][f9_mul_tbl[a][ctx->cols[j][t]]];
                }
                int id2 = pg5_norm_idx(v2);
                if (id2 >= 0) cov[id2] = 1u;
                for (int k = j + 1; k < ctx->n; k++) {
                    for (int b = 1; b < 9; b++) {
                        for (int t = 0; t < 6; t++) {
                            v3[t] = f9_add_tbl[v2[t]][f9_mul_tbl[b][ctx->cols[k][t]]];
                        }
                        int id3 = pg5_norm_idx(v3);
                        if (id3 >= 0) cov[id3] = 1u;
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_pg5_complete(uint8_t mat[MAX_R][MAX_N], int r, int n, int threads) {
    if (r != 6) {
        fprintf(stderr, "ERROR: --pg5-complete requires r=6, got r=%d\n", r);
        return 2;
    }
    PG5Ctx ctx;
    ctx.n = n;
    ctx.num_threads = threads;
    for (int j = 0; j < n; j++) {
        for (int i = 0; i < 6; i++) {
            ctx.cols[j][i] = mat[i][j];
        }
    }

    uint8_t *merged = (uint8_t *)calloc((size_t)PG5_9_SIZE, 1u);
    if (merged == NULL) {
        fprintf(stderr, "ERROR: allocation failed for PG(5,9) bitmap\n");
        return 3;
    }

    if (threads == 1) {
        PG5ThreadArg ta = {&ctx, 0, merged};
        pg5_worker(&ta);
    } else {
        pthread_t tids[MAX_THREADS];
        PG5ThreadArg targs[MAX_THREADS];
        memset(targs, 0, sizeof(targs));
        for (int t = 0; t < threads; t++) {
            targs[t].ctx = &ctx;
            targs[t].tid = t;
            targs[t].covered = (uint8_t *)calloc((size_t)PG5_9_SIZE, 1u);
            if (targs[t].covered == NULL) {
                for (int k = 0; k < t; k++) free(targs[k].covered);
                free(merged);
                fprintf(stderr, "ERROR: allocation failed for PG(5,9) worker bitmap\n");
                return 3;
            }
        }
        int created = 0;
        int create_err = 0;
        for (int t = 0; t < threads; t++) {
            int rc = pthread_create(&tids[t], NULL, pg5_worker, &targs[t]);
            if (rc != 0) {
                create_err = rc;
                fprintf(stderr, "ERROR: pthread_create failed (rc=%d)\n", rc);
                break;
            }
            created++;
        }
        int join_err = 0;
        for (int t = 0; t < created; t++) {
            int jrc = pthread_join(tids[t], NULL);
            if (jrc != 0) {
                join_err = jrc;
                fprintf(stderr, "ERROR: pthread_join failed (rc=%d)\n", jrc);
            }
        }
        if (create_err != 0 || join_err != 0) {
            for (int t = 0; t < threads; t++) free(targs[t].covered);
            free(merged);
            return 3;
        }
        for (int t = 0; t < threads; t++) {
            for (int id = 0; id < PG5_9_SIZE; id++) {
                merged[id] |= targs[t].covered[id];
            }
            free(targs[t].covered);
        }
    }

    int uncovered = 0;
    int uncov_ids[MAX_UNCOVERED_LIST];
    for (int id = 0; id < PG5_9_SIZE; id++) {
        if (merged[id] == 0u) {
            if (uncovered < MAX_UNCOVERED_LIST) {
                uncov_ids[uncovered] = id;
            }
            uncovered++;
        }
    }
    free(merged);

    if (uncovered > MAX_UNCOVERED_LIST) {
        fprintf(stderr, "ERROR: uncovered point count %d exceeds exact uncovered-point listing capacity %d\n",
                uncovered, MAX_UNCOVERED_LIST);
        return 2;
    }

    /* Check if all uncovered points (when >= 2) are collinear on a single PG(1, 9) line */
    bool all_collinear = (uncovered <= 2);
    if (uncovered >= 3) {
        uint8_t p0[6], p1[6];
        pg5_decode_idx(uncov_ids[0], p0);
        pg5_decode_idx(uncov_ids[1], p1);
        int line_pts[10];
        line_pts[0] = uncov_ids[0];
        line_pts[1] = uncov_ids[1];
        for (int a = 1; a < 9; a++) {
            uint8_t comb[6];
            for (int t = 0; t < 6; t++) comb[t] = f9_add_tbl[p0[t]][f9_mul_tbl[a][p1[t]]];
            line_pts[1 + a] = pg5_norm_idx(comb);
        }
        all_collinear = true;
        for (int u = 2; u < uncovered; u++) {
            bool on_line = false;
            for (int lp = 0; lp < 10; lp++) {
                if (uncov_ids[u] == line_pts[lp]) { on_line = true; break; }
            }
            if (!on_line) { all_collinear = false; break; }
        }
    }

    printf("{\"engine\":\"codetables_q3_phase2_direct\",\"mode\":\"pg5_complete\",\"n\":%d,\"r\":%d,"
           "\"pg_cardinality\":%d,\"covered_points\":%d,\"uncovered_points\":%d,"
           "\"is_complete\":%s,\"uncovered_all_collinear\":%s}\n",
           n, r, PG5_9_SIZE, PG5_9_SIZE - uncovered, uncovered,
           (uncovered == 0) ? "true" : "false",
           all_collinear ? "true" : "false");
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    init_f9_tables();

    bool mode_gf3 = false;
    bool pg5_complete = false;
    bool do_find_witness = false;
    bool seen_gf3 = false;
    bool seen_pg5 = false;
    bool seen_find_witness = false;
    bool seen_max_w = false;
    bool seen_threads = false;
    uint32_t max_w_u = 4u;
    uint32_t threads_u = 1u;
    const char *input_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf3") == 0) {
            if (seen_gf3) {
                fprintf(stderr, "ERROR: duplicate --gf3 option\n");
                return 1;
            }
            seen_gf3 = true;
            mode_gf3 = true;
        } else if (strcmp(argv[i], "--pg5-complete") == 0) {
            if (seen_pg5) {
                fprintf(stderr, "ERROR: duplicate --pg5-complete option\n");
                return 1;
            }
            seen_pg5 = true;
            pg5_complete = true;
        } else if (strcmp(argv[i], "--find-witness") == 0) {
            if (seen_find_witness) {
                fprintf(stderr, "ERROR: duplicate --find-witness option\n");
                return 1;
            }
            seen_find_witness = true;
            do_find_witness = true;
        } else if (strcmp(argv[i], "--max-w") == 0) {
            if (seen_max_w) {
                fprintf(stderr, "ERROR: duplicate --max-w option\n");
                return 1;
            }
            seen_max_w = true;
            if (i + 1 >= argc || parse_cli_uint(argv[i + 1], 1u, MAX_W, &max_w_u) != 0) {
                fprintf(stderr, "ERROR: invalid --max-w value (must be 1..%d)\n", MAX_W);
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (seen_threads) {
                fprintf(stderr, "ERROR: duplicate --threads option\n");
                return 1;
            }
            seen_threads = true;
            if (i + 1 >= argc || parse_cli_uint(argv[i + 1], 1u, MAX_THREADS, &threads_u) != 0) {
                fprintf(stderr, "ERROR: invalid --threads value (must be 1..%d)\n", MAX_THREADS);
                return 1;
            }
            i++;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ERROR: unknown option %s\n", argv[i]);
            return 1;
        } else {
            if (input_path != NULL) {
                fprintf(stderr, "ERROR: multiple input file paths specified\n");
                return 1;
            }
            input_path = argv[i];
        }
    }

    if (pg5_complete && (mode_gf3 || seen_max_w || do_find_witness)) {
        fprintf(stderr, "ERROR: --pg5-complete is mutually exclusive with --gf3, --max-w, and --find-witness\n");
        return 1;
    }

    FILE *fp = stdin;
    if (input_path != NULL) {
        fp = fopen(input_path, "rb");
        if (fp == NULL) {
            fprintf(stderr, "ERROR: cannot open %s: %s\n", input_path, strerror(errno));
            return 1;
        }
    }

    TokenReader tr = {fp, false};
    uint32_t nrows_u = 0u, n_u = 0u;
    uint32_t max_rows = mode_gf3 ? (uint32_t)MAX_S3 : (uint32_t)MAX_R;
    if (read_uint_token(&tr, &nrows_u, max_rows) != 1 || nrows_u < 1u) {
        fprintf(stderr, "ERROR: invalid row count\n");
        if (fp != stdin) fclose(fp);
        return 1;
    }
    if (read_uint_token(&tr, &n_u, MAX_N) != 1 || n_u < 1u) {
        fprintf(stderr, "ERROR: invalid length n\n");
        if (fp != stdin) fclose(fp);
        return 1;
    }
    int nrows = (int)nrows_u;
    int n = (int)n_u;

    static uint8_t f9_mat[MAX_R][MAX_N];
    static uint8_t gf3_X[MAX_S3][MAX_N];
    static uint8_t gf3_Z[MAX_S3][MAX_N];

    if (!mode_gf3) {
        for (int i = 0; i < nrows; i++) {
            for (int j = 0; j < n; j++) {
                uint32_t v = 0u;
                if (read_uint_token(&tr, &v, 8u) != 1) {
                    fprintf(stderr, "ERROR: invalid GF(9) entry at (%d, %d)\n", i, j);
                    if (fp != stdin) fclose(fp);
                    return 1;
                }
                f9_mat[i][j] = (uint8_t)v;
            }
        }
    } else {
        for (int i = 0; i < nrows; i++) {
            for (int j = 0; j < n; j++) {
                uint32_t v = 0u;
                if (read_uint_token(&tr, &v, 2u) != 1) {
                    fprintf(stderr, "ERROR: invalid GF(3) X entry at (%d, %d)\n", i, j);
                    if (fp != stdin) fclose(fp);
                    return 1;
                }
                gf3_X[i][j] = (uint8_t)v;
            }
            for (int j = 0; j < n; j++) {
                uint32_t v = 0u;
                if (read_uint_token(&tr, &v, 2u) != 1) {
                    fprintf(stderr, "ERROR: invalid GF(3) Z entry at (%d, %d)\n", i, j);
                    if (fp != stdin) fclose(fp);
                    return 1;
                }
                gf3_Z[i][j] = (uint8_t)v;
            }
        }
    }
    if (verify_no_trailing_tokens(&tr) != 0) {
        if (fp != stdin) fclose(fp);
        return 1;
    }
    if (fp != stdin) {
        fclose(fp);
    }

    F9Ctx f9_ctx;
    GF3Ctx gf3_ctx;
    int vrc = mode_gf3 ? init_verify_gf3(&gf3_ctx, gf3_X, gf3_Z, nrows, n)
                       : init_verify_f9(&f9_ctx, f9_mat, nrows, n);
    if (vrc != 0) {
        return vrc;
    }

    if (pg5_complete) {
        return run_pg5_complete(f9_mat, nrows, n, (int)threads_u);
    }

    int max_w = (int)max_w_u;
    int half_w = max_w / 2;
    if (half_w < 1) half_w = 1;
    if (half_w > n) half_w = n;

    RightTable rt;
    memset(&rt, 0, sizeof(rt));
    int prc = populate_right_table(&rt, mode_gf3, &f9_ctx, &gf3_ctx, n, half_w);
    if (prc != 0) {
        return prc;
    }

    int use_threads = (int)threads_u;
    if (use_threads > n) use_threads = n;
    if (use_threads < 1) use_threads = 1;

    MitmCtx mctx;
    mctx.mode_gf3 = mode_gf3;
    mctx.f9 = &f9_ctx;
    mctx.gf3 = &gf3_ctx;
    mctx.rt = &rt;
    mctx.n = n;
    mctx.rows = nrows;
    mctx.max_w = max_w;
    mctx.half_w = half_w;
    mctx.num_threads = use_threads;

    uint64_t total_proj[MAX_W + 1];
    memset(total_proj, 0, sizeof(total_proj));

    MitmThreadArg targs[MAX_THREADS];
    if (use_threads == 1) {
        targs[0].ctx = &mctx;
        targs[0].tid = 0;
        mitm_worker(&targs[0]);
        for (int w = 1; w <= max_w; w++) total_proj[w] = targs[0].nontrivial_proj[w];
    } else {
        pthread_t tids[MAX_THREADS];
        int created = 0;
        int create_err = 0;
        for (int t = 0; t < use_threads; t++) {
            targs[t].ctx = &mctx;
            targs[t].tid = t;
            int rc = pthread_create(&tids[t], NULL, mitm_worker, &targs[t]);
            if (rc != 0) {
                create_err = rc;
                fprintf(stderr, "ERROR: pthread_create failed (rc=%d)\n", rc);
                break;
            }
            created++;
        }
        int join_err = 0;
        for (int t = 0; t < created; t++) {
            int jrc = pthread_join(tids[t], NULL);
            if (jrc != 0) {
                join_err = jrc;
                fprintf(stderr, "ERROR: pthread_join failed (rc=%d)\n", jrc);
            }
        }
        if (create_err != 0 || join_err != 0) {
            free_right_table(&rt);
            return 3;
        }
        for (int t = 0; t < created; t++) {
            for (int w = 1; w <= max_w; w++) {
                total_proj[w] += targs[t].nontrivial_proj[w];
            }
        }
    }

    uint64_t orbit = mode_gf3 ? UINT64_C(2) : UINT64_C(8);
    WitnessResult wit;
    memset(&wit, 0, sizeof(wit));
    if (do_find_witness) {
        int wrc = find_witness(&mctx, max_w + 1, &wit);
        if (wrc != 0) {
            free_right_table(&rt);
            return wrc;
        }
    }
    free_right_table(&rt);

    printf("{\"engine\":\"codetables_q3_phase2_direct\",\"mode\":\"%s\",\"n\":%d,\"rows\":%d,\"max_w\":%d,\"nontrivial_counts\":[",
           mode_gf3 ? "gf3" : "f9", n, nrows, max_w);
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        printf("%" PRIu64, total_proj[w] * orbit);
    }
    printf("],\"witness\":");
    if (!do_find_witness || !wit.found) {
        printf("null");
    } else {
        printf("{\"weight\":%d,\"vec\":[", wit.wit_w);
        for (int j = 0; j < n; j++) {
            if (j > 0) putchar(',');
            printf("%u", (unsigned)wit.vec[j]);
        }
        printf("]}");
    }
    printf("}\n");
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}
