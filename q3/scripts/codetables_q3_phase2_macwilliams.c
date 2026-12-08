/*
 * Exact Dual Weight Enumerator for Ternary (q=3, GF(9) / GF(3)-additive) Stabilizer Codes — Phase 2 (Engine 1).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 *
 * Modes:
 *   1) f9 (default): r x n Hermitian self-orthogonal matrix H over
 *      GF(9) = GF(3)[i] / (i^2 + 1), integer encoding u = a + 3*b (a, b in {0, 1, 2}, 0..8),
 *      conjugation conj(u) = a + 3*((3 - b) % 3).
 *      Verifies H * H^H == 0 and rank(H) == r over GF(9), enumerates all
 *      (9^r - 1)/8 projective nonzero vectors in rowspace(H) via bit-sliced
 *      GF(3)^128 arithmetic across 1..4 POSIX threads, and outputs exact A_0..A_n
 *      with sum(A_w) == 9^r.
 *   2) gf3 (--gf3): s x 2n GF(3)-additive symplectic stabilizer matrix H = [X | Z] over GF(3) = {0, 1, 2}.
 *      Verifies X Z^T - Z X^T == 0 (mod 3) and rank_{GF(3)}(H) == s, enumerates all
 *      (3^s - 1)/2 projective nonzero vectors via bit-sliced GF(3)^128 arithmetic
 *      across 1..4 POSIX threads, and outputs exact A_0..A_n with sum(A_w) == 3^s.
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

#define MAX_N 128
#define MAX_R 10
#define MAX_S3 20
#define MAX_THREADS 4
#define LEAF_COMBOS 81

static uint8_t f9_add_tbl[9][9];
static uint8_t f9_sub_tbl[9][9];
static uint8_t f9_mul_tbl[9][9];
static uint8_t f9_inv_tbl[9];
static uint8_t f9_conj_tbl[9];

static inline int popcount64(uint64_t x) {
    x = x - ((x >> 1u) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2u) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (int)((x * UINT64_C(0x0101010101010101)) >> 56u);
}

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

/* Strict ASCII decimal token reader rejecting CR, NUL, non-digits, overflow, and trailing tokens */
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
    if (tr->eof) {
        return 0;
    }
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
        if (c == ' ' || c == '\t' || c == '\n') {
            continue;
        }
        fprintf(stderr, "ERROR: unexpected trailing token byte 0x%02x\n", (unsigned)c);
        return -1;
    }
}

static int parse_cli_uint(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    uint64_t acc = 0u;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        acc = acc * UINT64_C(10) + (uint64_t)(*p - '0');
        if (acc > (uint64_t)max_v) {
            return -1;
        }
    }
    if (acc < (uint64_t)min_v || acc > (uint64_t)max_v) {
        return -1;
    }
    *out = (uint32_t)acc;
    return 0;
}

/* Bit-sliced GF(3)^128 Pauli vector (x, z) where 0->(0,0), 1->(1,0), 2->(0,1) */
typedef struct {
    uint64_t x0_lo, x0_hi;
    uint64_t x1_lo, x1_hi;
    uint64_t z0_lo, z0_hi;
    uint64_t z1_lo, z1_hi;
} Vec128;

static inline Vec128 vec_zero(void) {
    Vec128 v = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    return v;
}

static inline Vec128 vec_add(Vec128 a, Vec128 b) {
    Vec128 c;
    uint64_t tx_lo = (a.x0_lo | b.x0_lo) ^ (a.x1_lo | b.x1_lo);
    c.x0_lo = tx_lo & ~((a.x1_lo ^ b.x1_lo) | (a.x0_lo & b.x0_lo));
    c.x1_lo = tx_lo ^ c.x0_lo;
    uint64_t tx_hi = (a.x0_hi | b.x0_hi) ^ (a.x1_hi | b.x1_hi);
    c.x0_hi = tx_hi & ~((a.x1_hi ^ b.x1_hi) | (a.x0_hi & b.x0_hi));
    c.x1_hi = tx_hi ^ c.x0_hi;

    uint64_t tz_lo = (a.z0_lo | b.z0_lo) ^ (a.z1_lo | b.z1_lo);
    c.z0_lo = tz_lo & ~((a.z1_lo ^ b.z1_lo) | (a.z0_lo & b.z0_lo));
    c.z1_lo = tz_lo ^ c.z0_lo;
    uint64_t tz_hi = (a.z0_hi | b.z0_hi) ^ (a.z1_hi | b.z1_hi);
    c.z0_hi = tz_hi & ~((a.z1_hi ^ b.z1_hi) | (a.z0_hi & b.z0_hi));
    c.z1_hi = tz_hi ^ c.z0_hi;
    return c;
}

static inline int vec_weight(Vec128 v) {
    return popcount64(v.x0_lo | v.x1_lo | v.z0_lo | v.z1_lo) +
           popcount64(v.x0_hi | v.x1_hi | v.z0_hi | v.z1_hi);
}

static inline int vec_add_weight_lo(Vec128 a, Vec128 b) {
    uint64_t tx = (a.x0_lo | b.x0_lo) ^ (a.x1_lo | b.x1_lo);
    uint64_t tz = (a.z0_lo | b.z0_lo) ^ (a.z1_lo | b.z1_lo);
    return popcount64(tx | tz);
}

static inline int vec_add_weight_128(Vec128 a, Vec128 b) {
    uint64_t tx_lo = (a.x0_lo | b.x0_lo) ^ (a.x1_lo | b.x1_lo);
    uint64_t tz_lo = (a.z0_lo | b.z0_lo) ^ (a.z1_lo | b.z1_lo);
    uint64_t tx_hi = (a.x0_hi | b.x0_hi) ^ (a.x1_hi | b.x1_hi);
    uint64_t tz_hi = (a.z0_hi | b.z0_hi) ^ (a.z1_hi | b.z1_hi);
    return popcount64(tx_lo | tz_lo) + popcount64(tx_hi | tz_hi);
}

static Vec128 f9_row_scaled_to_vec(const uint8_t *row, int n, uint8_t scalar) {
    Vec128 v = vec_zero();
    for (int j = 0; j < n; j++) {
        uint8_t val = f9_mul_tbl[row[j]][scalar];
        int x = (int)(val % 3u);
        int z = (int)(val / 3u);
        if (j < 64) {
            uint64_t bit = UINT64_C(1) << (unsigned)j;
            if (x == 1) v.x0_lo |= bit;
            else if (x == 2) v.x1_lo |= bit;
            if (z == 1) v.z0_lo |= bit;
            else if (z == 2) v.z1_lo |= bit;
        } else {
            uint64_t bit = UINT64_C(1) << (unsigned)(j - 64);
            if (x == 1) v.x0_hi |= bit;
            else if (x == 2) v.x1_hi |= bit;
            if (z == 1) v.z0_hi |= bit;
            else if (z == 2) v.z1_hi |= bit;
        }
    }
    return v;
}

static Vec128 f3_row_scaled_to_vec(const uint8_t *xrow, const uint8_t *zrow, int n, uint8_t scalar) {
    Vec128 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int x = (int)((xrow[j] * scalar) % 3u);
        int z = (int)((zrow[j] * scalar) % 3u);
        if (j < 64) {
            uint64_t bit = UINT64_C(1) << (unsigned)j;
            if (x == 1) v.x0_lo |= bit;
            else if (x == 2) v.x1_lo |= bit;
            if (z == 1) v.z0_lo |= bit;
            else if (z == 2) v.z1_lo |= bit;
        } else {
            uint64_t bit = UINT64_C(1) << (unsigned)(j - 64);
            if (x == 1) v.x0_hi |= bit;
            else if (x == 2) v.x1_hi |= bit;
            if (z == 1) v.z0_hi |= bit;
            else if (z == 2) v.z1_hi |= bit;
        }
    }
    return v;
}

/* Verification of GF(9) Hermitian self-orthogonality and full rank */
static int verify_f9_matrix(uint8_t mat[MAX_R][MAX_N], int r, int n) {
    if (2 * r > n) {
        fprintf(stderr, "ERROR: 2*r=%d > n=%d violates stabilizer bound\n", 2 * r, n);
        return 2;
    }
    for (int i = 0; i < r; i++) {
        for (int j = i; j < r; j++) {
            uint8_t acc = 0u;
            for (int c = 0; c < n; c++) {
                uint8_t prod = f9_mul_tbl[mat[i][c]][f9_conj_tbl[mat[j][c]]];
                acc = f9_add_tbl[acc][prod];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: non-Hermitian pair (%d, %d): inner=%u\n", i, j, (unsigned)acc);
                return 2;
            }
        }
    }
    uint8_t work[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) {
        memcpy(work[i], mat[i], (size_t)n);
    }
    int rank = 0;
    for (int col = 0; col < n && rank < r; col++) {
        int piv = -1;
        for (int rr = rank; rr < r; rr++) {
            if (work[rr][col] != 0u) {
                piv = rr;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            for (int c = col; c < n; c++) {
                uint8_t tmp = work[rank][c];
                work[rank][c] = work[piv][c];
                work[piv][c] = tmp;
            }
        }
        uint8_t iv = f9_inv_tbl[work[rank][col]];
        for (int c = col; c < n; c++) {
            work[rank][c] = f9_mul_tbl[work[rank][c]][iv];
        }
        for (int rr = 0; rr < r; rr++) {
            if (rr != rank && work[rr][col] != 0u) {
                uint8_t factor = work[rr][col];
                for (int c = col; c < n; c++) {
                    work[rr][c] = f9_sub_tbl[work[rr][c]][f9_mul_tbl[factor][work[rank][c]]];
                }
            }
        }
        rank++;
    }
    if (rank != r) {
        fprintf(stderr, "ERROR: GF(9) matrix rank-deficient (%d < %d)\n", rank, r);
        return 3;
    }
    return 0;
}

/* Verification of GF(3) symplectic self-orthogonality and full rank */
static int verify_gf3_matrix(uint8_t X[MAX_S3][MAX_N], uint8_t Z[MAX_S3][MAX_N], int s, int n) {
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
    uint8_t work[MAX_S3][2 * MAX_N];
    for (int i = 0; i < s; i++) {
        memcpy(work[i], X[i], (size_t)n);
        memcpy(work[i] + n, Z[i], (size_t)n);
    }
    int rank = 0;
    for (int col = 0; col < 2 * n && rank < s; col++) {
        int piv = -1;
        for (int rr = rank; rr < s; rr++) {
            if (work[rr][col] != 0u) {
                piv = rr;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            for (int c = col; c < 2 * n; c++) {
                uint8_t tmp = work[rank][c];
                work[rank][c] = work[piv][c];
                work[piv][c] = tmp;
            }
        }
        if (work[rank][col] == 2u) {
            for (int c = col; c < 2 * n; c++) {
                work[rank][c] = (uint8_t)((work[rank][c] * 2u) % 3u);
            }
        }
        for (int rr = 0; rr < s; rr++) {
            if (rr != rank && work[rr][col] != 0u) {
                uint8_t factor = work[rr][col];
                for (int c = col; c < 2 * n; c++) {
                    int val = (int)work[rr][c] - (int)factor * (int)work[rank][c];
                    val %= 3;
                    if (val < 0) val += 3;
                    work[rr][c] = (uint8_t)val;
                }
            }
        }
        rank++;
    }
    if (rank != s) {
        fprintf(stderr, "ERROR: GF(3) matrix rank-deficient (%d < %d)\n", rank, s);
        return 3;
    }
    return 0;
}

typedef struct {
    int lead;
    int start_row;
    Vec128 prefix;
} WorkTask;

typedef struct {
    bool mode_gf3;
    int n;
    int nrows;
    int leaf_rows;
    int leaf_count;
    Vec128 leaf_tbl[LEAF_COMBOS];
    Vec128 f9_mult[MAX_R][9];
    Vec128 f3_mult[MAX_S3][3];
    const WorkTask *tasks;
    int num_tasks;
    int num_threads;
} EnumCtx;

typedef struct {
    const EnumCtx *ctx;
    int tid;
    uint64_t counts[MAX_N + 1];
} ThreadArg;

static void dfs_f9(const EnumCtx *ctx, int row, Vec128 cur, uint64_t *counts) {
    if (row == ctx->nrows - ctx->leaf_rows) {
        const Vec128 *tbl = ctx->leaf_tbl;
        int lc = ctx->leaf_count;
        if (ctx->n <= 64) {
            for (int i = 0; i < lc; i++) {
                counts[vec_add_weight_lo(cur, tbl[i])]++;
            }
        } else {
            for (int i = 0; i < lc; i++) {
                counts[vec_add_weight_128(cur, tbl[i])]++;
            }
        }
        return;
    }
    dfs_f9(ctx, row + 1, cur, counts);
    for (int c = 1; c < 9; c++) {
        dfs_f9(ctx, row + 1, vec_add(cur, ctx->f9_mult[row][c]), counts);
    }
}

static void dfs_gf3(const EnumCtx *ctx, int row, Vec128 cur, uint64_t *counts) {
    if (row == ctx->nrows - ctx->leaf_rows) {
        const Vec128 *tbl = ctx->leaf_tbl;
        int lc = ctx->leaf_count;
        if (ctx->n <= 64) {
            for (int i = 0; i < lc; i++) {
                counts[vec_add_weight_lo(cur, tbl[i])]++;
            }
        } else {
            for (int i = 0; i < lc; i++) {
                counts[vec_add_weight_128(cur, tbl[i])]++;
            }
        }
        return;
    }
    dfs_gf3(ctx, row + 1, cur, counts);
    dfs_gf3(ctx, row + 1, vec_add(cur, ctx->f3_mult[row][1]), counts);
    dfs_gf3(ctx, row + 1, vec_add(cur, ctx->f3_mult[row][2]), counts);
}

static void *worker_fn(void *arg) {
    ThreadArg *ta = (ThreadArg *)arg;
    const EnumCtx *ctx = ta->ctx;
    memset(ta->counts, 0, sizeof(ta->counts));
    for (int idx = ta->tid; idx < ctx->num_tasks; idx += ctx->num_threads) {
        const WorkTask *tk = &ctx->tasks[idx];
        if (!ctx->mode_gf3) {
            dfs_f9(ctx, tk->start_row, tk->prefix, ta->counts);
        } else {
            dfs_gf3(ctx, tk->start_row, tk->prefix, ta->counts);
        }
    }
    return NULL;
}

static uint64_t pow_u64(uint64_t base, int exp) {
    uint64_t res = 1u;
    for (int i = 0; i < exp; i++) {
        res *= base;
    }
    return res;
}

int main(int argc, char **argv) {
    init_f9_tables();

    bool mode_gf3 = false;
    bool seen_gf3 = false;
    bool seen_threads = false;
    uint32_t threads = 1u;
    const char *input_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf3") == 0) {
            if (seen_gf3) {
                fprintf(stderr, "ERROR: duplicate --gf3 option\n");
                return 1;
            }
            seen_gf3 = true;
            mode_gf3 = true;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (seen_threads) {
                fprintf(stderr, "ERROR: duplicate --threads option\n");
                return 1;
            }
            seen_threads = true;
            if (i + 1 >= argc || parse_cli_uint(argv[i + 1], 1u, MAX_THREADS, &threads) != 0) {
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

    int vrc = mode_gf3 ? verify_gf3_matrix(gf3_X, gf3_Z, nrows, n)
                       : verify_f9_matrix(f9_mat, nrows, n);
    if (vrc != 0) {
        return vrc;
    }

    EnumCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.mode_gf3 = mode_gf3;
    ctx.n = n;
    ctx.nrows = nrows;

    if (!mode_gf3) {
        for (int i = 0; i < nrows; i++) {
            ctx.f9_mult[i][0] = vec_zero();
            for (uint8_t c = 1u; c < 9u; c++) {
                ctx.f9_mult[i][c] = f9_row_scaled_to_vec(f9_mat[i], n, c);
            }
        }
        ctx.leaf_rows = (nrows >= 2) ? 2 : nrows;
        ctx.leaf_count = (ctx.leaf_rows == 2) ? 81 : 9;
        if (ctx.leaf_rows == 2) {
            int r0 = nrows - 2;
            int r1 = nrows - 1;
            int idx = 0;
            for (int a = 0; a < 9; a++) {
                for (int b = 0; b < 9; b++) {
                    ctx.leaf_tbl[idx++] = vec_add(ctx.f9_mult[r0][a], ctx.f9_mult[r1][b]);
                }
            }
        } else {
            for (int a = 0; a < 9; a++) {
                ctx.leaf_tbl[a] = ctx.f9_mult[nrows - 1][a];
            }
        }
    } else {
        for (int i = 0; i < nrows; i++) {
            ctx.f3_mult[i][0] = vec_zero();
            ctx.f3_mult[i][1] = f3_row_scaled_to_vec(gf3_X[i], gf3_Z[i], n, 1u);
            ctx.f3_mult[i][2] = f3_row_scaled_to_vec(gf3_X[i], gf3_Z[i], n, 2u);
        }
        ctx.leaf_rows = (nrows >= 4) ? 4 : nrows;
        ctx.leaf_count = 1;
        for (int k = 0; k < ctx.leaf_rows; k++) ctx.leaf_count *= 3;
        int base = nrows - ctx.leaf_rows;
        for (int idx = 0; idx < ctx.leaf_count; idx++) {
            int tmp = idx;
            Vec128 acc = vec_zero();
            for (int k = 0; k < ctx.leaf_rows; k++) {
                int c = tmp % 3;
                tmp /= 3;
                if (c != 0) {
                    acc = vec_add(acc, ctx.f3_mult[base + k][c]);
                }
            }
            ctx.leaf_tbl[idx] = acc;
        }
    }

    /* Count small tail leads directly (lead >= nrows - leaf_rows) and build parallel tasks for lead < nrows - leaf_rows */
    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));

    int leaf_start = nrows - ctx.leaf_rows;
    /* Handle leads inside the leaf block sequentially (at most 80 projective points) */
    for (int lead = leaf_start; lead < nrows; lead++) {
        int rem = nrows - 1 - lead;
        if (!mode_gf3) {
            int total = 1;
            for (int k = 0; k < rem; k++) total *= 9;
            for (int mask = 0; mask < total; mask++) {
                Vec128 v = ctx.f9_mult[lead][1];
                int tmp = mask;
                for (int r = lead + 1; r < nrows; r++) {
                    int c = tmp % 9;
                    tmp /= 9;
                    if (c != 0) v = vec_add(v, ctx.f9_mult[r][c]);
                }
                proj_counts[vec_weight(v)]++;
            }
        } else {
            int total = 1;
            for (int k = 0; k < rem; k++) total *= 3;
            for (int mask = 0; mask < total; mask++) {
                Vec128 v = ctx.f3_mult[lead][1];
                int tmp = mask;
                for (int r = lead + 1; r < nrows; r++) {
                    int c = tmp % 3;
                    tmp /= 3;
                    if (c != 0) v = vec_add(v, ctx.f3_mult[r][c]);
                }
                proj_counts[vec_weight(v)]++;
            }
        }
    }

    /* Build parallel work queue for leads < leaf_start */
    int max_tasks = 2048;
    WorkTask *tasks = (WorkTask *)malloc((size_t)max_tasks * sizeof(WorkTask));
    if (tasks == NULL) {
        fprintf(stderr, "ERROR: allocation failed for work tasks\n");
        return 3;
    }
    int num_tasks = 0;
#define PUSH_TASK(ld, sr, pv) do { \
        if (num_tasks >= max_tasks) { \
            fprintf(stderr, "ERROR: work task queue overflow\n"); \
            free(tasks); \
            return 3; \
        } \
        tasks[num_tasks].lead = (ld); \
        tasks[num_tasks].start_row = (sr); \
        tasks[num_tasks].prefix = (pv); \
        num_tasks++; \
    } while (0)
    for (int lead = 0; lead < leaf_start; lead++) {
        int depth = leaf_start - (lead + 1);
        Vec128 base_v = mode_gf3 ? ctx.f3_mult[lead][1] : ctx.f9_mult[lead][1];
        if (!mode_gf3) {
            if (depth >= 2) {
                for (int c1 = 0; c1 < 9; c1++) {
                    Vec128 v1 = (c1 == 0) ? base_v : vec_add(base_v, ctx.f9_mult[lead + 1][c1]);
                    for (int c2 = 0; c2 < 9; c2++) {
                        Vec128 v2 = (c2 == 0) ? v1 : vec_add(v1, ctx.f9_mult[lead + 2][c2]);
                        PUSH_TASK(lead, lead + 3, v2);
                    }
                }
            } else if (depth == 1) {
                for (int c1 = 0; c1 < 9; c1++) {
                    Vec128 v1 = (c1 == 0) ? base_v : vec_add(base_v, ctx.f9_mult[lead + 1][c1]);
                    PUSH_TASK(lead, lead + 2, v1);
                }
            } else {
                PUSH_TASK(lead, lead + 1, base_v);
            }
        } else {
            if (depth >= 3) {
                for (int c1 = 0; c1 < 3; c1++) {
                    Vec128 v1 = (c1 == 0) ? base_v : vec_add(base_v, ctx.f3_mult[lead + 1][c1]);
                    for (int c2 = 0; c2 < 3; c2++) {
                        Vec128 v2 = (c2 == 0) ? v1 : vec_add(v1, ctx.f3_mult[lead + 2][c2]);
                        for (int c3 = 0; c3 < 3; c3++) {
                            Vec128 v3 = (c3 == 0) ? v2 : vec_add(v2, ctx.f3_mult[lead + 3][c3]);
                            PUSH_TASK(lead, lead + 4, v3);
                        }
                    }
                }
            } else if (depth == 2) {
                for (int c1 = 0; c1 < 3; c1++) {
                    Vec128 v1 = (c1 == 0) ? base_v : vec_add(base_v, ctx.f3_mult[lead + 1][c1]);
                    for (int c2 = 0; c2 < 3; c2++) {
                        Vec128 v2 = (c2 == 0) ? v1 : vec_add(v1, ctx.f3_mult[lead + 2][c2]);
                        PUSH_TASK(lead, lead + 3, v2);
                    }
                }
            } else if (depth == 1) {
                for (int c1 = 0; c1 < 3; c1++) {
                    Vec128 v1 = (c1 == 0) ? base_v : vec_add(base_v, ctx.f3_mult[lead + 1][c1]);
                    PUSH_TASK(lead, lead + 2, v1);
                }
            } else {
                PUSH_TASK(lead, lead + 1, base_v);
            }
        }
    }
#undef PUSH_TASK

    int use_threads = (int)threads;
    if (use_threads > num_tasks && num_tasks > 0) {
        use_threads = num_tasks;
    }
    if (use_threads < 1) {
        use_threads = 1;
    }

    ctx.tasks = tasks;
    ctx.num_tasks = num_tasks;
    ctx.num_threads = use_threads;

    if (num_tasks > 0) {
        ThreadArg targs[MAX_THREADS];
        if (use_threads == 1) {
            targs[0].ctx = &ctx;
            targs[0].tid = 0;
            worker_fn(&targs[0]);
            for (int w = 0; w <= n; w++) {
                proj_counts[w] += targs[0].counts[w];
            }
        } else {
            pthread_t tids[MAX_THREADS];
            int created = 0;
            int create_err = 0;
            for (int t = 0; t < use_threads; t++) {
                targs[t].ctx = &ctx;
                targs[t].tid = t;
                int rc = pthread_create(&tids[t], NULL, worker_fn, &targs[t]);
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
                free(tasks);
                return 3;
            }
            for (int t = 0; t < created; t++) {
                for (int w = 0; w <= n; w++) {
                    proj_counts[w] += targs[t].counts[w];
                }
            }
        }
    }
    free(tasks);

    uint64_t orbit = mode_gf3 ? UINT64_C(2) : UINT64_C(8);
    uint64_t expected_sum = mode_gf3 ? pow_u64(3u, nrows) : pow_u64(9u, nrows);
    uint64_t A[MAX_N + 1];
    A[0] = UINT64_C(1);
    uint64_t total_sum = UINT64_C(1);
    if (proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: nonzero projective vector had zero weight\n");
        return 3;
    }
    for (int w = 1; w <= n; w++) {
        A[w] = proj_counts[w] * orbit;
        total_sum += A[w];
    }
    if (total_sum != expected_sum) {
        fprintf(stderr, "ERROR: weight sum %" PRIu64 " != expected %" PRIu64 "\n", total_sum, expected_sum);
        return 3;
    }

    int min_stab_wt = 0;
    for (int w = 1; w <= n; w++) {
        if (A[w] > 0u) {
            min_stab_wt = w;
            break;
        }
    }

    printf("{\"engine\":\"codetables_q3_phase2_macwilliams\",\"mode\":\"%s\",\"n\":%d,\"rows\":%d,\"sum_A\":%" PRIu64 ",\"min_stab_weight\":%d,\"A\":[",
           mode_gf3 ? "gf3" : "f9", n, nrows, total_sum, min_stab_wt);
    for (int w = 0; w <= n; w++) {
        if (w > 0) putchar(',');
        printf("%" PRIu64, A[w]);
    }
    printf("]}\n");
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}
