#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Exact bit-sliced ququart (q = 4) stabilizer weight enumerator (Engine 1).
 *
 * Field convention:
 *   GF(16) = GF(2)[a] / (a^4 + a + 1), integer encoding u in 0..15:
 *     u = u0 + 2*u1 + 4*u2 + 8*u3  <->  u0 + u1*a + u2*a^2 + u3*a^3
 *   Subfield GF(4) = {0, 1, w=a^5=6, w^2=a^10=7} with w^2 + w + 1 = 0.
 *   Characteristic 2 => vector addition in GF(16)^n and GF(2)^{4n} is exact bitwise XOR.
 *
 * Supported modes:
 *   - f16 : GF(16)-linear Hermitian self-orthogonal generator matrix G in GF(16)^{r x n}
 *           (1 <= n <= 64, 1 <= r <= 11). Uses GF(16)* projective scaling (orbit 15).
 *           Total stabilizers = 16^r.
 *   - f4  : GF(4)-linear generator matrix G in GF(16)^{s4 x n}
 *           (1 <= n <= 64, 1 <= s4 <= 22). Uses GF(4)* projective scaling (orbit 3).
 *           Total stabilizers = 4^{s4}.
 *   - f2  : Arbitrary GF(2)-additive symplectic stabilizer matrix H in GF(2)^{s2 x 4n}
 *           with columns [X0(0..n-1) | X1(0..n-1) | Z0(0..n-1) | Z1(0..n-1)]
 *           (1 <= n <= 64, 1 <= s2 <= 36). Total stabilizers = 2^{s2}.
 *
 * Ququart Hamming / symplectic weight of (b0, b1, b2, b3) is
 *   popcountll(b0 | b1 | b2 | b3).
 */

#define MAX_N 64
#define MAX_F16_ROWS 11
#define MAX_F4_ROWS 22
#define MAX_F2_ROWS 36
#define MAX_THREADS 16
#define LEAF_COMBOS 256

enum Mode {
    MODE_F2 = 0,
    MODE_F4 = 1,
    MODE_F16 = 2
};

typedef struct {
    uint64_t b0, b1, b2, b3;
} Vec64;

static inline Vec64 vec_zero(void) {
    Vec64 v = {0, 0, 0, 0};
    return v;
}

static inline Vec64 vec_xor(Vec64 a, Vec64 b) {
    Vec64 c;
    c.b0 = a.b0 ^ b.b0;
    c.b1 = a.b1 ^ b.b1;
    c.b2 = a.b2 ^ b.b2;
    c.b3 = a.b3 ^ b.b3;
    return c;
}

static inline int vec_xor_weight(Vec64 a, Vec64 b) {
    uint64_t m = (a.b0 ^ b.b0) | (a.b1 ^ b.b1) | (a.b2 ^ b.b2) | (a.b3 ^ b.b3);
    return __builtin_popcountll(m);
}

/* GF(16) multiplication modulo a^4 + a + 1 (0x13) */
static inline int f16_mul(int u, int v) {
    int res = 0;
    for (int i = 0; i < 4; i++) {
        if (v & 1) res ^= u;
        int hi = u & 8;
        u = (u << 1) & 15;
        if (hi) u ^= 3;
        v >>= 1;
    }
    return res;
}

/* GF(4) subfield elements inside GF(16): {0, 1, w=6, w^2=7} */
static const int F4_ELEMS[4] = {0, 1, 6, 7};

static inline Vec64 f16_row_scaled_to_vec(const int *row, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int val = f16_mul(row[j], scalar);
        uint64_t bit = UINT64_C(1) << (unsigned)j;
        if (val & 1) v.b0 |= bit;
        if (val & 2) v.b1 |= bit;
        if (val & 4) v.b2 |= bit;
        if (val & 8) v.b3 |= bit;
    }
    return v;
}

static inline Vec64 f2_row_to_vec(const int *row4n, int n) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        uint64_t bit = UINT64_C(1) << (unsigned)j;
        if (row4n[j]) v.b0 |= bit;
        if (row4n[n + j]) v.b1 |= bit;
        if (row4n[2 * n + j]) v.b2 |= bit;
        if (row4n[3 * n + j]) v.b3 |= bit;
    }
    return v;
}

typedef struct {
    enum Mode mode;
    int n;
    int nrows;
    int base;
    int leaf_count;
    Vec64 leaf_tbl[LEAF_COMBOS];
    Vec64 row_mult[MAX_F2_ROWS][16];
    int lead;
    int rem_outer;
    uint64_t total_outer;
    atomic_int abort_flag;
} SharedCtx;

typedef struct {
    const SharedCtx *ctx;
    int worker_id;
    int num_workers;
    uint64_t hist[MAX_N + 1];
    uint64_t items_processed;
    int completed;
} WorkerArg;

void *macwilliams_worker(void *arg);

void *macwilliams_worker(void *arg) {
    WorkerArg *wa = (WorkerArg *)arg;
    const SharedCtx *ctx = wa->ctx;
    uint64_t local_hist[MAX_N + 1];
    memset(local_hist, 0, sizeof(local_hist));
    uint64_t processed = 0;

    int lead = ctx->lead;
    int rem_outer = ctx->rem_outer;
    int base = ctx->base;
    Vec64 lead_vec = ctx->row_mult[lead][1];

    uint64_t total = ctx->total_outer;
    uint64_t nw = (uint64_t)wa->num_workers;
    uint64_t wid = (uint64_t)wa->worker_id;
    /* Overflow-safe partition of [0, total) across num_workers */
    uint64_t q = total / nw;
    uint64_t r = total % nw;
    uint64_t start = q * wid + (wid < r ? wid : r);
    uint64_t end = start + q + (wid < r ? 1U : 0U);

    if (start >= end) {
        wa->items_processed = 0;
        wa->completed = 1;
        return NULL;
    }

    int digits[MAX_F2_ROWS];
    Vec64 prefix[MAX_F2_ROWS + 1];
    uint64_t tmp = start;
    for (int d = rem_outer - 1; d >= 0; d--) {
        digits[d] = (int)(tmp % (uint64_t)base);
        tmp /= (uint64_t)base;
    }

    prefix[0] = lead_vec;
    for (int d = 0; d < rem_outer; d++) {
        int row_idx = lead + 1 + d;
        prefix[d + 1] = vec_xor(prefix[d], ctx->row_mult[row_idx][digits[d]]);
    }

    const Vec64 *leaf = ctx->leaf_tbl;
    int leaf_cnt = ctx->leaf_count;

    for (uint64_t idx = start; idx < end; idx++) {
        if ((idx & 4095U) == 0 && atomic_load_explicit(&ctx->abort_flag, memory_order_relaxed)) {
            return NULL;
        }
        Vec64 cur = prefix[rem_outer];
        for (int j = 0; j < leaf_cnt; j++) {
            local_hist[vec_xor_weight(cur, leaf[j])]++;
        }
        processed++;

        if (idx + 1 < end) {
            int pos = rem_outer - 1;
            while (pos >= 0) {
                digits[pos]++;
                if (digits[pos] < base) {
                    break;
                }
                digits[pos] = 0;
                pos--;
            }
            if (pos < 0) {
                break;
            }
            for (int d = pos; d < rem_outer; d++) {
                int row_idx = lead + 1 + d;
                prefix[d + 1] = vec_xor(prefix[d], ctx->row_mult[row_idx][digits[d]]);
            }
        }
    }

    for (int w = 0; w <= ctx->n; w++) {
        wa->hist[w] = local_hist[w];
    }
    wa->items_processed = processed;
    wa->completed = 1;
    return NULL;
}

static void build_leaf_table(SharedCtx *ctx, int start_row, int count_rows) {
    int base = ctx->base;
    int total = 1;
    for (int i = 0; i < count_rows; i++) total *= base;
    ctx->leaf_count = total;
    for (int idx = 0; idx < total; idx++) {
        Vec64 v = vec_zero();
        int t = idx;
        for (int i = 0; i < count_rows; i++) {
            int digit = t % base;
            t /= base;
            if (digit != 0) {
                v = vec_xor(v, ctx->row_mult[start_row + i][digit]);
            }
        }
        ctx->leaf_tbl[idx] = v;
    }
}

static int parse_strict_int(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return -1;
    if (!isdigit((unsigned char)s[0])) return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) return -1;
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return -1;
    if (val < (long)min_v || val > (long)max_v) return -1;
    *out = (int)val;
    return 0;
}

static int read_int_token(int min_v, int max_v, int *out) {
    int ch;
    do {
        ch = getchar();
        if (ch == EOF) return -1;
    } while (isspace((unsigned char)ch));

    if (!isdigit((unsigned char)ch)) return -1;

    uint64_t val = 0;
    while (ch != EOF && !isspace((unsigned char)ch)) {
        if (!isdigit((unsigned char)ch)) return -1;
        unsigned d = (unsigned)(ch - '0');
        if (val > ((uint64_t)max_v - d) / 10U) return -1;
        val = val * 10U + d;
        ch = getchar();
    }
    if (val < (uint64_t)min_v || val > (uint64_t)max_v) return -1;
    *out = (int)val;
    return 0;
}

static int check_eof_strict(void) {
    int ch;
    while ((ch = getchar()) != EOF) {
        if (!isspace((unsigned char)ch)) return -1;
    }
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s <f16|f4|f2> <n> <nrows> <threads>\n", prog);
}

int main(int argc, char **argv) {
    if (argc != 5) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    SharedCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    atomic_init(&ctx.abort_flag, 0);

    int max_rows = 0;
    int max_leaf_rows = 0;
    uint64_t orbit_mult = 1;
    const char *mode_str = NULL;

    if (strcmp(argv[1], "f16") == 0) {
        ctx.mode = MODE_F16;
        ctx.base = 16;
        max_rows = MAX_F16_ROWS;
        max_leaf_rows = 2; /* 16^2 = 256 */
        orbit_mult = 15;
        mode_str = "f16";
    } else if (strcmp(argv[1], "f4") == 0) {
        ctx.mode = MODE_F4;
        ctx.base = 4;
        max_rows = MAX_F4_ROWS;
        max_leaf_rows = 4; /* 4^4 = 256 */
        orbit_mult = 3;
        mode_str = "f4";
    } else if (strcmp(argv[1], "f2") == 0) {
        ctx.mode = MODE_F2;
        ctx.base = 2;
        max_rows = MAX_F2_ROWS;
        max_leaf_rows = 8; /* 2^8 = 256 */
        orbit_mult = 1;
        mode_str = "f2";
    } else {
        fprintf(stderr, "Error: mode must be 'f16', 'f4', or 'f2'\n");
        return EXIT_FAILURE;
    }

    int n_threads = 0;
    if (parse_strict_int(argv[2], 1, MAX_N, &ctx.n) != 0) {
        fprintf(stderr, "Error: invalid n '%s' (must be in [1, %d])\n", argv[2], MAX_N);
        return EXIT_FAILURE;
    }
    if (parse_strict_int(argv[3], 1, max_rows, &ctx.nrows) != 0) {
        fprintf(stderr, "Error: invalid nrows '%s' (must be in [1, %d])\n", argv[3], max_rows);
        return EXIT_FAILURE;
    }
    if (parse_strict_int(argv[4], 1, MAX_THREADS, &n_threads) != 0) {
        fprintf(stderr, "Error: invalid threads '%s' (must be in [1, %d])\n", argv[4], MAX_THREADS);
        return EXIT_FAILURE;
    }

    if (ctx.mode == MODE_F16) {
        int row[MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int j = 0; j < ctx.n; j++) {
                if (read_int_token(0, 15, &row[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(16) entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 16; sc++) {
                ctx.row_mult[r][sc] = f16_row_scaled_to_vec(row, ctx.n, sc);
            }
        }
    } else if (ctx.mode == MODE_F4) {
        int row[MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int j = 0; j < ctx.n; j++) {
                if (read_int_token(0, 15, &row[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(16) entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 4; sc++) {
                ctx.row_mult[r][sc] = f16_row_scaled_to_vec(row, ctx.n, F4_ELEMS[sc]);
            }
        }
    } else {
        int row4n[4 * MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int c = 0; c < 4 * ctx.n; c++) {
                if (read_int_token(0, 1, &row4n[c]) != 0) {
                    fprintf(stderr, "Error: invalid GF(2) entry at row %d col %d\n", r, c);
                    return EXIT_FAILURE;
                }
            }
            ctx.row_mult[r][0] = vec_zero();
            ctx.row_mult[r][1] = f2_row_to_vec(row4n, ctx.n);
        }
    }
    if (check_eof_strict() != 0) {
        fprintf(stderr, "Error: unexpected trailing input after matrix\n");
        return EXIT_FAILURE;
    }

    uint64_t total_hist[MAX_N + 1];
    memset(total_hist, 0, sizeof(total_hist));
    total_hist[0] = 1; /* zero codeword */

    for (int lead = 0; lead < ctx.nrows; lead++) {
        int rem = ctx.nrows - 1 - lead;
        int leaf_rows = (rem < max_leaf_rows) ? rem : max_leaf_rows;
        int rem_outer = rem - leaf_rows;

        build_leaf_table(&ctx, ctx.nrows - leaf_rows, leaf_rows);

        uint64_t total_outer = 1;
        for (int i = 0; i < rem_outer; i++) {
            if (total_outer > UINT64_MAX / (uint64_t)ctx.base) {
                fprintf(stderr, "Error: total_outer overflow\n");
                return EXIT_FAILURE;
            }
            total_outer *= (uint64_t)ctx.base;
        }

        ctx.lead = lead;
        ctx.rem_outer = rem_outer;
        ctx.total_outer = total_outer;

        int use_threads = (n_threads > 1 && (total_outer >= (uint64_t)n_threads || lead == 0)) ? n_threads : 1;
        if (use_threads == 1) {
            WorkerArg wa;
            memset(&wa, 0, sizeof(wa));
            wa.ctx = &ctx;
            wa.worker_id = 0;
            wa.num_workers = 1;
            macwilliams_worker(&wa);
            if (!wa.completed || wa.items_processed != total_outer) {
                fprintf(stderr, "Error: single-thread accounting mismatch at lead=%d\n", lead);
                return EXIT_FAILURE;
            }
            for (int w = 0; w <= ctx.n; w++) {
                total_hist[w] += wa.hist[w] * orbit_mult;
            }
        } else {
            pthread_t tids[MAX_THREADS];
            WorkerArg wargs[MAX_THREADS];
            int created = 0;
            int create_err = 0;

            for (int t = 0; t < use_threads; t++) {
                memset(&wargs[t], 0, sizeof(wargs[t]));
                wargs[t].ctx = &ctx;
                wargs[t].worker_id = t;
                wargs[t].num_workers = use_threads;
                int rc = pthread_create(&tids[t], NULL, macwilliams_worker, &wargs[t]);
                if (rc != 0) {
                    fprintf(stderr, "Error: pthread_create failed for macwilliams_worker %d: %s (errno=%d)\n",
                            t, strerror(rc), rc);
                    atomic_store_explicit(&ctx.abort_flag, 1, memory_order_relaxed);
                    create_err = rc;
                    break;
                }
                created++;
            }

            int join_err = 0;
            for (int t = 0; t < created; t++) {
                int jrc = pthread_join(tids[t], NULL);
                if (jrc != 0) {
                    fprintf(stderr, "Error: pthread_join failed for worker %d: %s (errno=%d)\n",
                            t, strerror(jrc), jrc);
                    join_err = jrc;
                }
            }

            if (join_err != 0) {
                atomic_store_explicit(&ctx.abort_flag, 1, memory_order_relaxed);
                _Exit(EXIT_FAILURE);
            }
            if (create_err != 0) {
                return EXIT_FAILURE;
            }

            uint64_t sum_items = 0;
            for (int t = 0; t < use_threads; t++) {
                if (!wargs[t].completed) {
                    fprintf(stderr, "Error: worker %d did not set completed flag\n", t);
                    return EXIT_FAILURE;
                }
                sum_items += wargs[t].items_processed;
                for (int w = 0; w <= ctx.n; w++) {
                    total_hist[w] += wargs[t].hist[w] * orbit_mult;
                }
            }
            if (sum_items != total_outer) {
                fprintf(stderr, "Error: worker item accounting mismatch (%" PRIu64 " != %" PRIu64 ")\n",
                        sum_items, total_outer);
                return EXIT_FAILURE;
            }
        }
    }

    uint64_t expected_total = 1;
    for (int i = 0; i < ctx.nrows; i++) {
        if (expected_total > UINT64_MAX / (uint64_t)ctx.base) {
            fprintf(stderr, "Error: expected_total overflow\n");
            return EXIT_FAILURE;
        }
        expected_total *= (uint64_t)ctx.base;
    }
    uint64_t actual_total = 0;
    for (int w = 0; w <= ctx.n; w++) {
        actual_total += total_hist[w];
    }
    if (actual_total != expected_total) {
        fprintf(stderr, "Error: total codeword count %" PRIu64 " != expected %" PRIu64 "\n",
                actual_total, expected_total);
        return EXIT_FAILURE;
    }

    printf("{\"mode\":\"%s\",\"n\":%d,\"nrows\":%d,\"total\":%" PRIu64 ",\"A\":[",
           mode_str, ctx.n, ctx.nrows, actual_total);
    for (int w = 0; w <= ctx.n; w++) {
        if (w > 0) putchar(',');
        printf("%" PRIu64, total_hist[w]);
    }
    printf("]}\n");
    return EXIT_SUCCESS;
}
