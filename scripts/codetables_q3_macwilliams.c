#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Exact bit-sliced ternary stabilizer weight enumerator (Engine 1).
 *
 * Supports:
 *   - f3 mode: arbitrary GF(3)-additive symplectic stabilizer matrix H in GF(3)^{s x 2n}
 *              (n <= 64, 1 <= s <= 24). Computes exact A_0..A_n summing to 3^s.
 *   - f9 mode: GF(9)-linear Hermitian self-orthogonal generator matrix G in GF(9)^{r x n}
 *              (n <= 64, 1 <= r <= 13), with x = a + 3*b representing a + b*i in GF(3)[i]/(i^2+1).
 *              Exploits GF(9)* projective scaling (orbit size 8) and computes exact A_0..A_n
 *              summing to 9^r.
 *
 * Bit-sliced representation of GF(3)^n:
 *   0 -> (b0=0, b1=0)
 *   1 -> (b0=1, b1=0)
 *   2 -> (b0=0, b1=1)
 *
 * For u = (a0, a1) and v = (b0, b1) in GF(3)^n:
 *   nonzero_mask(u + v) = (a0 | b0) ^ (a1 | b1)
 *   c0 = nonzero_mask & ~((a1 ^ b1) | (a0 & b0))
 *   c1 = nonzero_mask ^ c0
 * Symplectic weight of (x, z) is popcount(nonzero_mask(x) | nonzero_mask(z)).
 */

#define MAX_N 64
#define MAX_F3_ROWS 24
#define MAX_F9_ROWS 13
#define MAX_THREADS 16
#define LEAF_COMBOS 81

typedef struct {
    uint64_t x0, x1;
    uint64_t z0, z1;
} Vec64;

static inline Vec64 vec_zero(void) {
    Vec64 v = {0, 0, 0, 0};
    return v;
}

static inline Vec64 vec_add(Vec64 a, Vec64 b) {
    Vec64 c;
    uint64_t tx = (a.x0 | b.x0) ^ (a.x1 | b.x1);
    c.x0 = tx & ~((a.x1 ^ b.x1) | (a.x0 & b.x0));
    c.x1 = tx ^ c.x0;
    uint64_t tz = (a.z0 | b.z0) ^ (a.z1 | b.z1);
    c.z0 = tz & ~((a.z1 ^ b.z1) | (a.z0 & b.z0));
    c.z1 = tz ^ c.z0;
    return c;
}

static inline int vec_weight(Vec64 v) {
    return __builtin_popcountll(v.x0 | v.x1 | v.z0 | v.z1);
}

static inline int vec_add_weight(Vec64 a, Vec64 b) {
    uint64_t tx = (a.x0 | b.x0) ^ (a.x1 | b.x1);
    uint64_t tz = (a.z0 | b.z0) ^ (a.z1 | b.z1);
    return __builtin_popcountll(tx | tz);
}

/* GF(9) = GF(3)[i]/(i^2 + 1), element code = a + 3*b, a,b in {0,1,2} */
static inline int f9_mul(int u, int v) {
    int a = u % 3, b = u / 3;
    int c = v % 3, d = v / 3;
    int re = (a * c - b * d) % 3;
    int im = (a * d + b * c) % 3;
    if (re < 0) re += 3;
    if (im < 0) im += 3;
    return re + 3 * im;
}

static inline Vec64 f9_row_scaled_to_vec(const int *row, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int val = f9_mul(row[j], scalar);
        int x = val % 3;
        int z = val / 3;
        uint64_t bit = UINT64_C(1) << (unsigned)j;
        if (x == 1) v.x0 |= bit;
        else if (x == 2) v.x1 |= bit;
        if (z == 1) v.z0 |= bit;
        else if (z == 2) v.z1 |= bit;
    }
    return v;
}

static inline Vec64 f3_row_scaled_to_vec(const int *xrow, const int *zrow, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int x = (xrow[j] * scalar) % 3;
        int z = (zrow[j] * scalar) % 3;
        uint64_t bit = UINT64_C(1) << (unsigned)j;
        if (x == 1) v.x0 |= bit;
        else if (x == 2) v.x1 |= bit;
        if (z == 1) v.z0 |= bit;
        else if (z == 2) v.z1 |= bit;
    }
    return v;
}

typedef struct {
    int mode_f9; /* 1 = f9, 0 = f3 */
    int n;
    int nrows; /* r in f9 mode, s in f3 mode */
    int leaf_rows; /* 2 in f9 mode, 4 in f3 mode (if nrows >= leaf_rows) */
    int leaf_count; /* 81 when leaf_rows applies */
    Vec64 leaf_tbl[LEAF_COMBOS];
    /* Precomputed row multiples: for f9: [r][9], for f3: [s][3] */
    Vec64 f9_mult[MAX_F9_ROWS][9];
    Vec64 f3_mult[MAX_F3_ROWS][3];
    /* Work items for parallelization */
    int lead;
    int rem_outer; /* number of outer rows after lead, before leaf_rows */
    uint64_t total_outer; /* 9^rem_outer or 3^rem_outer */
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
    int base = ctx->mode_f9 ? 9 : 3;
    Vec64 lead_vec = ctx->mode_f9 ? ctx->f9_mult[lead][1] : ctx->f3_mult[lead][1];

    uint64_t total = ctx->total_outer;
    uint64_t start = (total * (uint64_t)wa->worker_id) / (uint64_t)wa->num_workers;
    uint64_t end = (total * (uint64_t)(wa->worker_id + 1)) / (uint64_t)wa->num_workers;

    if (start >= end) {
        wa->items_processed = 0;
        wa->completed = 1;
        return NULL;
    }

    int digits[MAX_F3_ROWS];
    Vec64 prefix[MAX_F3_ROWS + 1];
    uint64_t tmp = start;
    for (int d = rem_outer - 1; d >= 0; d--) {
        digits[d] = (int)(tmp % (uint64_t)base);
        tmp /= (uint64_t)base;
    }

    prefix[0] = lead_vec;
    for (int d = 0; d < rem_outer; d++) {
        int row_idx = lead + 1 + d;
        Vec64 addv = ctx->mode_f9 ? ctx->f9_mult[row_idx][digits[d]] : ctx->f3_mult[row_idx][digits[d]];
        prefix[d + 1] = vec_add(prefix[d], addv);
    }

    const Vec64 *leaf = ctx->leaf_tbl;
    int leaf_cnt = ctx->leaf_count;

    for (uint64_t idx = start; idx < end; idx++) {
        if ((idx & 4095U) == 0 && atomic_load_explicit(&ctx->abort_flag, memory_order_relaxed)) {
            return NULL;
        }
        Vec64 cur = prefix[rem_outer];
        for (int j = 0; j < leaf_cnt; j++) {
            local_hist[vec_add_weight(cur, leaf[j])]++;
        }
        processed++;

        if (idx + 1 < end) {
            /* Odometer increment on digits[rem_outer - 1 .. 0] */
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
                Vec64 addv = ctx->mode_f9 ? ctx->f9_mult[row_idx][digits[d]] : ctx->f3_mult[row_idx][digits[d]];
                prefix[d + 1] = vec_add(prefix[d], addv);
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
    int base = ctx->mode_f9 ? 9 : 3;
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
                Vec64 addv = ctx->mode_f9 ? ctx->f9_mult[start_row + i][digit]
                                          : ctx->f3_mult[start_row + i][digit];
                v = vec_add(v, addv);
            }
        }
        ctx->leaf_tbl[idx] = v;
    }
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s <f3|f9> <n> <nrows> <threads>\n", prog);
    fprintf(stderr, "Reads nrows lines from stdin:\n");
    fprintf(stderr, "  f9 mode: n integers in 0..8 per line (a + 3*b)\n");
    fprintf(stderr, "  f3 mode: 2*n integers in 0..2 per line (x_0..x_{n-1} z_0..z_{n-1})\n");
}

int main(int argc, char **argv) {
    if (argc != 5) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    SharedCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    atomic_init(&ctx.abort_flag, 0);

    if (strcmp(argv[1], "f9") == 0) {
        ctx.mode_f9 = 1;
    } else if (strcmp(argv[1], "f3") == 0) {
        ctx.mode_f9 = 0;
    } else {
        fprintf(stderr, "Error: mode must be 'f3' or 'f9'\n");
        return EXIT_FAILURE;
    }

    ctx.n = atoi(argv[2]);
    ctx.nrows = atoi(argv[3]);
    int n_threads = atoi(argv[4]);

    if (ctx.n < 1 || ctx.n > MAX_N) {
        fprintf(stderr, "Error: n=%d out of range [1, %d]\n", ctx.n, MAX_N);
        return EXIT_FAILURE;
    }
    int max_rows = ctx.mode_f9 ? MAX_F9_ROWS : MAX_F3_ROWS;
    if (ctx.nrows < 1 || ctx.nrows > max_rows) {
        fprintf(stderr, "Error: nrows=%d out of range [1, %d]\n", ctx.nrows, max_rows);
        return EXIT_FAILURE;
    }
    if (n_threads < 1 || n_threads > MAX_THREADS) {
        fprintf(stderr, "Error: threads=%d out of range [1, %d]\n", n_threads, MAX_THREADS);
        return EXIT_FAILURE;
    }

    if (ctx.mode_f9) {
        int row[MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int j = 0; j < ctx.n; j++) {
                if (scanf("%d", &row[j]) != 1 || row[j] < 0 || row[j] > 8) {
                    fprintf(stderr, "Error: invalid GF(9) entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 9; sc++) {
                ctx.f9_mult[r][sc] = f9_row_scaled_to_vec(row, ctx.n, sc);
            }
        }
    } else {
        int xrow[MAX_N], zrow[MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int j = 0; j < ctx.n; j++) {
                if (scanf("%d", &xrow[j]) != 1 || xrow[j] < 0 || xrow[j] > 2) {
                    fprintf(stderr, "Error: invalid GF(3) X entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int j = 0; j < ctx.n; j++) {
                if (scanf("%d", &zrow[j]) != 1 || zrow[j] < 0 || zrow[j] > 2) {
                    fprintf(stderr, "Error: invalid GF(3) Z entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 3; sc++) {
                ctx.f3_mult[r][sc] = f3_row_scaled_to_vec(xrow, zrow, ctx.n, sc);
            }
        }
    }

    uint64_t total_hist[MAX_N + 1];
    memset(total_hist, 0, sizeof(total_hist));
    total_hist[0] = 1; /* zero codeword */

    uint64_t orbit_mult = ctx.mode_f9 ? 8 : 2;
    int max_leaf_rows = ctx.mode_f9 ? 2 : 4;
    int base = ctx.mode_f9 ? 9 : 3;

    for (int lead = 0; lead < ctx.nrows; lead++) {
        int rem = ctx.nrows - 1 - lead;
        int leaf_rows = (rem < max_leaf_rows) ? rem : max_leaf_rows;
        int rem_outer = rem - leaf_rows;

        build_leaf_table(&ctx, ctx.nrows - leaf_rows, leaf_rows);

        uint64_t total_outer = 1;
        for (int i = 0; i < rem_outer; i++) {
            total_outer *= (uint64_t)base;
        }

        ctx.lead = lead;
        ctx.rem_outer = rem_outer;
        ctx.total_outer = total_outer;

        /* Use threads when n_threads > 1 and there is nontrivial work (or on lead == 0 to exercise pthread path) */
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

            if (create_err != 0 || join_err != 0) {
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

    /* Verify exact total codeword count == base^nrows */
    uint64_t expected_total = 1;
    for (int i = 0; i < ctx.nrows; i++) {
        expected_total *= (uint64_t)base;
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
           ctx.mode_f9 ? "f9" : "f3", ctx.n, ctx.nrows, actual_total);
    for (int w = 0; w <= ctx.n; w++) {
        if (w > 0) putchar(',');
        printf("%" PRIu64, total_hist[w]);
    }
    printf("]}\n");
    return EXIT_SUCCESS;
}
