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
 * Exact bit-sliced quinary stabilizer weight enumerator (Engine 1).
 *
 * Supports:
 *   - f5 mode:  arbitrary GF(5)-additive symplectic stabilizer matrix H in GF(5)^{s x 2n}
 *               (n <= 64, 1 <= s <= 20). Computes exact A_0..A_n summing to 5^s.
 *   - f25 mode: GF(25)-linear Hermitian self-orthogonal generator matrix G in GF(25)^{r x n}
 *               (n <= 64, 1 <= r <= 10), where v = a + 5*b represents a + b*w in
 *               GF(5)[w]/(w^2 - 2). Exploits GF(25)* projective scaling (orbit size 24)
 *               and computes exact A_0..A_n summing to 25^r.
 *
 * Bit-sliced representation of GF(5)^n (3 bitplanes per X and Z component):
 *   0 -> (0,0,0), 1 -> (1,0,0), 2 -> (0,1,0), 3 -> (1,1,0), 4 -> (0,0,1).
 *
 * Weight of (cur + leaf[j]) uses pre-negated leaf_neg[j] = -leaf[j] (mod 5):
 *   (cur + leaf[j])_i != 0 (mod 5)  <=>  cur_i != leaf_neg[j]_i,
 * so symplectic weight is popcount of 6 XORs and 5 ORs with zero carry logic.
 */

#define MAX_N 64
#define MAX_F5_ROWS 20
#define MAX_F25_ROWS 10
#define MAX_THREADS 16
#define LEAF_COMBOS 625 /* 25^2 = 5^4 */

typedef struct {
    uint64_t x0, x1, x2;
    uint64_t z0, z1, z2;
} Vec64;

static inline Vec64 vec_zero(void) {
    Vec64 v = {0, 0, 0, 0, 0, 0};
    return v;
}

static inline void gf5_add_planes(uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t b0, uint64_t b1, uint64_t b2,
                                  uint64_t *r0, uint64_t *r1, uint64_t *r2) {
    uint64_t s0 = a0 ^ b0;
    uint64_t c0 = a0 & b0;
    uint64_t ax1 = a1 ^ b1;
    uint64_t s1 = ax1 ^ c0;
    uint64_t c1 = (a1 & b1) | (c0 & ax1);
    uint64_t ax2 = a2 ^ b2;
    uint64_t s2 = ax2 ^ c1;
    uint64_t c2 = (a2 & b2) | (c1 & ax2);
    uint64_t ge5 = c2 | (s2 & (s1 | s0));
    *r0 = s0 ^ ge5;
    uint64_t k0 = s0 & ge5;
    *r1 = s1 ^ ge5 ^ k0;
    *r2 = s2 & ~ge5;
}

static inline Vec64 vec_add(Vec64 a, Vec64 b) {
    Vec64 c;
    gf5_add_planes(a.x0, a.x1, a.x2, b.x0, b.x1, b.x2, &c.x0, &c.x1, &c.x2);
    gf5_add_planes(a.z0, a.z1, a.z2, b.z0, b.z1, b.z2, &c.z0, &c.z1, &c.z2);
    return c;
}

static inline Vec64 vec_neg(Vec64 a) {
    Vec64 c;
    c.x0 = a.x2 | (a.x1 & ~a.x0);
    c.x1 = a.x1;
    c.x2 = a.x0 & ~a.x1;
    c.z0 = a.z2 | (a.z1 & ~a.z0);
    c.z1 = a.z1;
    c.z2 = a.z0 & ~a.z1;
    return c;
}

static inline int vec_diff_weight(Vec64 a, Vec64 neg_b) {
    uint64_t nz = (a.x0 ^ neg_b.x0) | (a.x1 ^ neg_b.x1) | (a.x2 ^ neg_b.x2)
                | (a.z0 ^ neg_b.z0) | (a.z1 ^ neg_b.z1) | (a.z2 ^ neg_b.z2);
    return __builtin_popcountll(nz);
}

/* GF(25) = GF(5)[w]/(w^2 - 2), element code = a + 5*b (a,b in 0..4) */
static inline int f25_mul(int u, int v) {
    int a = u % 5, b = u / 5;
    int c = v % 5, d = v / 5;
    int re = (a * c + 2 * b * d) % 5;
    int im = (a * d + b * c) % 5;
    return re + 5 * im;
}

static inline void set_coord(Vec64 *v, int j, int x, int z) {
    uint64_t bit = UINT64_C(1) << (unsigned)j;
    if (x & 1) v->x0 |= bit;
    if (x & 2) v->x1 |= bit;
    if (x & 4) v->x2 |= bit;
    if (z & 1) v->z0 |= bit;
    if (z & 2) v->z1 |= bit;
    if (z & 4) v->z2 |= bit;
}

static inline Vec64 f25_row_scaled_to_vec(const int *row, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int val = f25_mul(row[j], scalar);
        set_coord(&v, j, val % 5, val / 5);
    }
    return v;
}

static inline Vec64 f5_row_scaled_to_vec(const int *xrow, const int *zrow, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        set_coord(&v, j, (xrow[j] * scalar) % 5, (zrow[j] * scalar) % 5);
    }
    return v;
}

static int parse_int_strict(const char *s, int lo, int hi, int *out) {
    if (!s || *s == '\0') return -1;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < (long)lo || v > (long)hi) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static int read_int_token(FILE *fp, int lo, int hi, int *out) {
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
    return parse_int_strict(buf, lo, hi, out);
}

static int check_eof_strict(FILE *fp) {
    int c;
    do {
        c = fgetc(fp);
        if (c == EOF) return 0;
    } while (isspace((unsigned char)c));
    return -1;
}

typedef struct {
    int mode_f25; /* 1 = f25, 0 = f5 */
    int n;
    int nrows; /* r in f25 mode, s in f5 mode */
    int leaf_count;
    Vec64 leaf_neg_tbl[LEAF_COMBOS];
    Vec64 f25_mult[MAX_F25_ROWS][25];
    Vec64 f5_mult[MAX_F5_ROWS][5];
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
    int base = ctx->mode_f25 ? 25 : 5;
    Vec64 lead_vec = ctx->mode_f25 ? ctx->f25_mult[lead][1] : ctx->f5_mult[lead][1];

    uint64_t total = ctx->total_outer;
    uint64_t start = (total * (uint64_t)wa->worker_id) / (uint64_t)wa->num_workers;
    uint64_t end = (total * (uint64_t)(wa->worker_id + 1)) / (uint64_t)wa->num_workers;

    if (start >= end) {
        wa->items_processed = 0;
        wa->completed = 1;
        return NULL;
    }

    int digits[MAX_F5_ROWS];
    Vec64 prefix[MAX_F5_ROWS + 1];
    uint64_t tmp = start;
    for (int d = rem_outer - 1; d >= 0; d--) {
        digits[d] = (int)(tmp % (uint64_t)base);
        tmp /= (uint64_t)base;
    }

    prefix[0] = lead_vec;
    for (int d = 0; d < rem_outer; d++) {
        int row_idx = lead + 1 + d;
        Vec64 addv = ctx->mode_f25 ? ctx->f25_mult[row_idx][digits[d]]
                                   : ctx->f5_mult[row_idx][digits[d]];
        prefix[d + 1] = vec_add(prefix[d], addv);
    }

    const Vec64 *leaf_neg = ctx->leaf_neg_tbl;
    int leaf_cnt = ctx->leaf_count;

    for (uint64_t idx = start; idx < end; idx++) {
        if ((idx & 4095U) == 0 && atomic_load_explicit(&ctx->abort_flag, memory_order_relaxed)) {
            return NULL;
        }
        Vec64 cur = prefix[rem_outer];
        for (int j = 0; j < leaf_cnt; j++) {
            local_hist[vec_diff_weight(cur, leaf_neg[j])]++;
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
                Vec64 addv = ctx->mode_f25 ? ctx->f25_mult[row_idx][digits[d]]
                                           : ctx->f5_mult[row_idx][digits[d]];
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
    int base = ctx->mode_f25 ? 25 : 5;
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
                Vec64 addv = ctx->mode_f25 ? ctx->f25_mult[start_row + i][digit]
                                           : ctx->f5_mult[start_row + i][digit];
                v = vec_add(v, addv);
            }
        }
        ctx->leaf_neg_tbl[idx] = vec_neg(v);
    }
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s <f5|f25> <n> <nrows> <threads>\n", prog);
    fprintf(stderr, "Reads nrows lines from stdin:\n");
    fprintf(stderr, "  f25 mode: n integers in 0..24 per line (a + 5*b in GF(5)[w]/(w^2-2))\n");
    fprintf(stderr, "  f5  mode: 2*n integers in 0..4 per line (x_0..x_{n-1} z_0..z_{n-1})\n");
}

int main(int argc, char **argv) {
    if (argc != 5) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    SharedCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    atomic_init(&ctx.abort_flag, 0);

    if (strcmp(argv[1], "f25") == 0) {
        ctx.mode_f25 = 1;
    } else if (strcmp(argv[1], "f5") == 0) {
        ctx.mode_f25 = 0;
    } else {
        fprintf(stderr, "Error: mode must be 'f5' or 'f25'\n");
        return EXIT_FAILURE;
    }

    int n_threads = 0;
    int max_rows = ctx.mode_f25 ? MAX_F25_ROWS : MAX_F5_ROWS;
    if (parse_int_strict(argv[2], 1, MAX_N, &ctx.n) != 0) {
        fprintf(stderr, "Error: invalid n '%s' (expected 1..%d)\n", argv[2], MAX_N);
        return EXIT_FAILURE;
    }
    if (parse_int_strict(argv[3], 1, max_rows, &ctx.nrows) != 0) {
        fprintf(stderr, "Error: invalid nrows '%s' (expected 1..%d)\n", argv[3], max_rows);
        return EXIT_FAILURE;
    }
    if (parse_int_strict(argv[4], 1, MAX_THREADS, &n_threads) != 0) {
        fprintf(stderr, "Error: invalid threads '%s' (expected 1..%d)\n", argv[4], MAX_THREADS);
        return EXIT_FAILURE;
    }

    if (ctx.mode_f25) {
        int row[MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int j = 0; j < ctx.n; j++) {
                if (read_int_token(stdin, 0, 24, &row[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(25) entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 25; sc++) {
                ctx.f25_mult[r][sc] = f25_row_scaled_to_vec(row, ctx.n, sc);
            }
        }
    } else {
        int xrow[MAX_N], zrow[MAX_N];
        for (int r = 0; r < ctx.nrows; r++) {
            for (int j = 0; j < ctx.n; j++) {
                if (read_int_token(stdin, 0, 4, &xrow[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(5) X entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int j = 0; j < ctx.n; j++) {
                if (read_int_token(stdin, 0, 4, &zrow[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(5) Z entry at row %d col %d\n", r, j);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 5; sc++) {
                ctx.f5_mult[r][sc] = f5_row_scaled_to_vec(xrow, zrow, ctx.n, sc);
            }
        }
    }
    if (check_eof_strict(stdin) != 0) {
        fprintf(stderr, "Error: unexpected trailing data on stdin\n");
        return EXIT_FAILURE;
    }

    uint64_t total_hist[MAX_N + 1];
    memset(total_hist, 0, sizeof(total_hist));
    total_hist[0] = 1; /* zero codeword */

    uint64_t orbit_mult = ctx.mode_f25 ? 24 : 4;
    int max_leaf_rows = ctx.mode_f25 ? 2 : 4;
    int base = ctx.mode_f25 ? 25 : 5;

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

        /* Use threads when n_threads > 1 and there is nontrivial work (or lead == 0 to exercise pthread path) */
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
                    atomic_store_explicit(&ctx.abort_flag, 1, memory_order_relaxed);
                    join_err = jrc;
                }
            }

            if (join_err != 0) {
                /* Retain stack-backed ctx and wargs until process exit if a worker could not be joined. */
                fflush(stderr);
                exit(EXIT_FAILURE);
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
           ctx.mode_f25 ? "f25" : "f5", ctx.n, ctx.nrows, actual_total);
    for (int w = 0; w <= ctx.n; w++) {
        if (w > 0) putchar(',');
        printf("%" PRIu64, total_hist[w]);
    }
    printf("]}\n");
    return EXIT_SUCCESS;
}
