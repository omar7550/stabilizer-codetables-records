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
 * Exact bit-sliced septenary stabilizer weight enumerator (Engine 1).
 *
 * Supports:
 *   - f7 mode:  arbitrary GF(7)-additive symplectic stabilizer matrix H in GF(7)^{s x 2n}
 *               (n <= 64, 1 <= s <= 15). Exploits GF(7)* projective scaling (orbit size 6)
 *               and computes exact A_0..A_n summing to 7^s.
 *   - f49 mode: GF(49)-linear Hermitian self-orthogonal generator matrix G in GF(49)^{r x n}
 *               (n <= 64, 1 <= r <= 8), with u = a + 7*b representing a + b*i in
 *               GF(7)[i]/(i^2 + 1). Exploits GF(49)* projective scaling (orbit size 48)
 *               and computes exact A_0..A_n summing to 49^r.
 *
 * Precondition: the input rows must have full row rank over GF(7) (f7 mode) or
 * GF(49) (f49 mode); otherwise the histogram counts linear-combination coefficient
 * tuples (multiplicity > 1 per codeword) rather than distinct stabilizer elements.
 * certify_codetables_q7.py enforces full rank and isotropy before invoking Engine 1.
 *
 * Bit-sliced representation of GF(7)^n using exact 3-bit one's-complement arithmetic (7 = 2^3 - 1):
 *   Each coordinate is stored as (b0, b1, b2) where value = b0 + 2*b1 + 4*b2 in {0..7},
 *   with both 0 (000) and 7 (111) representing 0 mod 7.
 *   For any a, b in {0..7}, 3-bit addition with end-around carry c2 produces r in {0..7}
 *   satisfying r == (a + b) (mod 7).
 *   A coordinate is nonzero mod 7 iff (r0 ^ r1) | (r1 ^ r2) == 1.
 *   Symplectic weight of (x, z) is popcount(nz(x) | nz(z)).
 */

#define MAX_N 64
#define MAX_F7_ROWS 15
#define MAX_F49_ROWS 8
#define MAX_THREADS 16
#define LEAF_COMBOS 2401 /* 49^2 == 7^4 == 2401 */

typedef struct {
    uint64_t x0, x1, x2;
    uint64_t z0, z1, z2;
} Vec64;

static inline Vec64 vec_zero(void) {
    Vec64 v = {0, 0, 0, 0, 0, 0};
    return v;
}

static inline Vec64 vec_add(Vec64 a, Vec64 b) {
    Vec64 c;
    {
        uint64_t s0 = a.x0 ^ b.x0;
        uint64_t c0 = a.x0 & b.x0;
        uint64_t p1 = a.x1 ^ b.x1;
        uint64_t s1 = p1 ^ c0;
        uint64_t c1 = (a.x1 & b.x1) | (p1 & c0);
        uint64_t p2 = a.x2 ^ b.x2;
        uint64_t s2 = p2 ^ c1;
        uint64_t c2 = (a.x2 & b.x2) | (p2 & c1);
        c.x0 = s0 ^ c2;
        uint64_t k0 = s0 & c2;
        c.x1 = s1 ^ k0;
        uint64_t k1 = s1 & k0;
        c.x2 = s2 ^ k1;
    }
    {
        uint64_t s0 = a.z0 ^ b.z0;
        uint64_t c0 = a.z0 & b.z0;
        uint64_t p1 = a.z1 ^ b.z1;
        uint64_t s1 = p1 ^ c0;
        uint64_t c1 = (a.z1 & b.z1) | (p1 & c0);
        uint64_t p2 = a.z2 ^ b.z2;
        uint64_t s2 = p2 ^ c1;
        uint64_t c2 = (a.z2 & b.z2) | (p2 & c1);
        c.z0 = s0 ^ c2;
        uint64_t k0 = s0 & c2;
        c.z1 = s1 ^ k0;
        uint64_t k1 = s1 & k0;
        c.z2 = s2 ^ k1;
    }
    return c;
}

static inline int vec_add_weight(Vec64 a, Vec64 b) {
    uint64_t nzx, nzz;
    {
        uint64_t s0 = a.x0 ^ b.x0;
        uint64_t c0 = a.x0 & b.x0;
        uint64_t p1 = a.x1 ^ b.x1;
        uint64_t s1 = p1 ^ c0;
        uint64_t c1 = (a.x1 & b.x1) | (p1 & c0);
        uint64_t p2 = a.x2 ^ b.x2;
        uint64_t s2 = p2 ^ c1;
        uint64_t c2 = (a.x2 & b.x2) | (p2 & c1);
        uint64_t r0 = s0 ^ c2;
        uint64_t k0 = s0 & c2;
        uint64_t r1 = s1 ^ k0;
        uint64_t r2 = s2 ^ (s1 & k0);
        nzx = (r0 ^ r1) | (r1 ^ r2);
    }
    {
        uint64_t s0 = a.z0 ^ b.z0;
        uint64_t c0 = a.z0 & b.z0;
        uint64_t p1 = a.z1 ^ b.z1;
        uint64_t s1 = p1 ^ c0;
        uint64_t c1 = (a.z1 & b.z1) | (p1 & c0);
        uint64_t p2 = a.z2 ^ b.z2;
        uint64_t s2 = p2 ^ c1;
        uint64_t c2 = (a.z2 & b.z2) | (p2 & c1);
        uint64_t r0 = s0 ^ c2;
        uint64_t k0 = s0 & c2;
        uint64_t r1 = s1 ^ k0;
        uint64_t r2 = s2 ^ (s1 & k0);
        nzz = (r0 ^ r1) | (r1 ^ r2);
    }
    return __builtin_popcountll(nzx | nzz);
}

/* GF(49) = GF(7)[i]/(i^2 + 1), element code = a + 7*b, a,b in {0..6} */
static inline int f49_mul(int u, int v) {
    int a = u % 7, b = u / 7;
    int c = v % 7, d = v / 7;
    int re = (a * c - b * d) % 7;
    int im = (a * d + b * c) % 7;
    if (re < 0) re += 7;
    if (im < 0) im += 7;
    return re + 7 * im;
}

static inline Vec64 f49_row_scaled_to_vec(const int *row, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int val = f49_mul(row[j], scalar);
        int x = val % 7;
        int z = val / 7;
        uint64_t bit = UINT64_C(1) << (unsigned)j;
        if (x & 1) v.x0 |= bit;
        if (x & 2) v.x1 |= bit;
        if (x & 4) v.x2 |= bit;
        if (z & 1) v.z0 |= bit;
        if (z & 2) v.z1 |= bit;
        if (z & 4) v.z2 |= bit;
    }
    return v;
}

static inline Vec64 f7_row_scaled_to_vec(const int *xrow, const int *zrow, int n, int scalar) {
    Vec64 v = vec_zero();
    for (int j = 0; j < n; j++) {
        int x = (xrow[j] * scalar) % 7;
        int z = (zrow[j] * scalar) % 7;
        uint64_t bit = UINT64_C(1) << (unsigned)j;
        if (x & 1) v.x0 |= bit;
        if (x & 2) v.x1 |= bit;
        if (x & 4) v.x2 |= bit;
        if (z & 1) v.z0 |= bit;
        if (z & 2) v.z1 |= bit;
        if (z & 4) v.z2 |= bit;
    }
    return v;
}

typedef struct {
    int mode_f49; /* 1 = f49, 0 = f7 */
    int n;
    int nrows; /* r in f49 mode, s in f7 mode */
    int leaf_count; /* up to 2401 */
    Vec64 leaf_tbl[LEAF_COMBOS];
    Vec64 f49_mult[MAX_F49_ROWS][49];
    Vec64 f7_mult[MAX_F7_ROWS][7];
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
    int base = ctx->mode_f49 ? 49 : 7;
    Vec64 lead_vec = ctx->mode_f49 ? ctx->f49_mult[lead][1] : ctx->f7_mult[lead][1];

    uint64_t total = ctx->total_outer;
    uint64_t start = (total * (uint64_t)wa->worker_id) / (uint64_t)wa->num_workers;
    uint64_t end = (total * (uint64_t)(wa->worker_id + 1)) / (uint64_t)wa->num_workers;

    if (start >= end) {
        wa->items_processed = 0;
        wa->completed = 1;
        return NULL;
    }

    int digits[MAX_F7_ROWS];
    Vec64 prefix[MAX_F7_ROWS + 1];
    uint64_t tmp = start;
    for (int d = rem_outer - 1; d >= 0; d--) {
        digits[d] = (int)(tmp % (uint64_t)base);
        tmp /= (uint64_t)base;
    }

    prefix[0] = lead_vec;
    for (int d = 0; d < rem_outer; d++) {
        int row_idx = lead + 1 + d;
        Vec64 addv = ctx->mode_f49 ? ctx->f49_mult[row_idx][digits[d]] : ctx->f7_mult[row_idx][digits[d]];
        prefix[d + 1] = vec_add(prefix[d], addv);
    }

    const Vec64 *leaf = ctx->leaf_tbl;
    int leaf_cnt = ctx->leaf_count;

    for (uint64_t idx = start; idx < end; idx++) {
        if ((idx & 255U) == 0 && atomic_load_explicit(&ctx->abort_flag, memory_order_relaxed)) {
            return NULL;
        }
        Vec64 cur = prefix[rem_outer];
        for (int j = 0; j < leaf_cnt; j++) {
            local_hist[vec_add_weight(cur, leaf[j])]++;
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
                Vec64 addv = ctx->mode_f49 ? ctx->f49_mult[row_idx][digits[d]] : ctx->f7_mult[row_idx][digits[d]];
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
    int base = ctx->mode_f49 ? 49 : 7;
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
                Vec64 addv = ctx->mode_f49 ? ctx->f49_mult[start_row + i][digit]
                                           : ctx->f7_mult[start_row + i][digit];
                v = vec_add(v, addv);
            }
        }
        ctx->leaf_tbl[idx] = v;
    }
}

static int parse_strict_int(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return -1;
    errno = 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return -1;
    if (val < (long)min_v || val > (long)max_v) return -1;
    *out = (int)val;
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
    return parse_strict_int(buf, min_v, max_v, out);
}

static int check_eof_strict(FILE *fp) {
    int c;
    do {
        c = fgetc(fp);
        if (c == EOF) return 0;
    } while (isspace((unsigned char)c));
    return -1;
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s <f7|f49> <n> <nrows> <threads>\n", prog);
    fprintf(stderr, "Reads nrows lines from stdin:\n");
    fprintf(stderr, "  f49 mode: n integers in 0..48 per line (a + 7*b)\n");
    fprintf(stderr, "  f7 mode:  2*n integers in 0..6 per line (x_0..x_{n-1} z_0..z_{n-1})\n");
}

int main(int argc, char **argv) {
    if (argc != 5) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    SharedCtx *ctx = (SharedCtx *)calloc(1, sizeof(SharedCtx));
    if (!ctx) {
        fprintf(stderr, "Error: out of memory allocating SharedCtx\n");
        return EXIT_FAILURE;
    }
    atomic_init(&ctx->abort_flag, 0);

    if (strcmp(argv[1], "f49") == 0) {
        ctx->mode_f49 = 1;
    } else if (strcmp(argv[1], "f7") == 0) {
        ctx->mode_f49 = 0;
    } else {
        fprintf(stderr, "Error: mode must be 'f7' or 'f49'\n");
        free(ctx);
        return EXIT_FAILURE;
    }

    int max_rows = ctx->mode_f49 ? MAX_F49_ROWS : MAX_F7_ROWS;
    int n_threads = 0;
    if (parse_strict_int(argv[2], 1, MAX_N, &ctx->n) != 0) {
        fprintf(stderr, "Error: invalid n='%s' (expected integer in [1, %d])\n", argv[2], MAX_N);
        free(ctx);
        return EXIT_FAILURE;
    }
    if (parse_strict_int(argv[3], 1, max_rows, &ctx->nrows) != 0) {
        fprintf(stderr, "Error: invalid nrows='%s' (expected integer in [1, %d])\n", argv[3], max_rows);
        free(ctx);
        return EXIT_FAILURE;
    }
    if (parse_strict_int(argv[4], 1, MAX_THREADS, &n_threads) != 0) {
        fprintf(stderr, "Error: invalid threads='%s' (expected integer in [1, %d])\n", argv[4], MAX_THREADS);
        free(ctx);
        return EXIT_FAILURE;
    }

    if (ctx->mode_f49) {
        int row[MAX_N];
        for (int r = 0; r < ctx->nrows; r++) {
            for (int j = 0; j < ctx->n; j++) {
                if (read_int_token(stdin, 0, 48, &row[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(49) entry at row %d col %d\n", r, j);
                    free(ctx);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 49; sc++) {
                ctx->f49_mult[r][sc] = f49_row_scaled_to_vec(row, ctx->n, sc);
            }
        }
    } else {
        int xrow[MAX_N], zrow[MAX_N];
        for (int r = 0; r < ctx->nrows; r++) {
            for (int j = 0; j < ctx->n; j++) {
                if (read_int_token(stdin, 0, 6, &xrow[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(7) X entry at row %d col %d\n", r, j);
                    free(ctx);
                    return EXIT_FAILURE;
                }
            }
            for (int j = 0; j < ctx->n; j++) {
                if (read_int_token(stdin, 0, 6, &zrow[j]) != 0) {
                    fprintf(stderr, "Error: invalid GF(7) Z entry at row %d col %d\n", r, j);
                    free(ctx);
                    return EXIT_FAILURE;
                }
            }
            for (int sc = 0; sc < 7; sc++) {
                ctx->f7_mult[r][sc] = f7_row_scaled_to_vec(xrow, zrow, ctx->n, sc);
            }
        }
    }
    if (check_eof_strict(stdin) != 0) {
        fprintf(stderr, "Error: unexpected trailing data on stdin\n");
        free(ctx);
        return EXIT_FAILURE;
    }

    uint64_t total_hist[MAX_N + 1];
    memset(total_hist, 0, sizeof(total_hist));
    total_hist[0] = 1; /* zero codeword */

    uint64_t orbit_mult = ctx->mode_f49 ? 48 : 6;
    int max_leaf_rows = ctx->mode_f49 ? 2 : 4;
    int base = ctx->mode_f49 ? 49 : 7;

    for (int lead = 0; lead < ctx->nrows; lead++) {
        int rem = ctx->nrows - 1 - lead;
        int leaf_rows = (rem < max_leaf_rows) ? rem : max_leaf_rows;
        int rem_outer = rem - leaf_rows;

        build_leaf_table(ctx, ctx->nrows - leaf_rows, leaf_rows);

        uint64_t total_outer = 1;
        for (int i = 0; i < rem_outer; i++) {
            total_outer *= (uint64_t)base;
        }

        ctx->lead = lead;
        ctx->rem_outer = rem_outer;
        ctx->total_outer = total_outer;

        int use_threads = (n_threads > 1 && (total_outer >= (uint64_t)n_threads || lead == 0)) ? n_threads : 1;
        if (use_threads == 1) {
            WorkerArg wa;
            memset(&wa, 0, sizeof(wa));
            wa.ctx = ctx;
            wa.worker_id = 0;
            wa.num_workers = 1;
            macwilliams_worker(&wa);
            if (!wa.completed || wa.items_processed != total_outer) {
                fprintf(stderr, "Error: single-thread accounting mismatch at lead=%d\n", lead);
                free(ctx);
                return EXIT_FAILURE;
            }
            for (int w = 0; w <= ctx->n; w++) {
                total_hist[w] += wa.hist[w] * orbit_mult;
            }
        } else {
            pthread_t tids[MAX_THREADS];
            WorkerArg wargs[MAX_THREADS];
            int created = 0;
            int create_err = 0;

            for (int t = 0; t < use_threads; t++) {
                memset(&wargs[t], 0, sizeof(wargs[t]));
                wargs[t].ctx = ctx;
                wargs[t].worker_id = t;
                wargs[t].num_workers = use_threads;
                int rc = pthread_create(&tids[t], NULL, macwilliams_worker, &wargs[t]);
                if (rc != 0) {
                    fprintf(stderr, "Error: pthread_create failed for macwilliams_worker %d: %s (errno=%d)\n",
                            t, strerror(rc), rc);
                    atomic_store_explicit(&ctx->abort_flag, 1, memory_order_relaxed);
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
                /* Retain shared ctx and stack wargs until process exit if a worker could not be joined. */
                fflush(stderr);
                exit(EXIT_FAILURE);
            }
            if (create_err != 0) {
                free(ctx);
                return EXIT_FAILURE;
            }

            uint64_t sum_items = 0;
            for (int t = 0; t < use_threads; t++) {
                if (!wargs[t].completed) {
                    fprintf(stderr, "Error: worker %d did not set completed flag\n", t);
                    free(ctx);
                    return EXIT_FAILURE;
                }
                sum_items += wargs[t].items_processed;
                for (int w = 0; w <= ctx->n; w++) {
                    total_hist[w] += wargs[t].hist[w] * orbit_mult;
                }
            }
            if (sum_items != total_outer) {
                fprintf(stderr, "Error: worker item accounting mismatch (%" PRIu64 " != %" PRIu64 ")\n",
                        sum_items, total_outer);
                free(ctx);
                return EXIT_FAILURE;
            }
        }
    }

    uint64_t expected_total = 1;
    for (int i = 0; i < ctx->nrows; i++) {
        expected_total *= (uint64_t)base;
    }
    uint64_t actual_total = 0;
    for (int w = 0; w <= ctx->n; w++) {
        actual_total += total_hist[w];
    }
    if (actual_total != expected_total) {
        fprintf(stderr, "Error: total codeword count %" PRIu64 " != expected %" PRIu64 "\n",
                actual_total, expected_total);
        free(ctx);
        return EXIT_FAILURE;
    }

    printf("{\"mode\":\"%s\",\"n\":%d,\"nrows\":%d,\"total\":%" PRIu64 ",\"A\":[",
           ctx->mode_f49 ? "f49" : "f7", ctx->n, ctx->nrows, actual_total);
    for (int w = 0; w <= ctx->n; w++) {
        if (w > 0) putchar(',');
        printf("%" PRIu64, total_hist[w]);
    }
    printf("]}\n");
    free(ctx);
    return EXIT_SUCCESS;
}
