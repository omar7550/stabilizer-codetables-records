/*
 * Engine 1: Exact 128-Bit Binary (q=2) Stabilizer Weight Enumerator (Strict UBSan C11).
 *
 * Reads n (1..128), r (1..30), threads (1..16) from argv, and r lines of "X_bits Z_bits"
 * (each a 0/1 string of length n) from stdin.
 *
 * Independently verifies:
 *   1. Exact symplectic commutation:
 *        (popcount((x_i0 & z_j0) ^ (z_i0 & x_j0)) + popcount((x_i1 & z_j1) ^ (z_i1 & x_j1))) % 2 == 0.
 *   2. Exact GF(2) rank == r via Gaussian elimination over 2n columns.
 *   3. Exact enumeration of all 2^r stabilizer elements via 128-bit Gray-code XOR traversal,
 *      accumulating A[w] = #{g in S : wt_Pauli(g) = w} and checking sum(A) == 2^r and A[0] == 1.
 *
 * Fail-closed pthread handling: any pthread_create failure joins already-spawned
 * threads, logs to stderr, emits zero stdout, and exits non-zero.
 *
 * Compile:
 *   gcc -std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG \
 *       -fsanitize=undefined -fno-sanitize-recover=all -pthread \
 *       scripts/codetables_q2_phase8_macwilliams.c -o macwilliams
 */

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_N 128
#define MAX_R 30
#define MAX_THREADS 16

typedef struct {
    int n;
    int r;
    int inner_r;
    int thread_id;
    int n_threads;
    uint64_t prefix_start;
    uint64_t prefix_end;
    uint64_t x0[MAX_R];
    uint64_t x1[MAX_R];
    uint64_t z0[MAX_R];
    uint64_t z1[MAX_R];
    uint64_t counts[MAX_N + 1];
} worker_ctx_t;

static int parse_strict_int(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return -1;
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

static int read_bitstring_token(int n, uint64_t *out0, uint64_t *out1) {
    int ch;
    do {
        ch = getchar();
        if (ch == EOF || ch == '\r') return -1;
    } while (isspace((unsigned char)ch));

    uint64_t v0 = 0;
    uint64_t v1 = 0;
    int len = 0;
    while (ch != EOF && !isspace((unsigned char)ch)) {
        if (len >= n) return -1;
        if (ch == '1') {
            if (len < 64) {
                v0 |= (UINT64_C(1) << (unsigned)len);
            } else {
                v1 |= (UINT64_C(1) << (unsigned)(len - 64));
            }
        } else if (ch != '0') {
            return -1;
        }
        len++;
        ch = getchar();
    }
    if (ch == '\r' || len != n) return -1;
    *out0 = v0;
    *out1 = v1;
    return 0;
}

static int check_eof_strict(void) {
    int ch;
    while ((ch = getchar()) != EOF) {
        if (ch == '\r' || !isspace((unsigned char)ch)) return -1;
    }
    return 0;
}

static inline uint64_t get_col_bit(
    int n,
    int col,
    uint64_t x0,
    uint64_t x1,
    uint64_t z0,
    uint64_t z1
) {
    if (col < n) {
        return (col < 64) ? ((x0 >> (unsigned)col) & 1U) : ((x1 >> (unsigned)(col - 64)) & 1U);
    }
    int q = col - n;
    return (q < 64) ? ((z0 >> (unsigned)q) & 1U) : ((z1 >> (unsigned)(q - 64)) & 1U);
}

static int verify_symplectic_and_rank(
    int n,
    int r,
    const uint64_t *rx0,
    const uint64_t *rx1,
    const uint64_t *rz0,
    const uint64_t *rz1
) {
    for (int i = 0; i < r; i++) {
        for (int j = i + 1; j < r; j++) {
            uint64_t ov0 = (rx0[i] & rz0[j]) ^ (rz0[i] & rx0[j]);
            uint64_t ov1 = (rx1[i] & rz1[j]) ^ (rz1[i] & rx1[j]);
            int par = (__builtin_popcountll(ov0) + __builtin_popcountll(ov1)) & 1;
            if (par != 0) {
                fprintf(stderr, "Symplectic commutation failed for rows (%d, %d)\n", i, j);
                return -1;
            }
        }
    }

    uint64_t bx0[MAX_R], bx1[MAX_R], bz0[MAX_R], bz1[MAX_R];
    memcpy(bx0, rx0, (size_t)r * sizeof(uint64_t));
    memcpy(bx1, rx1, (size_t)r * sizeof(uint64_t));
    memcpy(bz0, rz0, (size_t)r * sizeof(uint64_t));
    memcpy(bz1, rz1, (size_t)r * sizeof(uint64_t));

    int row = 0;
    for (int col = 0; col < 2 * n && row < r; col++) {
        int piv = -1;
        for (int i = row; i < r; i++) {
            if (get_col_bit(n, col, bx0[i], bx1[i], bz0[i], bz1[i])) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != row) {
            uint64_t t;
            t = bx0[row]; bx0[row] = bx0[piv]; bx0[piv] = t;
            t = bx1[row]; bx1[row] = bx1[piv]; bx1[piv] = t;
            t = bz0[row]; bz0[row] = bz0[piv]; bz0[piv] = t;
            t = bz1[row]; bz1[row] = bz1[piv]; bz1[piv] = t;
        }
        for (int i = 0; i < r; i++) {
            if (i == row) continue;
            if (get_col_bit(n, col, bx0[i], bx1[i], bz0[i], bz1[i])) {
                bx0[i] ^= bx0[row];
                bx1[i] ^= bx1[row];
                bz0[i] ^= bz0[row];
                bz1[i] ^= bz1[row];
            }
        }
        row++;
    }
    if (row != r) {
        fprintf(stderr, "GF(2) rank check failed: got %d, expected %d\n", row, r);
        return -1;
    }
    return 0;
}

void *macwilliams_worker(void *arg) {
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    const int inner_r = ctx->inner_r;
    const int r = ctx->r;
    const int use_hi = (ctx->n > 64);
    const uint64_t inner_cnt = UINT64_C(1) << (unsigned)inner_r;
    uint64_t local[MAX_N + 1];
    memset(local, 0, sizeof(local));

    for (uint64_t pref = ctx->prefix_start; pref < ctx->prefix_end; pref++) {
        uint64_t px0 = 0, px1 = 0, pz0 = 0, pz1 = 0;
        for (int b = inner_r; b < r; b++) {
            if ((pref >> (unsigned)(b - inner_r)) & 1U) {
                px0 ^= ctx->x0[b];
                px1 ^= ctx->x1[b];
                pz0 ^= ctx->z0[b];
                pz1 ^= ctx->z1[b];
            }
        }

        if (!use_hi) {
            uint64_t cur_x0 = px0;
            uint64_t cur_z0 = pz0;
            local[__builtin_popcountll(cur_x0 | cur_z0)]++;
            for (uint64_t step = 1; step < inner_cnt; step++) {
                int bit = __builtin_ctzll(step);
                cur_x0 ^= ctx->x0[bit];
                cur_z0 ^= ctx->z0[bit];
                local[__builtin_popcountll(cur_x0 | cur_z0)]++;
            }
        } else {
            uint64_t cur_x0 = px0;
            uint64_t cur_x1 = px1;
            uint64_t cur_z0 = pz0;
            uint64_t cur_z1 = pz1;
            int wt0 = __builtin_popcountll(cur_x0 | cur_z0) + __builtin_popcountll(cur_x1 | cur_z1);
            local[wt0]++;
            for (uint64_t step = 1; step < inner_cnt; step++) {
                int bit = __builtin_ctzll(step);
                cur_x0 ^= ctx->x0[bit];
                cur_x1 ^= ctx->x1[bit];
                cur_z0 ^= ctx->z0[bit];
                cur_z1 ^= ctx->z1[bit];
                int wt = __builtin_popcountll(cur_x0 | cur_z0) + __builtin_popcountll(cur_x1 | cur_z1);
                local[wt]++;
            }
        }
    }

    memcpy(ctx->counts, local, sizeof(local));
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <n> <r> <threads>\n", argv[0]);
        return 2;
    }
    int n = 0, r = 0, threads = 0;
    if (parse_strict_int(argv[1], 1, MAX_N, &n) != 0 ||
        parse_strict_int(argv[2], 1, MAX_R, &r) != 0 ||
        r > n ||
        parse_strict_int(argv[3], 1, MAX_THREADS, &threads) != 0) {
        fprintf(stderr, "Invalid parameters: n=%s r=%s threads=%s\n", argv[1], argv[2], argv[3]);
        return 2;
    }

    uint64_t rx0[MAX_R], rx1[MAX_R], rz0[MAX_R], rz1[MAX_R];
    for (int i = 0; i < r; i++) {
        if (read_bitstring_token(n, &rx0[i], &rx1[i]) != 0 ||
            read_bitstring_token(n, &rz0[i], &rz1[i]) != 0) {
            fprintf(stderr, "Invalid bitstring on row %d\n", i);
            return 2;
        }
    }
    if (check_eof_strict() != 0) {
        fprintf(stderr, "Unexpected trailing input after generator matrix\n");
        return 2;
    }

    if (verify_symplectic_and_rank(n, r, rx0, rx1, rz0, rz1) != 0) {
        return 1;
    }

    int pref_bits = 0;
    while (pref_bits < r && (UINT64_C(1) << (unsigned)pref_bits) < (uint64_t)threads) {
        pref_bits++;
    }
    if (pref_bits + 2 <= r && threads > 1) {
        pref_bits += 2;
    }
    int inner_r = r - pref_bits;
    uint64_t total_prefixes = UINT64_C(1) << (unsigned)pref_bits;
    int actual_threads = threads;
    if ((uint64_t)actual_threads > total_prefixes) {
        actual_threads = (int)total_prefixes;
    }

    worker_ctx_t ctxs[MAX_THREADS];
    pthread_t tids[MAX_THREADS];
    int spawned = 0;

    for (int t = 0; t < actual_threads; t++) {
        memset(&ctxs[t], 0, sizeof(ctxs[t]));
        ctxs[t].n = n;
        ctxs[t].r = r;
        ctxs[t].inner_r = inner_r;
        ctxs[t].thread_id = t;
        ctxs[t].n_threads = actual_threads;
        ctxs[t].prefix_start = (total_prefixes * (uint64_t)t) / (uint64_t)actual_threads;
        ctxs[t].prefix_end = (total_prefixes * (uint64_t)(t + 1)) / (uint64_t)actual_threads;
        memcpy(ctxs[t].x0, rx0, (size_t)r * sizeof(uint64_t));
        memcpy(ctxs[t].x1, rx1, (size_t)r * sizeof(uint64_t));
        memcpy(ctxs[t].z0, rz0, (size_t)r * sizeof(uint64_t));
        memcpy(ctxs[t].z1, rz1, (size_t)r * sizeof(uint64_t));
    }

    if (actual_threads == 1) {
        macwilliams_worker(&ctxs[0]);
    } else {
        for (int t = 0; t < actual_threads; t++) {
            int rc = pthread_create(&tids[t], NULL, macwilliams_worker, &ctxs[t]);
            if (rc != 0) {
                fprintf(stderr, "pthread_create failed for macwilliams_worker (thread %d, rc=%d)\n", t, rc);
                int join_failed = 0;
                for (int j = 0; j < spawned; j++) {
                    int jrc = pthread_join(tids[j], NULL);
                    if (jrc != 0) {
                        fprintf(stderr, "pthread_join failed during cleanup for macwilliams_worker (thread %d, rc=%d)\n", j, jrc);
                        join_failed = 1;
                    }
                }
                if (join_failed) {
                    _Exit(3);
                }
                return 3;
            }
            spawned++;
        }
        int join_failed = 0;
        for (int t = 0; t < spawned; t++) {
            int rc = pthread_join(tids[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "pthread_join failed for macwilliams_worker (thread %d, rc=%d)\n", t, rc);
                join_failed = 1;
            }
        }
        if (join_failed) {
            _Exit(3);
        }
    }

    uint64_t A[MAX_N + 1];
    memset(A, 0, sizeof(A));
    uint64_t sum = 0;
    for (int t = 0; t < actual_threads; t++) {
        for (int w = 0; w <= n; w++) {
            A[w] += ctxs[t].counts[w];
            sum += ctxs[t].counts[w];
        }
    }

    const uint64_t expected = UINT64_C(1) << (unsigned)r;
    if (sum != expected || A[0] != 1) {
        fprintf(stderr, "Weight enumerator invariant failed: sum=%" PRIu64 " expected=%" PRIu64 " A[0]=%" PRIu64 "\n",
                sum, expected, A[0]);
        return 4;
    }

    int min_stab_wt = 0;
    for (int w = 1; w <= n; w++) {
        if (A[w] > 0) {
            min_stab_wt = w;
            break;
        }
    }

    printf("{\"n\":%d,\"r\":%d,\"k\":%d,\"total\":%" PRIu64 ",\"min_stab_wt\":%d,\"A\":[",
           n, r, n - r, sum, min_stab_wt);
    for (int w = 0; w <= n; w++) {
        printf("%s%" PRIu64, (w ? "," : ""), A[w]);
    }
    printf("]}\n");
    return 0;
}
