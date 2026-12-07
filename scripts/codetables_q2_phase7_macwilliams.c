/*
 * Engine 1: Exact Binary (q=2) Stabilizer Weight Enumerator (Strict UBSan C11).
 *
 * Reads n (1..64), r (1..30), threads (1..16) from argv, and r lines of "X_bits Z_bits"
 * (each a 0/1 string of length n) from stdin.
 *
 * Independently verifies:
 *   1. Exact symplectic commutation: popcount((x_i & z_j) ^ (z_i & x_j)) % 2 == 0.
 *   2. Exact GF(2) rank == r via Gaussian elimination over 2n columns.
 *   3. Exact enumeration of all 2^r stabilizer elements via Gray-code XOR traversal,
 *      accumulating A[w] = #{g in S : wt_Pauli(g) = w} and checking sum(A) == 2^r.
 *
 * Fail-closed pthread handling: any pthread_create failure joins already-spawned
 * threads, logs to stderr, emits zero stdout, and exits non-zero.
 *
 * Compile:
 *   gcc -std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG \
 *       -fsanitize=undefined -fno-sanitize-recover=all -pthread \
 *       scripts/codetables_q2_phase7_macwilliams.c -o macwilliams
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

#define MAX_N 64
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
    uint64_t x_rows[MAX_R];
    uint64_t z_rows[MAX_R];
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

static int read_bitstring_token(int n, uint64_t *out) {
    int ch;
    do {
        ch = getchar();
        if (ch == EOF) return -1;
    } while (isspace((unsigned char)ch));

    uint64_t v = 0;
    int len = 0;
    while (ch != EOF && !isspace((unsigned char)ch)) {
        if (len >= n) return -1;
        if (ch == '1') {
            v |= (UINT64_C(1) << (unsigned)len);
        } else if (ch != '0') {
            return -1;
        }
        len++;
        ch = getchar();
    }
    if (len != n) return -1;
    *out = v;
    return 0;
}

static int check_eof_strict(void) {
    int ch;
    while ((ch = getchar()) != EOF) {
        if (!isspace((unsigned char)ch)) return -1;
    }
    return 0;
}

static int verify_symplectic_and_rank(int n, int r, const uint64_t *rx, const uint64_t *rz) {
    for (int i = 0; i < r; i++) {
        for (int j = i + 1; j < r; j++) {
            uint64_t overlap = (rx[i] & rz[j]) ^ (rz[i] & rx[j]);
            if (__builtin_popcountll(overlap) & 1) {
                fprintf(stderr, "Symplectic commutation failed for rows (%d, %d)\n", i, j);
                return -1;
            }
        }
    }

    uint64_t bx[MAX_R];
    uint64_t bz[MAX_R];
    memcpy(bx, rx, (size_t)r * sizeof(uint64_t));
    memcpy(bz, rz, (size_t)r * sizeof(uint64_t));

    int row = 0;
    for (int col = 0; col < 2 * n && row < r; col++) {
        int piv = -1;
        for (int i = row; i < r; i++) {
            uint64_t bit = (col < n) ? ((bx[i] >> col) & 1U) : ((bz[i] >> (col - n)) & 1U);
            if (bit) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != row) {
            uint64_t tx = bx[row]; bx[row] = bx[piv]; bx[piv] = tx;
            uint64_t tz = bz[row]; bz[row] = bz[piv]; bz[piv] = tz;
        }
        for (int i = 0; i < r; i++) {
            if (i == row) continue;
            uint64_t bit = (col < n) ? ((bx[i] >> col) & 1U) : ((bz[i] >> (col - n)) & 1U);
            if (bit) {
                bx[i] ^= bx[row];
                bz[i] ^= bz[row];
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
    const uint64_t inner_cnt = UINT64_C(1) << inner_r;
    uint64_t local[MAX_N + 1];
    memset(local, 0, sizeof(local));

    for (uint64_t pref = ctx->prefix_start; pref < ctx->prefix_end; pref++) {
        uint64_t px = 0;
        uint64_t pz = 0;
        for (int b = inner_r; b < r; b++) {
            if ((pref >> (b - inner_r)) & 1U) {
                px ^= ctx->x_rows[b];
                pz ^= ctx->z_rows[b];
            }
        }

        uint64_t cur_x = px;
        uint64_t cur_z = pz;
        local[__builtin_popcountll(cur_x | cur_z)]++;

        for (uint64_t step = 1; step < inner_cnt; step++) {
            int bit = __builtin_ctzll(step);
            cur_x ^= ctx->x_rows[bit];
            cur_z ^= ctx->z_rows[bit];
            local[__builtin_popcountll(cur_x | cur_z)]++;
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

    uint64_t rx[MAX_R];
    uint64_t rz[MAX_R];
    for (int i = 0; i < r; i++) {
        if (read_bitstring_token(n, &rx[i]) != 0 || read_bitstring_token(n, &rz[i]) != 0) {
            fprintf(stderr, "Invalid bitstring on row %d\n", i);
            return 2;
        }
    }
    if (check_eof_strict() != 0) {
        fprintf(stderr, "Unexpected trailing input after generator matrix\n");
        return 2;
    }

    if (verify_symplectic_and_rank(n, r, rx, rz) != 0) {
        return 1;
    }

    /* Choose prefix bit split so prefix_count >= threads when possible. */
    int pref_bits = 0;
    while (pref_bits < r && (UINT64_C(1) << pref_bits) < (uint64_t)threads) {
        pref_bits++;
    }
    if (pref_bits + 2 <= r && threads > 1) {
        pref_bits += 2; /* Slightly finer split for balanced scheduling */
    }
    int inner_r = r - pref_bits;
    uint64_t total_prefixes = UINT64_C(1) << pref_bits;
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
        memcpy(ctxs[t].x_rows, rx, (size_t)r * sizeof(uint64_t));
        memcpy(ctxs[t].z_rows, rz, (size_t)r * sizeof(uint64_t));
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

    const uint64_t expected = UINT64_C(1) << r;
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
