/*
 * Engine 2: Direct Exact Centralizer Meet-in-the-Middle Verifier (Strict UBSan C11).
 *
 * ZERO MacWilliams transform. Independently verifies:
 *   1. Exact symplectic commutation: S J S^T == 0 mod 2.
 *   2. Exact GF(2) rank == r and exact RREF basis of S.
 *   3. For every weight w = 1 .. d_target - 1, exact disjoint middle-pivot
 *      Meet-in-the-Middle over all C(n, w) * 3^w Pauli operators of weight w,
 *      counting commuting stabilizers stab_counts[w] and nontrivial commuting
 *      logical operators logical_counts[w] (must be 0 for d >= d_target).
 *   4. At weight w = d_target, searches for an explicit verified logical witness
 *      v in C \ S (wt(v) == d_target, S J v^T == 0, v not in rowspace(S)).
 *
 * Usage:
 *   mitm <n> <r> <d_target> <threads>
 *   stdin: r lines of "X_bits Z_bits" (0/1 strings of length n)
 *
 * Compile:
 *   gcc -std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG \
 *       -fsanitize=undefined -fno-sanitize-recover=all -pthread \
 *       scripts/codetables_q2_phase7_mitm.c -o mitm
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
#define MAX_D 12
#define MAX_THREADS 16

typedef struct {
    uint32_t syn;
    int32_t next;
    uint64_t vx;
    uint64_t vz;
} ht_entry_t;

typedef struct {
    ht_entry_t *entries;
    int32_t *head;
    size_t count;
    size_t cap;
    uint32_t mask;
} ht_t;

typedef struct {
    int n;
    int r;
    int d_target;
    uint64_t rx[MAX_R];
    uint64_t rz[MAX_R];
    uint64_t rref_x[MAX_R];
    uint64_t rref_z[MAX_R];
    int piv_col[MAX_R];
    uint32_t syn[MAX_N][4]; /* 1=X, 2=Z, 3=Y */
} code_t;

typedef struct {
    const code_t *code;
    int w;
    int a;
    int b;
    int p_min;
    int p_max;
    pthread_mutex_t *mu;
    int *next_p;
    uint64_t stab_cnt;
    uint64_t log_cnt;
    int has_witness;
    uint64_t wit_x;
    uint64_t wit_z;
    int err;
} mitm_job_t;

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

static int init_code(code_t *c, int n, int r, int d_target, const uint64_t *rx, const uint64_t *rz) {
    memset(c, 0, sizeof(*c));
    c->n = n;
    c->r = r;
    c->d_target = d_target;
    memcpy(c->rx, rx, (size_t)r * sizeof(uint64_t));
    memcpy(c->rz, rz, (size_t)r * sizeof(uint64_t));

    for (int i = 0; i < r; i++) {
        for (int j = i + 1; j < r; j++) {
            uint64_t ov = (rx[i] & rz[j]) ^ (rz[i] & rx[j]);
            if (__builtin_popcountll(ov) & 1) {
                fprintf(stderr, "Symplectic commutation failed for rows (%d, %d)\n", i, j);
                return -1;
            }
        }
    }

    memcpy(c->rref_x, rx, (size_t)r * sizeof(uint64_t));
    memcpy(c->rref_z, rz, (size_t)r * sizeof(uint64_t));

    int row = 0;
    for (int col = 0; col < 2 * n && row < r; col++) {
        int piv = -1;
        for (int i = row; i < r; i++) {
            uint64_t bit = (col < n) ? ((c->rref_x[i] >> col) & 1U) : ((c->rref_z[i] >> (col - n)) & 1U);
            if (bit) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != row) {
            uint64_t tx = c->rref_x[row]; c->rref_x[row] = c->rref_x[piv]; c->rref_x[piv] = tx;
            uint64_t tz = c->rref_z[row]; c->rref_z[row] = c->rref_z[piv]; c->rref_z[piv] = tz;
        }
        c->piv_col[row] = col;
        for (int i = 0; i < r; i++) {
            if (i == row) continue;
            uint64_t bit = (col < n) ? ((c->rref_x[i] >> col) & 1U) : ((c->rref_z[i] >> (col - n)) & 1U);
            if (bit) {
                c->rref_x[i] ^= c->rref_x[row];
                c->rref_z[i] ^= c->rref_z[row];
            }
        }
        row++;
    }
    if (row != r) {
        fprintf(stderr, "GF(2) rank check failed: got %d, expected %d\n", row, r);
        return -1;
    }

    for (int q = 0; q < n; q++) {
        uint32_t sx = 0, sz = 0;
        for (int i = 0; i < r; i++) {
            if ((rz[i] >> q) & 1U) sx |= (UINT32_C(1) << i);
            if ((rx[i] >> q) & 1U) sz |= (UINT32_C(1) << i);
        }
        c->syn[q][0] = 0;
        c->syn[q][1] = sx;
        c->syn[q][2] = sz;
        c->syn[q][3] = sx ^ sz;
    }
    return 0;
}

static inline int in_rowspace(const code_t *c, uint64_t vx, uint64_t vz) {
    for (int i = 0; i < c->r; i++) {
        int col = c->piv_col[i];
        uint64_t bit = (col < c->n) ? ((vx >> col) & 1U) : ((vz >> (col - c->n)) & 1U);
        if (bit) {
            vx ^= c->rref_x[i];
            vz ^= c->rref_z[i];
        }
    }
    return (vx == 0 && vz == 0);
}

static uint64_t ncr_pow3(int n, int k) {
    if (k < 0 || k > n) return 0;
    uint64_t c = 1;
    for (int i = 1; i <= k; i++) {
        c = (c * (uint64_t)(n - k + i)) / (uint64_t)i;
    }
    for (int i = 0; i < k; i++) c *= 3;
    return c;
}

static inline uint32_t syn_hash(uint32_t s, uint32_t mask) {
    return (s * UINT32_C(2654435761)) & mask;
}

static int ht_init(ht_t *ht, size_t max_entries) {
    size_t sz = 16;
    while (sz < max_entries * 2) sz <<= 1;
    ht->entries = (ht_entry_t *)malloc(max_entries * sizeof(ht_entry_t));
    ht->head = (int32_t *)malloc(sz * sizeof(int32_t));
    if (!ht->entries || !ht->head) {
        free(ht->entries);
        free(ht->head);
        ht->entries = NULL;
        ht->head = NULL;
        return -1;
    }
    memset(ht->head, -1, sz * sizeof(int32_t));
    ht->count = 0;
    ht->cap = max_entries;
    ht->mask = (uint32_t)(sz - 1);
    return 0;
}

static void ht_free(ht_t *ht) {
    free(ht->entries);
    free(ht->head);
    ht->entries = NULL;
    ht->head = NULL;
}

static inline void ht_insert(ht_t *ht, uint32_t syn, uint64_t vx, uint64_t vz) {
    uint32_t h = syn_hash(syn, ht->mask);
    int32_t idx = (int32_t)ht->count++;
    ht->entries[idx].syn = syn;
    ht->entries[idx].vx = vx;
    ht->entries[idx].vz = vz;
    ht->entries[idx].next = ht->head[h];
    ht->head[h] = idx;
}

static void fill_side_rec(
    const code_t *c,
    ht_t *ht,
    int start_q,
    int end_q,
    int rem,
    uint32_t cur_syn,
    uint64_t cur_x,
    uint64_t cur_z
) {
    if (rem == 0) {
        ht_insert(ht, cur_syn, cur_x, cur_z);
        return;
    }
    if (rem == 1) {
        for (int q = start_q; q < end_q; q++) {
            uint64_t bit = UINT64_C(1) << q;
            ht_insert(ht, cur_syn ^ c->syn[q][1], cur_x | bit, cur_z);
            ht_insert(ht, cur_syn ^ c->syn[q][2], cur_x, cur_z | bit);
            ht_insert(ht, cur_syn ^ c->syn[q][3], cur_x | bit, cur_z | bit);
        }
        return;
    }
    int limit = end_q - rem;
    for (int q = start_q; q <= limit; q++) {
        uint64_t bit = UINT64_C(1) << q;
        fill_side_rec(c, ht, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][1], cur_x | bit, cur_z);
        fill_side_rec(c, ht, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][2], cur_x, cur_z | bit);
        fill_side_rec(c, ht, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][3], cur_x | bit, cur_z | bit);
    }
}

typedef struct {
    const code_t *c;
    const ht_t *ht;
    int pivot;
    uint32_t p_syn[4];
    uint64_t p_bit;
    int stop_on_logical;
    uint64_t stab_cnt;
    uint64_t log_cnt;
    int has_witness;
    uint64_t wit_x;
    uint64_t wit_z;
} probe_ctx_t;

static inline void probe_leaf(probe_ctx_t *pc, uint32_t cur_syn, uint64_t cur_x, uint64_t cur_z) {
    for (int pp = 1; pp <= 3; pp++) {
        uint32_t target = cur_syn ^ pc->p_syn[pp];
        uint32_t h = syn_hash(target, pc->ht->mask);
        int32_t idx = pc->ht->head[h];
        if (idx < 0) continue;
        uint64_t px = cur_x | ((pp & 1) ? pc->p_bit : 0);
        uint64_t pz = cur_z | ((pp & 2) ? pc->p_bit : 0);
        while (idx >= 0) {
            const ht_entry_t *e = &pc->ht->entries[idx];
            if (e->syn == target) {
                uint64_t vx = px | e->vx;
                uint64_t vz = pz | e->vz;
                if (in_rowspace(pc->c, vx, vz)) {
                    pc->stab_cnt++;
                } else {
                    pc->log_cnt++;
                    if (!pc->has_witness) {
                        pc->has_witness = 1;
                        pc->wit_x = vx;
                        pc->wit_z = vz;
                    }
                    if (pc->stop_on_logical) return;
                }
            }
            idx = e->next;
        }
    }
}

static void probe_side_rec(
    probe_ctx_t *pc,
    int start_q,
    int end_q,
    int rem,
    uint32_t cur_syn,
    uint64_t cur_x,
    uint64_t cur_z
) {
    if (pc->stop_on_logical && pc->has_witness) return;
    if (rem == 0) {
        probe_leaf(pc, cur_syn, cur_x, cur_z);
        return;
    }
    const code_t *c = pc->c;
    if (rem == 1) {
        for (int q = start_q; q < end_q; q++) {
            uint64_t bit = UINT64_C(1) << q;
            probe_leaf(pc, cur_syn ^ c->syn[q][1], cur_x | bit, cur_z);
            if (pc->stop_on_logical && pc->has_witness) return;
            probe_leaf(pc, cur_syn ^ c->syn[q][2], cur_x, cur_z | bit);
            if (pc->stop_on_logical && pc->has_witness) return;
            probe_leaf(pc, cur_syn ^ c->syn[q][3], cur_x | bit, cur_z | bit);
            if (pc->stop_on_logical && pc->has_witness) return;
        }
        return;
    }
    int limit = end_q - rem;
    for (int q = start_q; q <= limit; q++) {
        uint64_t bit = UINT64_C(1) << q;
        probe_side_rec(pc, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][1], cur_x | bit, cur_z);
        if (pc->stop_on_logical && pc->has_witness) return;
        probe_side_rec(pc, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][2], cur_x, cur_z | bit);
        if (pc->stop_on_logical && pc->has_witness) return;
        probe_side_rec(pc, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][3], cur_x | bit, cur_z | bit);
        if (pc->stop_on_logical && pc->has_witness) return;
    }
}

static int run_pivot(
    const code_t *c,
    int p,
    int a,
    int b,
    int stop_on_logical,
    uint64_t *out_stab,
    uint64_t *out_log,
    int *out_has_wit,
    uint64_t *out_wx,
    uint64_t *out_wz
) {
    uint64_t cnt_l = ncr_pow3(p, a);
    uint64_t cnt_r = ncr_pow3(c->n - 1 - p, b);
    if (cnt_l == 0 || cnt_r == 0) return 0;

    ht_t ht;
    int hash_left = (cnt_l <= cnt_r);
    size_t small_cnt = (size_t)(hash_left ? cnt_l : cnt_r);
    if (ht_init(&ht, small_cnt) != 0) {
        fprintf(stderr, "Out of memory allocating MITM hash table of %zu entries\n", small_cnt);
        return -1;
    }

    if (hash_left) {
        fill_side_rec(c, &ht, 0, p, a, 0, 0, 0);
    } else {
        fill_side_rec(c, &ht, p + 1, c->n, b, 0, 0, 0);
    }

    probe_ctx_t pc;
    memset(&pc, 0, sizeof(pc));
    pc.c = c;
    pc.ht = &ht;
    pc.pivot = p;
    for (int pp = 0; pp < 4; pp++) pc.p_syn[pp] = c->syn[p][pp];
    pc.p_bit = UINT64_C(1) << p;
    pc.stop_on_logical = stop_on_logical;

    if (hash_left) {
        probe_side_rec(&pc, p + 1, c->n, b, 0, 0, 0);
    } else {
        probe_side_rec(&pc, 0, p, a, 0, 0, 0);
    }

    ht_free(&ht);

    *out_stab += pc.stab_cnt;
    *out_log += pc.log_cnt;
    if (pc.has_witness && !(*out_has_wit)) {
        *out_has_wit = 1;
        *out_wx = pc.wit_x;
        *out_wz = pc.wit_z;
    }
    return 0;
}

void *mitm_worker(void *arg) {
    mitm_job_t *job = (mitm_job_t *)arg;
    for (;;) {
        int p;
        pthread_mutex_lock(job->mu);
        p = (*job->next_p)++;
        pthread_mutex_unlock(job->mu);
        if (p > job->p_max) break;
        if (run_pivot(job->code, p, job->a, job->b, 0,
                      &job->stab_cnt, &job->log_cnt,
                      &job->has_witness, &job->wit_x, &job->wit_z) != 0) {
            job->err = 1;
            return NULL;
        }
    }
    return NULL;
}

static void enumerate_small_rec(
    const code_t *c,
    int start_q,
    int rem,
    uint32_t cur_syn,
    uint64_t cur_x,
    uint64_t cur_z,
    int stop_on_logical,
    uint64_t *stab_cnt,
    uint64_t *log_cnt,
    int *has_wit,
    uint64_t *wx,
    uint64_t *wz
) {
    if (stop_on_logical && *has_wit) return;
    if (rem == 0) {
        if (cur_syn == 0) {
            if (in_rowspace(c, cur_x, cur_z)) {
                (*stab_cnt)++;
            } else {
                (*log_cnt)++;
                if (!(*has_wit)) {
                    *has_wit = 1;
                    *wx = cur_x;
                    *wz = cur_z;
                }
            }
        }
        return;
    }
    int limit = c->n - rem;
    for (int q = start_q; q <= limit; q++) {
        uint64_t bit = UINT64_C(1) << q;
        enumerate_small_rec(c, q + 1, rem - 1, cur_syn ^ c->syn[q][1], cur_x | bit, cur_z,
                            stop_on_logical, stab_cnt, log_cnt, has_wit, wx, wz);
        if (stop_on_logical && *has_wit) return;
        enumerate_small_rec(c, q + 1, rem - 1, cur_syn ^ c->syn[q][2], cur_x, cur_z | bit,
                            stop_on_logical, stab_cnt, log_cnt, has_wit, wx, wz);
        if (stop_on_logical && *has_wit) return;
        enumerate_small_rec(c, q + 1, rem - 1, cur_syn ^ c->syn[q][3], cur_x | bit, cur_z | bit,
                            stop_on_logical, stab_cnt, log_cnt, has_wit, wx, wz);
        if (stop_on_logical && *has_wit) return;
    }
}

static void mask_to_bitstring(uint64_t m, int n, char *out) {
    for (int i = 0; i < n; i++) {
        out[i] = ((m >> i) & 1U) ? '1' : '0';
    }
    out[n] = '\0';
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <n> <r> <d_target> <threads>\n", argv[0]);
        return 2;
    }
    int n = 0, r = 0, d_target = 0, threads = 0;
    if (parse_strict_int(argv[1], 1, MAX_N, &n) != 0 ||
        parse_strict_int(argv[2], 1, MAX_R, &r) != 0 ||
        r > n ||
        parse_strict_int(argv[3], 1, MAX_D, &d_target) != 0 ||
        d_target > n ||
        parse_strict_int(argv[4], 1, MAX_THREADS, &threads) != 0) {
        fprintf(stderr, "Invalid parameters: n=%s r=%s d_target=%s threads=%s\n",
                argv[1], argv[2], argv[3], argv[4]);
        return 2;
    }

    uint64_t rx[MAX_R], rz[MAX_R];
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

    code_t code;
    if (init_code(&code, n, r, d_target, rx, rz) != 0) {
        return 1;
    }

    uint64_t stab_counts[MAX_D + 1];
    uint64_t log_counts[MAX_D + 1];
    memset(stab_counts, 0, sizeof(stab_counts));
    memset(log_counts, 0, sizeof(log_counts));

    int found_below = 0;
    int first_log_w = 0;
    uint64_t first_wx = 0, first_wz = 0;

    for (int w = 1; w < d_target; w++) {
        if (w <= 3) {
            int hw = 0;
            uint64_t wx = 0, wz = 0;
            enumerate_small_rec(&code, 0, w, 0, 0, 0, 0,
                                &stab_counts[w], &log_counts[w], &hw, &wx, &wz);
            if (hw && !found_below) {
                found_below = 1;
                first_log_w = w;
                first_wx = wx;
                first_wz = wz;
            }
        } else {
            int a = w / 2;
            int b = w - 1 - a;
            int p_min = a;
            int p_max = n - 1 - b;
            int num_pivots = p_max - p_min + 1;
            int actual_threads = threads;
            if (actual_threads > num_pivots) actual_threads = num_pivots;
            if (actual_threads < 1) actual_threads = 1;

            pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
            int next_p = p_min;
            mitm_job_t jobs[MAX_THREADS];
            pthread_t tids[MAX_THREADS];

            for (int t = 0; t < actual_threads; t++) {
                memset(&jobs[t], 0, sizeof(jobs[t]));
                jobs[t].code = &code;
                jobs[t].w = w;
                jobs[t].a = a;
                jobs[t].b = b;
                jobs[t].p_min = p_min;
                jobs[t].p_max = p_max;
                jobs[t].mu = &mu;
                jobs[t].next_p = &next_p;
            }

            if (actual_threads == 1) {
                mitm_worker(&jobs[0]);
            } else {
                int spawned = 0;
                for (int t = 0; t < actual_threads; t++) {
                    int rc = pthread_create(&tids[t], NULL, mitm_worker, &jobs[t]);
                    if (rc != 0) {
                        fprintf(stderr, "pthread_create failed for mitm_worker (thread %d, rc=%d)\n", t, rc);
                        /* Signal already-running workers to stop cleanly by advancing next_p. */
                        pthread_mutex_lock(&mu);
                        next_p = p_max + 1;
                        pthread_mutex_unlock(&mu);
                        int join_failed = 0;
                        for (int j = 0; j < spawned; j++) {
                            int jrc = pthread_join(tids[j], NULL);
                            if (jrc != 0) {
                                fprintf(stderr, "pthread_join failed during cleanup for mitm_worker (thread %d, rc=%d)\n", j, jrc);
                                join_failed = 1;
                            }
                        }
                        if (join_failed) {
                            _Exit(3);
                        }
                        pthread_mutex_destroy(&mu);
                        return 3;
                    }
                    spawned++;
                }
                int join_failed = 0;
                for (int t = 0; t < spawned; t++) {
                    int rc = pthread_join(tids[t], NULL);
                    if (rc != 0) {
                        fprintf(stderr, "pthread_join failed for mitm_worker (thread %d, rc=%d)\n", t, rc);
                        join_failed = 1;
                    }
                }
                if (join_failed) {
                    _Exit(3);
                }
            }
            pthread_mutex_destroy(&mu);

            for (int t = 0; t < actual_threads; t++) {
                if (jobs[t].err) return 4;
                stab_counts[w] += jobs[t].stab_cnt;
                log_counts[w] += jobs[t].log_cnt;
                if (jobs[t].has_witness && !found_below) {
                    found_below = 1;
                    first_log_w = w;
                    first_wx = jobs[t].wit_x;
                    first_wz = jobs[t].wit_z;
                }
            }
        }
    }

    /* Search for an explicit logical witness at w = d_target (deterministic pivot order). */
    int has_d_wit = 0;
    uint64_t d_wx = 0, d_wz = 0;
    if (!found_below) {
        uint64_t dummy_s = 0, dummy_l = 0;
        if (d_target <= 3) {
            enumerate_small_rec(&code, 0, d_target, 0, 0, 0, 1,
                                &dummy_s, &dummy_l, &has_d_wit, &d_wx, &d_wz);
        } else {
            int a = d_target / 2;
            int b = d_target - 1 - a;
            for (int p = a; p <= n - 1 - b && !has_d_wit; p++) {
                if (run_pivot(&code, p, a, b, 1, &dummy_s, &dummy_l, &has_d_wit, &d_wx, &d_wz) != 0) {
                    return 4;
                }
            }
        }
    }

    int d_verified = (!found_below && has_d_wit) ? d_target : (found_below ? first_log_w : -1);

    printf("{\"n\":%d,\"r\":%d,\"k\":%d,\"d_target\":%d,\"d_verified\":%d,\"stab_counts_below_d\":[",
           n, r, n - r, d_target, d_verified);
    for (int w = 1; w < d_target; w++) {
        printf("%s%" PRIu64, (w > 1 ? "," : ""), stab_counts[w]);
    }
    printf("],\"logical_counts_below_d\":[");
    for (int w = 1; w < d_target; w++) {
        printf("%s%" PRIu64, (w > 1 ? "," : ""), log_counts[w]);
    }
    printf("],\"witness\":");
    if (found_below) {
        char bx[MAX_N + 1], bz[MAX_N + 1];
        mask_to_bitstring(first_wx, n, bx);
        mask_to_bitstring(first_wz, n, bz);
        printf("{\"weight\":%d,\"x\":\"%s\",\"z\":\"%s\"}", first_log_w, bx, bz);
    } else if (has_d_wit) {
        char bx[MAX_N + 1], bz[MAX_N + 1];
        mask_to_bitstring(d_wx, n, bx);
        mask_to_bitstring(d_wz, n, bz);
        printf("{\"weight\":%d,\"x\":\"%s\",\"z\":\"%s\"}", d_target, bx, bz);
    } else {
        printf("null");
    }
    printf("}\n");
    return 0;
}
