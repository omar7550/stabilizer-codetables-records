/*
 * Engine 2: Direct Exact 128-Bit Centralizer Meet-in-the-Middle Verifier (Strict UBSan C11).
 *
 * ZERO MacWilliams transform. Independently verifies:
 *   1. Exact symplectic commutation: S J S^T == 0 mod 2 (over 128-bit X, Z bitmasks).
 *   2. Exact GF(2) rank == r and exact RREF basis of S over 2n columns.
 *   3. For every weight w = 1 .. d_target - 1, exact disjoint middle-pivot
 *      Meet-in-the-Middle over all C(n, w) * 3^w Pauli operators of weight w,
 *      counting commuting stabilizers stab_counts[w] and nontrivial commuting
 *      logical operators logical_counts[w] (must be 0 for d >= d_target).
 *   4. At weight w = d_target, searches deterministically for an explicit verified
 *      logical witness v in C \ S (wt(v) == d_target, S J v^T == 0, v not in rowspace(S)).
 *
 * Fail-closed pthread handling: any pthread_create failure signals running workers to stop,
 * joins already-spawned threads, logs to stderr, emits zero stdout, and exits non-zero.
 *
 * Usage:
 *   direct <n> <r> <d_target> <threads>
 *   stdin: r lines of "X_bits Z_bits" (0/1 strings of length n)
 *
 * Compile:
 *   gcc -std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG \
 *       -fsanitize=undefined -fno-sanitize-recover=all -pthread \
 *       scripts/codetables_q2_phase8_direct.c -o direct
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
#define MAX_D 12
#define MAX_THREADS 16
#define MAX_HASH_ENTRIES UINT64_C(134217728)

typedef struct {
    uint32_t syn;
    int32_t next;
} ht_key_t;

typedef struct {
    uint64_t vx0;
    uint64_t vx1;
    uint64_t vz0;
    uint64_t vz1;
} ht_val_t;

typedef struct {
    ht_key_t *keys;
    ht_val_t *vals;
    int32_t *head;
    size_t count;
    size_t cap;
    uint32_t mask;
} ht_t;

typedef struct {
    int n;
    int r;
    int d_target;
    uint64_t rx0[MAX_R];
    uint64_t rx1[MAX_R];
    uint64_t rz0[MAX_R];
    uint64_t rz1[MAX_R];
    uint64_t rref_x0[MAX_R];
    uint64_t rref_x1[MAX_R];
    uint64_t rref_z0[MAX_R];
    uint64_t rref_z1[MAX_R];
    int piv_col[MAX_R];
    uint64_t qbit0[MAX_N];
    uint64_t qbit1[MAX_N];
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
    uint64_t wit_x0;
    uint64_t wit_x1;
    uint64_t wit_z0;
    uint64_t wit_z1;
    int err;
} direct_job_t;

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

static int init_code(
    code_t *c,
    int n,
    int r,
    int d_target,
    const uint64_t *rx0,
    const uint64_t *rx1,
    const uint64_t *rz0,
    const uint64_t *rz1
) {
    memset(c, 0, sizeof(*c));
    c->n = n;
    c->r = r;
    c->d_target = d_target;
    memcpy(c->rx0, rx0, (size_t)r * sizeof(uint64_t));
    memcpy(c->rx1, rx1, (size_t)r * sizeof(uint64_t));
    memcpy(c->rz0, rz0, (size_t)r * sizeof(uint64_t));
    memcpy(c->rz1, rz1, (size_t)r * sizeof(uint64_t));

    for (int i = 0; i < r; i++) {
        for (int j = i + 1; j < r; j++) {
            uint64_t ov0 = (rx0[i] & rz0[j]) ^ (rz0[i] & rx0[j]);
            uint64_t ov1 = (rx1[i] & rz1[j]) ^ (rz1[i] & rx1[j]);
            if ((__builtin_popcountll(ov0) + __builtin_popcountll(ov1)) & 1) {
                fprintf(stderr, "Symplectic commutation failed for rows (%d, %d)\n", i, j);
                return -1;
            }
        }
    }

    memcpy(c->rref_x0, rx0, (size_t)r * sizeof(uint64_t));
    memcpy(c->rref_x1, rx1, (size_t)r * sizeof(uint64_t));
    memcpy(c->rref_z0, rz0, (size_t)r * sizeof(uint64_t));
    memcpy(c->rref_z1, rz1, (size_t)r * sizeof(uint64_t));

    int row = 0;
    for (int col = 0; col < 2 * n && row < r; col++) {
        int piv = -1;
        for (int i = row; i < r; i++) {
            if (get_col_bit(n, col, c->rref_x0[i], c->rref_x1[i], c->rref_z0[i], c->rref_z1[i])) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != row) {
            uint64_t t;
            t = c->rref_x0[row]; c->rref_x0[row] = c->rref_x0[piv]; c->rref_x0[piv] = t;
            t = c->rref_x1[row]; c->rref_x1[row] = c->rref_x1[piv]; c->rref_x1[piv] = t;
            t = c->rref_z0[row]; c->rref_z0[row] = c->rref_z0[piv]; c->rref_z0[piv] = t;
            t = c->rref_z1[row]; c->rref_z1[row] = c->rref_z1[piv]; c->rref_z1[piv] = t;
        }
        c->piv_col[row] = col;
        for (int i = 0; i < r; i++) {
            if (i == row) continue;
            if (get_col_bit(n, col, c->rref_x0[i], c->rref_x1[i], c->rref_z0[i], c->rref_z1[i])) {
                c->rref_x0[i] ^= c->rref_x0[row];
                c->rref_x1[i] ^= c->rref_x1[row];
                c->rref_z0[i] ^= c->rref_z0[row];
                c->rref_z1[i] ^= c->rref_z1[row];
            }
        }
        row++;
    }
    if (row != r) {
        fprintf(stderr, "GF(2) rank check failed: got %d, expected %d\n", row, r);
        return -1;
    }

    for (int q = 0; q < n; q++) {
        c->qbit0[q] = (q < 64) ? (UINT64_C(1) << (unsigned)q) : UINT64_C(0);
        c->qbit1[q] = (q >= 64) ? (UINT64_C(1) << (unsigned)(q - 64)) : UINT64_C(0);
        uint32_t sx = 0, sz = 0;
        for (int i = 0; i < r; i++) {
            uint64_t zb = (q < 64) ? ((rz0[i] >> (unsigned)q) & 1U) : ((rz1[i] >> (unsigned)(q - 64)) & 1U);
            uint64_t xb = (q < 64) ? ((rx0[i] >> (unsigned)q) & 1U) : ((rx1[i] >> (unsigned)(q - 64)) & 1U);
            if (zb) sx |= (UINT32_C(1) << (unsigned)i);
            if (xb) sz |= (UINT32_C(1) << (unsigned)i);
        }
        c->syn[q][0] = 0;
        c->syn[q][1] = sx;
        c->syn[q][2] = sz;
        c->syn[q][3] = sx ^ sz;
    }
    return 0;
}

static inline int in_rowspace(const code_t *c, uint64_t vx0, uint64_t vx1, uint64_t vz0, uint64_t vz1) {
    for (int i = 0; i < c->r; i++) {
        int col = c->piv_col[i];
        if (get_col_bit(c->n, col, vx0, vx1, vz0, vz1)) {
            vx0 ^= c->rref_x0[i];
            vx1 ^= c->rref_x1[i];
            vz0 ^= c->rref_z0[i];
            vz1 ^= c->rref_z1[i];
        }
    }
    return (vx0 == 0 && vx1 == 0 && vz0 == 0 && vz1 == 0);
}

static uint64_t gcd_u64(uint64_t a, uint64_t b) {
    while (b != 0) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static int mul_u64_checked(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0 && b > UINT64_MAX / a) return -1;
    *out = a * b;
    return 0;
}

static int ncr_pow3_checked(int n, int k, uint64_t *out) {
    if (k < 0 || k > n) {
        *out = 0;
        return 0;
    }
    int kk = (k < n - k) ? k : (n - k);
    uint64_t c = 1;
    for (int i = 1; i <= kk; i++) {
        uint64_t num = (uint64_t)(n - kk + i);
        uint64_t den = (uint64_t)i;
        uint64_t g1 = gcd_u64(num, den);
        num /= g1;
        den /= g1;
        uint64_t g2 = gcd_u64(c, den);
        c /= g2;
        den /= g2;
        if (den != 1) return -1;
        if (mul_u64_checked(c, num, &c) != 0) return -1;
    }
    for (int i = 0; i < k; i++) {
        if (mul_u64_checked(c, 3ULL, &c) != 0) return -1;
    }
    *out = c;
    return 0;
}

static int validate_exact_capacity(int n, int d_target) {
    for (int w = 1; w < d_target; w++) {
        uint64_t total_w = 0;
        if (ncr_pow3_checked(n, w, &total_w) != 0) {
            return -1;
        }
        if (w >= 4) {
            int a = w / 2;
            int b = w - 1 - a;
            for (int p = a; p <= n - 1 - b; p++) {
                uint64_t nl = 0, nr = 0;
                if (ncr_pow3_checked(p, a, &nl) != 0 || ncr_pow3_checked(n - 1 - p, b, &nr) != 0) {
                    return -1;
                }
                uint64_t smaller = (nl <= nr) ? nl : nr;
                if (smaller > MAX_HASH_ENTRIES) {
                    return -1;
                }
            }
        }
    }
    if (d_target >= 4) {
        int a = d_target / 2;
        int b = d_target - 1 - a;
        for (int p = a; p <= n - 1 - b; p++) {
            uint64_t nl = 0, nr = 0;
            if (ncr_pow3_checked(p, a, &nl) != 0 || ncr_pow3_checked(n - 1 - p, b, &nr) != 0) {
                return -1;
            }
            uint64_t smaller = (nl <= nr) ? nl : nr;
            if (smaller > MAX_HASH_ENTRIES) {
                return -1;
            }
        }
    }
    return 0;
}

static uint64_t ncr_pow3(int n, int k) {
    uint64_t val = 0;
    if (ncr_pow3_checked(n, k, &val) != 0) return UINT64_MAX;
    return val;
}

static inline uint32_t syn_hash(uint32_t s, uint32_t mask) {
    return (s * UINT32_C(2654435761)) & mask;
}

static int ht_init(ht_t *ht, size_t max_entries) {
    if (max_entries == 0 || max_entries > (size_t)MAX_HASH_ENTRIES) {
        return -1;
    }
    size_t sz = 16;
    while (sz < max_entries * 2) sz <<= 1;
    ht->keys = (ht_key_t *)malloc(max_entries * sizeof(ht_key_t));
    ht->vals = (ht_val_t *)malloc(max_entries * sizeof(ht_val_t));
    ht->head = (int32_t *)malloc(sz * sizeof(int32_t));
    if (!ht->keys || !ht->vals || !ht->head) {
        free(ht->keys);
        free(ht->vals);
        free(ht->head);
        ht->keys = NULL;
        ht->vals = NULL;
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
    free(ht->keys);
    free(ht->vals);
    free(ht->head);
    ht->keys = NULL;
    ht->vals = NULL;
    ht->head = NULL;
}

static inline void ht_insert(
    ht_t *ht,
    uint32_t syn,
    uint64_t vx0,
    uint64_t vx1,
    uint64_t vz0,
    uint64_t vz1
) {
    uint32_t h = syn_hash(syn, ht->mask);
    int32_t idx = (int32_t)ht->count++;
    ht->keys[idx].syn = syn;
    ht->keys[idx].next = ht->head[h];
    ht->vals[idx].vx0 = vx0;
    ht->vals[idx].vx1 = vx1;
    ht->vals[idx].vz0 = vz0;
    ht->vals[idx].vz1 = vz1;
    ht->head[h] = idx;
}

static void fill_side_rec(
    const code_t *c,
    ht_t *ht,
    int start_q,
    int end_q,
    int rem,
    uint32_t cur_syn,
    uint64_t cur_x0,
    uint64_t cur_x1,
    uint64_t cur_z0,
    uint64_t cur_z1
) {
    if (rem == 0) {
        ht_insert(ht, cur_syn, cur_x0, cur_x1, cur_z0, cur_z1);
        return;
    }
    if (rem == 1) {
        for (int q = start_q; q < end_q; q++) {
            uint64_t b0 = c->qbit0[q], b1 = c->qbit1[q];
            ht_insert(ht, cur_syn ^ c->syn[q][1], cur_x0 | b0, cur_x1 | b1, cur_z0, cur_z1);
            ht_insert(ht, cur_syn ^ c->syn[q][2], cur_x0, cur_x1, cur_z0 | b0, cur_z1 | b1);
            ht_insert(ht, cur_syn ^ c->syn[q][3], cur_x0 | b0, cur_x1 | b1, cur_z0 | b0, cur_z1 | b1);
        }
        return;
    }
    int limit = end_q - rem;
    for (int q = start_q; q <= limit; q++) {
        uint64_t b0 = c->qbit0[q], b1 = c->qbit1[q];
        fill_side_rec(c, ht, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][1],
                      cur_x0 | b0, cur_x1 | b1, cur_z0, cur_z1);
        fill_side_rec(c, ht, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][2],
                      cur_x0, cur_x1, cur_z0 | b0, cur_z1 | b1);
        fill_side_rec(c, ht, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][3],
                      cur_x0 | b0, cur_x1 | b1, cur_z0 | b0, cur_z1 | b1);
    }
}

typedef struct {
    const code_t *c;
    const ht_t *ht;
    int pivot;
    uint32_t p_syn[4];
    uint64_t p_bit0;
    uint64_t p_bit1;
    int stop_on_logical;
    uint64_t stab_cnt;
    uint64_t log_cnt;
    int has_witness;
    uint64_t wit_x0;
    uint64_t wit_x1;
    uint64_t wit_z0;
    uint64_t wit_z1;
} probe_ctx_t;

static inline void probe_leaf(
    probe_ctx_t *pc,
    uint32_t cur_syn,
    uint64_t cur_x0,
    uint64_t cur_x1,
    uint64_t cur_z0,
    uint64_t cur_z1
) {
    const int32_t *head = pc->ht->head;
    const ht_key_t *keys = pc->ht->keys;
    const ht_val_t *vals = pc->ht->vals;
    const uint32_t mask = pc->ht->mask;

    for (int pp = 1; pp <= 3; pp++) {
        uint32_t target = cur_syn ^ pc->p_syn[pp];
        int32_t idx = head[syn_hash(target, mask)];
        if (idx < 0) continue;
        uint64_t px0 = cur_x0 | ((pp & 1) ? pc->p_bit0 : UINT64_C(0));
        uint64_t px1 = cur_x1 | ((pp & 1) ? pc->p_bit1 : UINT64_C(0));
        uint64_t pz0 = cur_z0 | ((pp & 2) ? pc->p_bit0 : UINT64_C(0));
        uint64_t pz1 = cur_z1 | ((pp & 2) ? pc->p_bit1 : UINT64_C(0));
        while (idx >= 0) {
            const ht_key_t *k = &keys[idx];
            if (k->syn == target) {
                const ht_val_t *v = &vals[idx];
                uint64_t vx0 = px0 | v->vx0;
                uint64_t vx1 = px1 | v->vx1;
                uint64_t vz0 = pz0 | v->vz0;
                uint64_t vz1 = pz1 | v->vz1;
                if (in_rowspace(pc->c, vx0, vx1, vz0, vz1)) {
                    pc->stab_cnt++;
                } else {
                    pc->log_cnt++;
                    if (!pc->has_witness) {
                        pc->has_witness = 1;
                        pc->wit_x0 = vx0;
                        pc->wit_x1 = vx1;
                        pc->wit_z0 = vz0;
                        pc->wit_z1 = vz1;
                    }
                    if (pc->stop_on_logical) return;
                }
            }
            idx = k->next;
        }
    }
}

static void probe_side_rec(
    probe_ctx_t *pc,
    int start_q,
    int end_q,
    int rem,
    uint32_t cur_syn,
    uint64_t cur_x0,
    uint64_t cur_x1,
    uint64_t cur_z0,
    uint64_t cur_z1
) {
    if (pc->stop_on_logical && pc->has_witness) return;
    if (rem == 0) {
        probe_leaf(pc, cur_syn, cur_x0, cur_x1, cur_z0, cur_z1);
        return;
    }
    const code_t *c = pc->c;
    if (rem == 1) {
        for (int q = start_q; q < end_q; q++) {
            uint64_t b0 = c->qbit0[q], b1 = c->qbit1[q];
            probe_leaf(pc, cur_syn ^ c->syn[q][1], cur_x0 | b0, cur_x1 | b1, cur_z0, cur_z1);
            if (pc->stop_on_logical && pc->has_witness) return;
            probe_leaf(pc, cur_syn ^ c->syn[q][2], cur_x0, cur_x1, cur_z0 | b0, cur_z1 | b1);
            if (pc->stop_on_logical && pc->has_witness) return;
            probe_leaf(pc, cur_syn ^ c->syn[q][3], cur_x0 | b0, cur_x1 | b1, cur_z0 | b0, cur_z1 | b1);
            if (pc->stop_on_logical && pc->has_witness) return;
        }
        return;
    }
    int limit = end_q - rem;
    for (int q = start_q; q <= limit; q++) {
        uint64_t b0 = c->qbit0[q], b1 = c->qbit1[q];
        probe_side_rec(pc, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][1],
                       cur_x0 | b0, cur_x1 | b1, cur_z0, cur_z1);
        if (pc->stop_on_logical && pc->has_witness) return;
        probe_side_rec(pc, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][2],
                       cur_x0, cur_x1, cur_z0 | b0, cur_z1 | b1);
        if (pc->stop_on_logical && pc->has_witness) return;
        probe_side_rec(pc, q + 1, end_q, rem - 1, cur_syn ^ c->syn[q][3],
                       cur_x0 | b0, cur_x1 | b1, cur_z0 | b0, cur_z1 | b1);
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
    uint64_t *out_wx0,
    uint64_t *out_wx1,
    uint64_t *out_wz0,
    uint64_t *out_wz1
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
        fill_side_rec(c, &ht, 0, p, a, 0, 0, 0, 0, 0);
    } else {
        fill_side_rec(c, &ht, p + 1, c->n, b, 0, 0, 0, 0, 0);
    }

    probe_ctx_t pc;
    memset(&pc, 0, sizeof(pc));
    pc.c = c;
    pc.ht = &ht;
    pc.pivot = p;
    for (int pp = 0; pp < 4; pp++) pc.p_syn[pp] = c->syn[p][pp];
    pc.p_bit0 = c->qbit0[p];
    pc.p_bit1 = c->qbit1[p];
    pc.stop_on_logical = stop_on_logical;

    if (hash_left) {
        probe_side_rec(&pc, p + 1, c->n, b, 0, 0, 0, 0, 0);
    } else {
        probe_side_rec(&pc, 0, p, a, 0, 0, 0, 0, 0);
    }

    ht_free(&ht);

    *out_stab += pc.stab_cnt;
    *out_log += pc.log_cnt;
    if (pc.has_witness && !(*out_has_wit)) {
        *out_has_wit = 1;
        *out_wx0 = pc.wit_x0;
        *out_wx1 = pc.wit_x1;
        *out_wz0 = pc.wit_z0;
        *out_wz1 = pc.wit_z1;
    }
    return 0;
}

void *direct_mitm_worker(void *arg) {
    direct_job_t *job = (direct_job_t *)arg;
    for (;;) {
        int p;
        pthread_mutex_lock(job->mu);
        p = (*job->next_p)++;
        pthread_mutex_unlock(job->mu);
        if (p > job->p_max) break;
        if (run_pivot(job->code, p, job->a, job->b, 0,
                      &job->stab_cnt, &job->log_cnt,
                      &job->has_witness, &job->wit_x0, &job->wit_x1,
                      &job->wit_z0, &job->wit_z1) != 0) {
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
    uint64_t cur_x0,
    uint64_t cur_x1,
    uint64_t cur_z0,
    uint64_t cur_z1,
    int stop_on_logical,
    uint64_t *stab_cnt,
    uint64_t *log_cnt,
    int *has_wit,
    uint64_t *wx0,
    uint64_t *wx1,
    uint64_t *wz0,
    uint64_t *wz1
) {
    if (stop_on_logical && *has_wit) return;
    if (rem == 0) {
        if (cur_syn == 0) {
            if (in_rowspace(c, cur_x0, cur_x1, cur_z0, cur_z1)) {
                (*stab_cnt)++;
            } else {
                (*log_cnt)++;
                if (!(*has_wit)) {
                    *has_wit = 1;
                    *wx0 = cur_x0;
                    *wx1 = cur_x1;
                    *wz0 = cur_z0;
                    *wz1 = cur_z1;
                }
            }
        }
        return;
    }
    int limit = c->n - rem;
    for (int q = start_q; q <= limit; q++) {
        uint64_t b0 = c->qbit0[q], b1 = c->qbit1[q];
        enumerate_small_rec(c, q + 1, rem - 1, cur_syn ^ c->syn[q][1],
                            cur_x0 | b0, cur_x1 | b1, cur_z0, cur_z1,
                            stop_on_logical, stab_cnt, log_cnt, has_wit, wx0, wx1, wz0, wz1);
        if (stop_on_logical && *has_wit) return;
        enumerate_small_rec(c, q + 1, rem - 1, cur_syn ^ c->syn[q][2],
                            cur_x0, cur_x1, cur_z0 | b0, cur_z1 | b1,
                            stop_on_logical, stab_cnt, log_cnt, has_wit, wx0, wx1, wz0, wz1);
        if (stop_on_logical && *has_wit) return;
        enumerate_small_rec(c, q + 1, rem - 1, cur_syn ^ c->syn[q][3],
                            cur_x0 | b0, cur_x1 | b1, cur_z0 | b0, cur_z1 | b1,
                            stop_on_logical, stab_cnt, log_cnt, has_wit, wx0, wx1, wz0, wz1);
        if (stop_on_logical && *has_wit) return;
    }
}

static void mask128_to_bitstring(uint64_t m0, uint64_t m1, int n, char *out) {
    for (int i = 0; i < n; i++) {
        uint64_t bit = (i < 64) ? ((m0 >> (unsigned)i) & 1U) : ((m1 >> (unsigned)(i - 64)) & 1U);
        out[i] = bit ? '1' : '0';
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
    if (validate_exact_capacity(n, d_target) != 0) {
        fprintf(stderr, "Parameters (n=%d, d_target=%d) exceed exact uint64 counter or 32-bit hash-index bounds\n",
                n, d_target);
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

    code_t code;
    if (init_code(&code, n, r, d_target, rx0, rx1, rz0, rz1) != 0) {
        return 1;
    }

    uint64_t stab_counts[MAX_D + 1];
    uint64_t log_counts[MAX_D + 1];
    memset(stab_counts, 0, sizeof(stab_counts));
    memset(log_counts, 0, sizeof(log_counts));

    int found_below = 0;
    int first_log_w = 0;
    uint64_t first_wx0 = 0, first_wx1 = 0, first_wz0 = 0, first_wz1 = 0;

    for (int w = 1; w < d_target; w++) {
        if (w <= 3) {
            int hw = 0;
            uint64_t wx0 = 0, wx1 = 0, wz0 = 0, wz1 = 0;
            enumerate_small_rec(&code, 0, w, 0, 0, 0, 0, 0, 0,
                                &stab_counts[w], &log_counts[w], &hw, &wx0, &wx1, &wz0, &wz1);
            if (hw && !found_below) {
                found_below = 1;
                first_log_w = w;
                first_wx0 = wx0;
                first_wx1 = wx1;
                first_wz0 = wz0;
                first_wz1 = wz1;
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
            direct_job_t jobs[MAX_THREADS];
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
                direct_mitm_worker(&jobs[0]);
            } else {
                int spawned = 0;
                for (int t = 0; t < actual_threads; t++) {
                    int rc = pthread_create(&tids[t], NULL, direct_mitm_worker, &jobs[t]);
                    if (rc != 0) {
                        fprintf(stderr, "pthread_create failed for direct_mitm_worker (thread %d, rc=%d)\n", t, rc);
                        pthread_mutex_lock(&mu);
                        next_p = p_max + 1;
                        pthread_mutex_unlock(&mu);
                        int join_failed = 0;
                        for (int j = 0; j < spawned; j++) {
                            int jrc = pthread_join(tids[j], NULL);
                            if (jrc != 0) {
                                fprintf(stderr, "pthread_join failed during cleanup for direct_mitm_worker (thread %d, rc=%d)\n", j, jrc);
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
                        fprintf(stderr, "pthread_join failed for direct_mitm_worker (thread %d, rc=%d)\n", t, rc);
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
                    first_wx0 = jobs[t].wit_x0;
                    first_wx1 = jobs[t].wit_x1;
                    first_wz0 = jobs[t].wit_z0;
                    first_wz1 = jobs[t].wit_z1;
                }
            }
        }
    }

    int has_d_wit = 0;
    uint64_t d_wx0 = 0, d_wx1 = 0, d_wz0 = 0, d_wz1 = 0;
    if (!found_below) {
        uint64_t dummy_s = 0, dummy_l = 0;
        if (d_target <= 3) {
            enumerate_small_rec(&code, 0, d_target, 0, 0, 0, 0, 0, 1,
                                &dummy_s, &dummy_l, &has_d_wit, &d_wx0, &d_wx1, &d_wz0, &d_wz1);
        } else {
            int a = d_target / 2;
            int b = d_target - 1 - a;
            for (int p = a; p <= n - 1 - b && !has_d_wit; p++) {
                if (run_pivot(&code, p, a, b, 1, &dummy_s, &dummy_l,
                              &has_d_wit, &d_wx0, &d_wx1, &d_wz0, &d_wz1) != 0) {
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
        mask128_to_bitstring(first_wx0, first_wx1, n, bx);
        mask128_to_bitstring(first_wz0, first_wz1, n, bz);
        printf("{\"weight\":%d,\"x\":\"%s\",\"z\":\"%s\"}", first_log_w, bx, bz);
    } else if (has_d_wit) {
        char bx[MAX_N + 1], bz[MAX_N + 1];
        mask128_to_bitstring(d_wx0, d_wx1, n, bx);
        mask128_to_bitstring(d_wz0, d_wz1, n, bz);
        printf("{\"weight\":%d,\"x\":\"%s\",\"z\":\"%s\"}", d_target, bx, bz);
    } else {
        printf("null");
    }
    printf("}\n");
    return 0;
}
