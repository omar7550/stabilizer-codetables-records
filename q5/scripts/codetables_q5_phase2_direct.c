/*
 * Direct Exact Minimum-Weight Syndrome MITM Verifier for GF(25) Hermitian & GF(5) Symplectic
 * Stabilizer Codes -- Phase 2 (Engine 2).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions,
 * zero __int128.
 *
 * Completely independent of MacWilliams transforms. Directly operates on:
 *   - Default (f25) mode: H_bar = H^{(5)} over GF(25) = GF(5)[w]/(w^2 - 2):
 *       1) Verifies H * (H^{(5)})^T == 0 and rank_{25}(H) == r (with 2*r <= n).
 *       2) Computes RREF(H) for exact O(r*n) rowspace membership v in rowspan_{25}(H).
 *       3) Exhaustively partitions all projective nonzero vectors of weight w = 1..max_w
 *          via exact Midpoint-Pivot Syndrome Meet-in-the-Middle (1..4 POSIX threads).
 *       4) Enforces explicit capacity bounds before allocating/enumerating, rejects CR/NUL
 *          bytes in inputs, and handles pthread_create/pthread_join failures fail-closed.
 *       5) Optionally (--find-witness) locates and verifies an explicit weight-(max_w+1)
 *          logical witness v in S^{perp_H} \ S, where S = rowspan_{25}(H).
 *       6) Optionally (--pg4-complete) exhaustively checks completeness of a 5 x n column set
 *          in PG(4, 25) across all (25^5 - 1)/24 = 406,901 normalized projective points
 *          under <=3-column spans (1..4 POSIX threads).
 *   - --gf5 mode: s x 2n GF(5)-symplectic stabilizer matrix (for verbatim baseline [[20,10,5]]_5
 *          and GF(5)-additive verification).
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
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_N 100
#define MAX_R 10
#define MAX_S 20
#define MAX_W 7
#define MAX_THREADS 4
#define EMPTY_SYN UINT64_MAX
/* Cap single hash table at 2^25 slots (512 MiB) to fail-closed cleanly before OOM. */
#define MAX_HT_CAP (UINT64_C(1) << 25u)
#define PG4_25_POINTS 406901u

static uint8_t f25_add[25][25];
static uint8_t f25_sub[25][25];
static uint8_t f25_mul[25][25];
static uint8_t f25_inv[25];
static uint8_t f25_conj[25];
static const uint8_t gf5_inv[5] = {0u, 1u, 3u, 2u, 4u};

static void init_f25(void) {
    for (unsigned u = 0u; u < 25u; u++) {
        unsigned a = u % 5u;
        unsigned b = u / 5u;
        f25_conj[u] = (uint8_t)(a + 5u * ((5u - b) % 5u));
        for (unsigned v = 0u; v < 25u; v++) {
            unsigned c = v % 5u;
            unsigned d = v / 5u;
            f25_add[u][v] = (uint8_t)(((a + c) % 5u) + 5u * ((b + d) % 5u));
            f25_sub[u][v] = (uint8_t)(((a + 5u - c) % 5u) + 5u * ((b + 5u - d) % 5u));
            f25_mul[u][v] = (uint8_t)(((a * c + 2u * b * d) % 5u) + 5u * ((a * d + b * c) % 5u));
        }
    }
    f25_inv[0] = 0u;
    for (unsigned u = 1u; u < 25u; u++) {
        uint8_t inv = 0u;
        for (unsigned v = 1u; v < 25u; v++) {
            if (f25_mul[u][v] == 1u) {
                inv = (uint8_t)v;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(25) inverse failed for %u\n", u);
            exit(3);
        }
        f25_inv[u] = inv;
    }
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30u;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27u;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31u;
    return x;
}

/* Pack up to 4 (idx in 0..99 [7 bits], val in 1..24 [5 bits]) pairs => 12 bits each <= 48 bits */
static inline uint64_t pack1(int i0, int c0) {
    return ((uint64_t)(unsigned)i0) | ((uint64_t)(unsigned)c0 << 7u);
}
static inline uint64_t pack2(int i0, int c0, int i1, int c1) {
    return pack1(i0, c0) | (pack1(i1, c1) << 12u);
}
static inline uint64_t pack3(int i0, int c0, int i1, int c1, int i2, int c2) {
    return pack2(i0, c0, i1, c1) | (pack1(i2, c2) << 24u);
}
static inline void unpack_k(uint64_t p, int k, int *idxs, uint8_t *vals) {
    for (int t = 0; t < k; t++) {
        uint64_t chunk = (p >> (unsigned)(12 * t)) & UINT64_C(0xFFF);
        idxs[t] = (int)(chunk & UINT64_C(0x7F));
        vals[t] = (uint8_t)((chunk >> 7u) & UINT64_C(0x1F));
    }
}

typedef struct {
    uint64_t hi;
    uint64_t lo;
} U128;

static inline U128 u128_zero(void) {
    U128 z = {0u, 0u};
    return z;
}
static inline U128 u128_add(U128 a, U128 b) {
    U128 r;
    r.lo = a.lo + b.lo;
    uint64_t carry = (r.lo < a.lo) ? 1u : 0u;
    r.hi = a.hi + b.hi + carry;
    return r;
}
static inline U128 u128_add_u64(U128 a, uint64_t b) {
    U128 bv = {0u, b};
    return u128_add(a, bv);
}
static inline U128 u128_mul_small(U128 a, uint64_t m) {
    uint64_t a_lo = a.lo & UINT64_C(0xFFFFFFFF);
    uint64_t a_hi = a.lo >> 32u;
    uint64_t p0 = a_lo * m;
    uint64_t p1 = a_hi * m + (p0 >> 32u);
    U128 r;
    r.lo = (p0 & UINT64_C(0xFFFFFFFF)) | (p1 << 32u);
    r.hi = a.hi * m + (p1 >> 32u);
    return r;
}
static void print_u128(U128 v) {
    if (v.hi == 0u) {
        printf("%" PRIu64, v.lo);
        return;
    }
    char buf[48];
    int len = 0;
    while (v.hi != 0u || v.lo != 0u) {
        uint64_t rem = 0u;
        uint32_t limbs[4] = {
            (uint32_t)(v.hi >> 32u),
            (uint32_t)(v.hi & UINT64_C(0xFFFFFFFF)),
            (uint32_t)(v.lo >> 32u),
            (uint32_t)(v.lo & UINT64_C(0xFFFFFFFF))
        };
        uint32_t q[4];
        for (int i = 0; i < 4; i++) {
            uint64_t cur = (rem << 32u) | (uint64_t)limbs[i];
            q[i] = (uint32_t)(cur / 10u);
            rem = cur % 10u;
        }
        buf[len++] = (char)('0' + rem);
        v.hi = ((uint64_t)q[0] << 32u) | (uint64_t)q[1];
        v.lo = ((uint64_t)q[2] << 32u) | (uint64_t)q[3];
    }
    for (int i = len - 1; i >= 0; i--) putchar(buf[i]);
}

/* ---------- Open-addressing multiset hash table for syndromes ---------- */

typedef struct {
    uint64_t syn;
    uint64_t payload;
} HTEntry;

typedef struct {
    HTEntry *entries;
    size_t cap;
    size_t mask;
    size_t count;
} HashTable;

static int ht_check_capacity(uint64_t expected_items) {
    if (expected_items > (MAX_HT_CAP - 16u) / 2u) {
        fprintf(stderr, "ERROR: hash table expected_items=%" PRIu64 " exceeds safe capacity bound\n",
                expected_items);
        return 2;
    }
    uint64_t need = expected_items * 2u + 16u;
    uint64_t cap = 1024u;
    while (cap < need) {
        if (cap > MAX_HT_CAP / 2u) {
            fprintf(stderr, "ERROR: hash table cap exceeds MAX_HT_CAP\n");
            return 2;
        }
        cap <<= 1u;
    }
    if (cap > (uint64_t)(SIZE_MAX / sizeof(HTEntry))) {
        fprintf(stderr, "ERROR: hash table byte size overflow\n");
        return 2;
    }
    return 0;
}

static int ht_init(HashTable *ht, uint64_t expected_items) {
    int crc = ht_check_capacity(expected_items);
    if (crc != 0) return crc;
    uint64_t need = expected_items * 2u + 16u;
    uint64_t cap = 1024u;
    while (cap < need) cap <<= 1u;
    ht->entries = (HTEntry *)malloc((size_t)cap * sizeof(HTEntry));
    if (!ht->entries) {
        fprintf(stderr, "ERROR: hash table allocation failed\n");
        return 3;
    }
    for (size_t i = 0u; i < (size_t)cap; i++) ht->entries[i].syn = EMPTY_SYN;
    ht->cap = (size_t)cap;
    ht->mask = (size_t)cap - 1u;
    ht->count = 0u;
    return 0;
}

static void ht_free(HashTable *ht) {
    free(ht->entries);
    ht->entries = NULL;
    ht->cap = 0u;
    ht->mask = 0u;
    ht->count = 0u;
}

static inline void ht_insert(HashTable *ht, uint64_t syn, uint64_t payload) {
    size_t idx = (size_t)mix64(syn) & ht->mask;
    while (ht->entries[idx].syn != EMPTY_SYN) {
        idx = (idx + 1u) & ht->mask;
    }
    ht->entries[idx].syn = syn;
    ht->entries[idx].payload = payload;
    ht->count++;
}

/* ---------- Strict ASCII LF-only input parser ---------- */

static int parse_int_strict(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < (long)min_v || v > (long)max_v) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static inline bool is_lf_ws(int c) {
    return (c == ' ' || c == '\n' || c == '\t');
}

static int read_int_token_strict(FILE *fp, int min_v, int max_v, int *out) {
    int c;
    for (;;) {
        c = fgetc(fp);
        if (c == EOF) return ferror(fp) ? -2 : -1;
        if (c == '\r' || c == '\0') return -2;
        if (!is_lf_ws(c)) break;
    }
    char buf[64];
    size_t len = 0u;
    while (c != EOF && !is_lf_ws(c)) {
        if (c == '\r' || c == '\0') return -2;
        if (len + 1u >= sizeof(buf)) return -1;
        if (c < '0' || c > '9') return -1;
        buf[len++] = (char)c;
        c = fgetc(fp);
    }
    if (c == EOF && ferror(fp)) return -2;
    if (c == '\r' || c == '\0') return -2;
    buf[len] = '\0';
    return parse_int_strict(buf, min_v, max_v, out);
}

static int check_eof_strict(FILE *fp) {
    int c;
    for (;;) {
        c = fgetc(fp);
        if (c == EOF) return ferror(fp) ? -2 : 0;
        if (c == '\r' || c == '\0') return -2;
        if (!is_lf_ws(c)) return -1;
    }
}

static uint64_t elapsed_us_since(struct timespec t0, struct timespec t1) {
    int64_t sec = (int64_t)(t1.tv_sec - t0.tv_sec);
    int64_t nsec = (int64_t)(t1.tv_nsec - t0.tv_nsec);
    int64_t total_ns = sec * INT64_C(1000000000) + nsec;
    if (total_ns < 0) return 0u;
    return (uint64_t)(total_ns / INT64_C(1000));
}

/* ---------- GF(25) Hermitian code context & syndrome packing ---------- */

static inline uint64_t pack_syn_f25(const uint8_t *s, int r) {
    uint64_t out = 0u;
    for (int i = 0; i < r; i++) {
        out |= ((uint64_t)s[i]) << (unsigned)(5 * i);
    }
    return out;
}

static inline uint64_t syn_add_f25(uint64_t a, uint64_t b, int r) {
    uint64_t out = 0u;
    for (int i = 0; i < r; i++) {
        unsigned ua = (unsigned)((a >> (unsigned)(5 * i)) & UINT64_C(0x1F));
        unsigned ub = (unsigned)((b >> (unsigned)(5 * i)) & UINT64_C(0x1F));
        out |= ((uint64_t)f25_add[ua][ub]) << (unsigned)(5 * i);
    }
    return out;
}

static inline uint64_t syn_neg_f25(uint64_t a, int r) {
    uint64_t out = 0u;
    for (int i = 0; i < r; i++) {
        unsigned ua = (unsigned)((a >> (unsigned)(5 * i)) & UINT64_C(0x1F));
        out |= ((uint64_t)f25_sub[0][ua]) << (unsigned)(5 * i);
    }
    return out;
}

typedef struct {
    int r;
    int n;
    uint8_t H[MAX_R][MAX_N];
    uint8_t rref[MAX_R][MAX_N];
    int piv_col[MAX_R];
    /* syn_tbl[j][v] = packed syndrome of (v at position j) under Hermitian inner product H * (v^{(5)})^T */
    uint64_t syn_tbl[MAX_N][25];
} CodeF25;

static int build_rref_f25(CodeF25 *code) {
    int r = code->r, n = code->n;
    for (int i = 0; i < r; i++) memcpy(code->rref[i], code->H[i], (size_t)n);
    int row_i = 0;
    for (int col = 0; col < n && row_i < r; col++) {
        int piv = -1;
        for (int rr = row_i; rr < r; rr++) {
            if (code->rref[rr][col] != 0u) { piv = rr; break; }
        }
        if (piv < 0) continue;
        if (piv != row_i) {
            for (int c = 0; c < n; c++) {
                uint8_t tmp = code->rref[row_i][c];
                code->rref[row_i][c] = code->rref[piv][c];
                code->rref[piv][c] = tmp;
            }
        }
        uint8_t iv = f25_inv[code->rref[row_i][col]];
        for (int c = 0; c < n; c++) code->rref[row_i][c] = f25_mul[code->rref[row_i][c]][iv];
        for (int rr = 0; rr < r; rr++) {
            if (rr != row_i && code->rref[rr][col] != 0u) {
                uint8_t f = code->rref[rr][col];
                for (int c = 0; c < n; c++) {
                    code->rref[rr][c] = f25_sub[code->rref[rr][c]][f25_mul[f][code->rref[row_i][c]]];
                }
            }
        }
        code->piv_col[row_i] = col;
        row_i++;
    }
    return row_i;
}

static bool in_rowspace_f25(const CodeF25 *code, const int *pos, const uint8_t *val, int w) {
    uint8_t vec[MAX_N];
    memset(vec, 0, (size_t)code->n);
    for (int t = 0; t < w; t++) vec[pos[t]] = val[t];
    for (int i = 0; i < code->r; i++) {
        uint8_t c = vec[code->piv_col[i]];
        if (c != 0u) {
            for (int j = 0; j < code->n; j++) {
                if (code->rref[i][j] != 0u) {
                    vec[j] = f25_sub[vec[j]][f25_mul[c][code->rref[i][j]]];
                }
            }
        }
    }
    for (int j = 0; j < code->n; j++) {
        if (vec[j] != 0u) return false;
    }
    return true;
}

static bool verify_hermitian_perp_f25(const CodeF25 *code, const int *pos, const uint8_t *val, int w) {
    for (int i = 0; i < code->r; i++) {
        uint8_t acc = 0u;
        for (int t = 0; t < w; t++) {
            acc = f25_add[acc][f25_mul[code->H[i][pos[t]]][f25_conj[val[t]]]];
        }
        if (acc != 0u) return false;
    }
    return true;
}

/* Count combinations C(m, k) safely */
static uint64_t comb_u64(int m, int k) {
    if (k < 0 || k > m) return 0u;
    if (k == 0 || k == m) return 1u;
    if (k > m - k) k = m - k;
    uint64_t res = 1u;
    for (int i = 1; i <= k; i++) {
        res = (res * (uint64_t)(m - k + i)) / (uint64_t)i;
    }
    return res;
}

static uint64_t expected_left_items(int left_n, int left_w) {
    uint64_t c = comb_u64(left_n, left_w);
    uint64_t p24 = 1u;
    for (int i = 0; i < left_w; i++) p24 *= UINT64_C(24);
    if (c > UINT64_MAX / p24) return UINT64_MAX;
    return c * p24;
}

/* Populate HT with all left_w-tuples in [0..p-1] with arbitrary nonzero GF(25)^* values */
static void populate_left_f25(HashTable *ht, const CodeF25 *code, int p, int left_w) {
    int r = code->r;
    if (left_w == 0) {
        ht_insert(ht, 0u, 0u);
        return;
    }
    if (left_w == 1) {
        for (int i0 = 0; i0 < p; i0++) {
            for (int c0 = 1; c0 < 25; c0++) {
                ht_insert(ht, code->syn_tbl[i0][c0], pack1(i0, c0));
            }
        }
        return;
    }
    if (left_w == 2) {
        for (int i0 = 0; i0 < p - 1; i0++) {
            for (int c0 = 1; c0 < 25; c0++) {
                uint64_t s0 = code->syn_tbl[i0][c0];
                for (int i1 = i0 + 1; i1 < p; i1++) {
                    for (int c1 = 1; c1 < 25; c1++) {
                        uint64_t s = syn_add_f25(s0, code->syn_tbl[i1][c1], r);
                        ht_insert(ht, s, pack2(i0, c0, i1, c1));
                    }
                }
            }
        }
        return;
    }
    if (left_w == 3) {
        for (int i0 = 0; i0 < p - 2; i0++) {
            for (int c0 = 1; c0 < 25; c0++) {
                uint64_t s0 = code->syn_tbl[i0][c0];
                for (int i1 = i0 + 1; i1 < p - 1; i1++) {
                    for (int c1 = 1; c1 < 25; c1++) {
                        uint64_t s1 = syn_add_f25(s0, code->syn_tbl[i1][c1], r);
                        for (int i2 = i1 + 1; i2 < p; i2++) {
                            for (int c2 = 1; c2 < 25; c2++) {
                                uint64_t s2 = syn_add_f25(s1, code->syn_tbl[i2][c2], r);
                                ht_insert(ht, s2, pack3(i0, c0, i1, c1, i2, c2));
                            }
                        }
                    }
                }
            }
        }
    }
}

typedef struct {
    bool found;
    int w;
    int pos[MAX_W + 2];
    uint8_t val[MAX_W + 2];
} WitnessF25;

static void probe_and_record_f25(
    const HashTable *ht,
    const CodeF25 *code,
    int left_w,
    int p,
    const int *rpos,
    const uint8_t *rval,
    int right_w,
    uint64_t right_syn,
    bool stop_on_witness,
    atomic_int *wit_best_j0,
    U128 *stab_cnt,
    U128 *log_cnt,
    WitnessF25 *wit_out
) {
    uint64_t target = syn_neg_f25(right_syn, code->r);
    size_t idx = (size_t)mix64(target) & ht->mask;
    while (ht->entries[idx].syn != EMPTY_SYN) {
        if (ht->entries[idx].syn == target) {
            int pos[MAX_W + 2];
            uint8_t val[MAX_W + 2];
            int k = 0;
            if (left_w > 0) {
                unpack_k(ht->entries[idx].payload, left_w, pos, val);
                k = left_w;
            }
            pos[k] = p;
            val[k] = 1u;
            k++;
            for (int t = 0; t < right_w; t++) {
                pos[k] = rpos[t];
                val[k] = rval[t];
                k++;
            }
            if (in_rowspace_f25(code, pos, val, k)) {
                *stab_cnt = u128_add_u64(*stab_cnt, 1u);
            } else {
                *log_cnt = u128_add_u64(*log_cnt, 1u);
                if (stop_on_witness && wit_out && !wit_out->found) {
                    wit_out->found = true;
                    wit_out->w = k;
                    for (int t = 0; t < k; t++) {
                        wit_out->pos[t] = pos[t];
                        wit_out->val[t] = val[t];
                    }
                    if (wit_best_j0) {
                        int my_j0 = (right_w > 0 && rpos != NULL) ? rpos[0] : 0;
                        int cur = atomic_load_explicit(wit_best_j0, memory_order_relaxed);
                        while (my_j0 < cur &&
                               !atomic_compare_exchange_weak_explicit(
                                   wit_best_j0, &cur, my_j0, memory_order_relaxed, memory_order_relaxed)) {
                        }
                    }
                    return;
                }
            }
        }
        idx = (idx + 1u) & ht->mask;
    }
}

typedef struct {
    const CodeF25 *code;
    const HashTable *ht;
    int p;
    int left_w;
    int right_w;
    int tid;
    int nthreads;
    bool stop_on_witness;
    atomic_int *wit_best_j0;
    U128 stab_cnt;
    U128 log_cnt;
    WitnessF25 wit;
} MitmWorkerArg;

static void *mitm_worker_f25(void *arg_void) {
    MitmWorkerArg *wa = (MitmWorkerArg *)arg_void;
    const CodeF25 *code = wa->code;
    const HashTable *ht = wa->ht;
    int p = wa->p;
    int r = code->r;
    int n = code->n;
    int left_w = wa->left_w;
    int right_w = wa->right_w;
    uint64_t sp = code->syn_tbl[p][1];

    wa->stab_cnt = u128_zero();
    wa->log_cnt = u128_zero();
    wa->wit.found = false;

    if (right_w == 0) {
        if (wa->tid == 0) {
            probe_and_record_f25(ht, code, left_w, p, NULL, NULL, 0, sp,
                                 wa->stop_on_witness, wa->wit_best_j0,
                                 &wa->stab_cnt, &wa->log_cnt, &wa->wit);
        }
        return NULL;
    }

    if (right_w == 1) {
        for (int j0 = p + 1 + wa->tid; j0 < n; j0 += wa->nthreads) {
            if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
            int rpos[1] = {j0};
            for (int c0 = 1; c0 < 25; c0++) {
                uint8_t rval[1] = {(uint8_t)c0};
                uint64_t s = syn_add_f25(sp, code->syn_tbl[j0][c0], r);
                probe_and_record_f25(ht, code, left_w, p, rpos, rval, 1, s,
                                     wa->stop_on_witness, wa->wit_best_j0,
                                     &wa->stab_cnt, &wa->log_cnt, &wa->wit);
                if (wa->stop_on_witness && wa->wit.found) return NULL;
            }
        }
        return NULL;
    }

    if (right_w == 2) {
        for (int j0 = p + 1 + wa->tid; j0 < n - 1; j0 += wa->nthreads) {
            if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
            for (int c0 = 1; c0 < 25; c0++) {
                uint64_t s0 = syn_add_f25(sp, code->syn_tbl[j0][c0], r);
                for (int j1 = j0 + 1; j1 < n; j1++) {
                    int rpos[2] = {j0, j1};
                    for (int c1 = 1; c1 < 25; c1++) {
                        uint8_t rval[2] = {(uint8_t)c0, (uint8_t)c1};
                        uint64_t s1 = syn_add_f25(s0, code->syn_tbl[j1][c1], r);
                        probe_and_record_f25(ht, code, left_w, p, rpos, rval, 2, s1,
                                             wa->stop_on_witness, wa->wit_best_j0,
                                             &wa->stab_cnt, &wa->log_cnt, &wa->wit);
                        if (wa->stop_on_witness && wa->wit.found) return NULL;
                    }
                }
            }
        }
        return NULL;
    }

    if (right_w == 3) {
        for (int j0 = p + 1 + wa->tid; j0 < n - 2; j0 += wa->nthreads) {
            if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
            for (int c0 = 1; c0 < 25; c0++) {
                uint64_t s0 = syn_add_f25(sp, code->syn_tbl[j0][c0], r);
                for (int j1 = j0 + 1; j1 < n - 1; j1++) {
                    if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
                    for (int c1 = 1; c1 < 25; c1++) {
                        uint64_t s1 = syn_add_f25(s0, code->syn_tbl[j1][c1], r);
                        for (int j2 = j1 + 1; j2 < n; j2++) {
                            int rpos[3] = {j0, j1, j2};
                            for (int c2 = 1; c2 < 25; c2++) {
                                uint8_t rval[3] = {(uint8_t)c0, (uint8_t)c1, (uint8_t)c2};
                                uint64_t s2 = syn_add_f25(s1, code->syn_tbl[j2][c2], r);
                                probe_and_record_f25(ht, code, left_w, p, rpos, rval, 3, s2,
                                                     wa->stop_on_witness, wa->wit_best_j0,
                                                     &wa->stab_cnt, &wa->log_cnt, &wa->wit);
                                if (wa->stop_on_witness && wa->wit.found) return NULL;
                            }
                        }
                    }
                }
            }
        }
        return NULL;
    }

    if (right_w == 4) {
        for (int j0 = p + 1 + wa->tid; j0 < n - 3; j0 += wa->nthreads) {
            if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
            for (int c0 = 1; c0 < 25; c0++) {
                uint64_t s0 = syn_add_f25(sp, code->syn_tbl[j0][c0], r);
                for (int j1 = j0 + 1; j1 < n - 2; j1++) {
                    if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
                    for (int c1 = 1; c1 < 25; c1++) {
                        uint64_t s1 = syn_add_f25(s0, code->syn_tbl[j1][c1], r);
                        for (int j2 = j1 + 1; j2 < n - 1; j2++) {
                            if (wa->stop_on_witness && j0 > atomic_load_explicit(wa->wit_best_j0, memory_order_relaxed)) return NULL;
                            for (int c2 = 1; c2 < 25; c2++) {
                                uint64_t s2 = syn_add_f25(s1, code->syn_tbl[j2][c2], r);
                                for (int j3 = j2 + 1; j3 < n; j3++) {
                                    int rpos[4] = {j0, j1, j2, j3};
                                    for (int c3 = 1; c3 < 25; c3++) {
                                        uint8_t rval[4] = {(uint8_t)c0, (uint8_t)c1, (uint8_t)c2, (uint8_t)c3};
                                        uint64_t s3 = syn_add_f25(s2, code->syn_tbl[j3][c3], r);
                                        probe_and_record_f25(ht, code, left_w, p, rpos, rval, 4, s3,
                                                             wa->stop_on_witness, wa->wit_best_j0,
                                                             &wa->stab_cnt, &wa->log_cnt, &wa->wit);
                                        if (wa->stop_on_witness && wa->wit.found) return NULL;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_weight_mitm_f25(
    const CodeF25 *code,
    int w,
    int nthreads,
    bool stop_on_witness,
    U128 *out_stab,
    U128 *out_log,
    WitnessF25 *out_wit
) {
    *out_stab = u128_zero();
    *out_log = u128_zero();
    if (out_wit) out_wit->found = false;
    if (w > code->n) return 0;

    /* Split w = left_w + 1 (pivot p) + right_w, with left_w <= 3 and right_w <= 4.
       For w <= 6: left_w = (w - 1) / 2 (so w=1..6 -> left_w = 0,0,1,1,2,2; right_w = 0,1,1,2,2,3).
       For w == 7: left_w = 3, right_w = 3 (or left_w = 2, right_w = 4 when stop_on_witness so witness search stays tiny!). */
    int left_w = (w <= 6) ? ((w - 1) / 2) : (stop_on_witness ? 2 : 3);
    int right_w = w - 1 - left_w;
    if (left_w < 0 || left_w > 3 || right_w < 0 || right_w > 4) {
        fprintf(stderr, "ERROR: unsupported GF(25) MITM split for weight %d (left=%d, right=%d)\n",
                w, left_w, right_w);
        return 1;
    }

    /* Upfront capacity guard across all pivots p */
    int max_p = code->n - 1 - right_w;
    if (max_p < left_w) return 0;
    uint64_t worst_left = expected_left_items(max_p, left_w);
    int crc = ht_check_capacity(worst_left);
    if (crc != 0) return crc;

    for (int p = left_w; p <= max_p; p++) {
        if (stop_on_witness && out_wit && out_wit->found) break;
        atomic_int wit_best_j0;
        atomic_init(&wit_best_j0, INT_MAX);
        HashTable ht;
        uint64_t exp_items = expected_left_items(p, left_w);
        int hrc = ht_init(&ht, exp_items);
        if (hrc != 0) return hrc;
        populate_left_f25(&ht, code, p, left_w);

        int nt = (nthreads > 1 && right_w >= 1) ? nthreads : 1;
        pthread_t threads[MAX_THREADS];
        MitmWorkerArg args[MAX_THREADS];

        if (nt == 1) {
            args[0].code = code;
            args[0].ht = &ht;
            args[0].p = p;
            args[0].left_w = left_w;
            args[0].right_w = right_w;
            args[0].tid = 0;
            args[0].nthreads = 1;
            args[0].stop_on_witness = stop_on_witness;
            args[0].wit_best_j0 = &wit_best_j0;
            mitm_worker_f25(&args[0]);
            *out_stab = u128_add(*out_stab, args[0].stab_cnt);
            *out_log = u128_add(*out_log, args[0].log_cnt);
            if (stop_on_witness && args[0].wit.found && out_wit && !out_wit->found) {
                *out_wit = args[0].wit;
            }
        } else {
            int started = 0;
            for (int t = 0; t < nt; t++) {
                args[t].code = code;
                args[t].ht = &ht;
                args[t].p = p;
                args[t].left_w = left_w;
                args[t].right_w = right_w;
                args[t].tid = t;
                args[t].nthreads = nt;
                args[t].stop_on_witness = stop_on_witness;
                args[t].wit_best_j0 = &wit_best_j0;
                int rc = pthread_create(&threads[t], NULL, mitm_worker_f25, &args[t]);
                if (rc != 0) {
                    fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
                    for (int j = 0; j < started; j++) {
                        if (pthread_join(threads[j], NULL) != 0) {
                            ht_free(&ht);
                            fflush(stderr);
                            return 3;
                        }
                    }
                    ht_free(&ht);
                    return 3;
                }
                started++;
            }
            for (int t = 0; t < nt; t++) {
                int rc = pthread_join(threads[t], NULL);
                if (rc != 0) {
                    fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
                    ht_free(&ht);
                    return 3;
                }
                *out_stab = u128_add(*out_stab, args[t].stab_cnt);
                *out_log = u128_add(*out_log, args[t].log_cnt);
                if (stop_on_witness && args[t].wit.found && out_wit) {
                    if (!out_wit->found ||
                        (right_w > 0 && args[t].wit.pos[left_w + 1] < out_wit->pos[left_w + 1])) {
                        *out_wit = args[t].wit;
                    }
                }
            }
        }
        ht_free(&ht);
    }

    /* Multiply projective counts by 24 = |GF(25)^*| */
    *out_stab = u128_mul_small(*out_stab, UINT64_C(24));
    *out_log = u128_mul_small(*out_log, UINT64_C(24));
    return 0;
}

/* ---------- Projective-Normalized exact w = 6 MITM (valid whenever w <= 3 has zero codewords) ---------- */

#define BLOOM5_BITS UINT32_C(9765625)
#define BLOOM5_BYTES ((BLOOM5_BITS + UINT32_C(7)) / UINT32_C(8))

static inline uint64_t syn_proj_norm_f25(uint64_t syn, int r, uint32_t *out_b5) {
    int lead = -1;
    uint8_t v[MAX_R];
    for (int i = 0; i < r; i++) {
        v[i] = (uint8_t)((syn >> (unsigned)(5 * i)) & UINT64_C(31));
        if (v[i] != 0u) lead = i;
    }
    if (lead < 0) {
        if (out_b5) *out_b5 = 0u;
        return 0u;
    }
    uint8_t iv = f25_inv[v[lead]];
    uint64_t norm = 0u;
    uint8_t nv[MAX_R];
    for (int i = 0; i < r; i++) {
        uint8_t x = f25_mul[v[i]][iv];
        nv[i] = x;
        norm |= ((uint64_t)x) << (unsigned)(5 * i);
    }
    if (out_b5 && r >= 6) {
        *out_b5 = (uint32_t)nv[r - 2] +
                  UINT32_C(25) * ((uint32_t)nv[r - 3] +
                  UINT32_C(25) * ((uint32_t)nv[r - 4] +
                  UINT32_C(25) * ((uint32_t)nv[r - 5] +
                  UINT32_C(25) * (uint32_t)nv[r - 6])));
    }
    return norm;
}

typedef struct {
    const CodeF25 *code;
    const HashTable *ht;
    const uint8_t *bloom;
    int p;
    int tid;
    int nthreads;
    U128 stab_cnt;
    U128 log_cnt;
} Proj6WorkerArg;

static void *proj6_worker_f25(void *arg_void) {
    Proj6WorkerArg *wa = (Proj6WorkerArg *)arg_void;
    const CodeF25 *code = wa->code;
    const HashTable *ht = wa->ht;
    const uint8_t *bloom = wa->bloom;
    int p = wa->p;
    int r = code->r;
    int n = code->n;
    uint64_t sp = code->syn_tbl[p][1];

    wa->stab_cnt = u128_zero();
    wa->log_cnt = u128_zero();

    for (int j0 = p + 1 + wa->tid; j0 < n - 2; j0 += wa->nthreads) {
        uint64_t s0 = code->syn_tbl[j0][1];
        for (int j1 = j0 + 1; j1 < n - 1; j1++) {
            for (int d1 = 1; d1 < 25; d1++) {
                uint64_t s1 = syn_add_f25(s0, code->syn_tbl[j1][d1], r);
                for (int j2 = j1 + 1; j2 < n; j2++) {
                    for (int d2 = 1; d2 < 25; d2++) {
                        uint64_t sr = syn_add_f25(s1, code->syn_tbl[j2][d2], r);
                        uint32_t b5 = 0u;
                        uint64_t nr = syn_proj_norm_f25(sr, r, bloom ? &b5 : NULL);
                        if (bloom && !((bloom[b5 >> 3u] >> (b5 & 7u)) & 1u)) continue;
                        size_t idx = (size_t)mix64(nr) & ht->mask;
                        while (ht->entries[idx].syn != EMPTY_SYN) {
                            if (ht->entries[idx].syn == nr) {
                                int pos[6];
                                uint8_t val[6];
                                unpack_k(ht->entries[idx].payload, 2, pos, val);
                                uint64_t sl = syn_add_f25(
                                    syn_add_f25(code->syn_tbl[pos[0]][val[0]],
                                                code->syn_tbl[pos[1]][val[1]], r),
                                    sp, r);
                                int lead = -1;
                                for (int i = r - 1; i >= 0; i--) {
                                    if (((sl >> (unsigned)(5 * i)) & UINT64_C(31)) != 0u) {
                                        lead = i;
                                        break;
                                    }
                                }
                                if (lead >= 0) {
                                    uint8_t lv = (uint8_t)((sl >> (unsigned)(5 * lead)) & UINT64_C(31));
                                    uint8_t rv = (uint8_t)((sr >> (unsigned)(5 * lead)) & UINT64_C(31));
                                    uint8_t conj_alpha = f25_mul[f25_sub[0][lv]][f25_inv[rv]];
                                    uint8_t alpha = f25_conj[conj_alpha];
                                    pos[2] = p;
                                    val[2] = 1u;
                                    pos[3] = j0;
                                    val[3] = alpha;
                                    pos[4] = j1;
                                    val[4] = f25_mul[alpha][d1];
                                    pos[5] = j2;
                                    val[5] = f25_mul[alpha][d2];
                                    if (in_rowspace_f25(code, pos, val, 6)) {
                                        wa->stab_cnt = u128_add_u64(wa->stab_cnt, 1u);
                                    } else {
                                        wa->log_cnt = u128_add_u64(wa->log_cnt, 1u);
                                    }
                                }
                            }
                            idx = (idx + 1u) & ht->mask;
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

static int run_weight_mitm_f25_proj6(
    const CodeF25 *code,
    int nthreads,
    U128 *out_stab,
    U128 *out_log
) {
    *out_stab = u128_zero();
    *out_log = u128_zero();
    if (6 > code->n) return 0;

    int max_p = code->n - 4;
    if (max_p < 2) return 0;
    uint64_t worst_left = expected_left_items(max_p, 2);
    int crc = ht_check_capacity(worst_left);
    if (crc != 0) return crc;

    uint8_t *bloom = NULL;
    if (code->r >= 6) {
        bloom = (uint8_t *)malloc(BLOOM5_BYTES);
        if (!bloom) {
            fprintf(stderr, "ERROR: bloom allocation failed\n");
            return 3;
        }
    }

    int r = code->r;
    for (int p = 2; p <= max_p; p++) {
        HashTable ht;
        uint64_t exp_items = expected_left_items(p, 2);
        int hrc = ht_init(&ht, exp_items);
        if (hrc != 0) {
            free(bloom);
            return hrc;
        }
        if (bloom) memset(bloom, 0, BLOOM5_BYTES);

        uint64_t sp = code->syn_tbl[p][1];
        for (int i0 = 0; i0 < p - 1; i0++) {
            for (int c0 = 1; c0 < 25; c0++) {
                uint64_t s0 = syn_add_f25(code->syn_tbl[i0][c0], sp, r);
                for (int i1 = i0 + 1; i1 < p; i1++) {
                    for (int c1 = 1; c1 < 25; c1++) {
                        uint64_t sl = syn_add_f25(s0, code->syn_tbl[i1][c1], r);
                        uint32_t b5 = 0u;
                        uint64_t nl = syn_proj_norm_f25(sl, r, bloom ? &b5 : NULL);
                        if (bloom) bloom[b5 >> 3u] |= (uint8_t)(1u << (b5 & 7u));
                        ht_insert(&ht, nl, pack2(i0, c0, i1, c1));
                    }
                }
            }
        }

        int nt = (nthreads > 1) ? nthreads : 1;
        pthread_t threads[MAX_THREADS];
        Proj6WorkerArg args[MAX_THREADS];
        if (nt == 1) {
            args[0].code = code;
            args[0].ht = &ht;
            args[0].bloom = bloom;
            args[0].p = p;
            args[0].tid = 0;
            args[0].nthreads = 1;
            proj6_worker_f25(&args[0]);
            *out_stab = u128_add(*out_stab, args[0].stab_cnt);
            *out_log = u128_add(*out_log, args[0].log_cnt);
        } else {
            int started = 0;
            for (int t = 0; t < nt; t++) {
                args[t].code = code;
                args[t].ht = &ht;
                args[t].bloom = bloom;
                args[t].p = p;
                args[t].tid = t;
                args[t].nthreads = nt;
                int rc = pthread_create(&threads[t], NULL, proj6_worker_f25, &args[t]);
                if (rc != 0) {
                    fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
                    for (int j = 0; j < started; j++) {
                        if (pthread_join(threads[j], NULL) != 0) {
                            ht_free(&ht);
                            free(bloom);
                            fflush(stderr);
                            return 3;
                        }
                    }
                    ht_free(&ht);
                    free(bloom);
                    return 3;
                }
                started++;
            }
            for (int t = 0; t < nt; t++) {
                int rc = pthread_join(threads[t], NULL);
                if (rc != 0) {
                    fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
                    ht_free(&ht);
                    free(bloom);
                    return 3;
                }
                *out_stab = u128_add(*out_stab, args[t].stab_cnt);
                *out_log = u128_add(*out_log, args[t].log_cnt);
            }
        }
        ht_free(&ht);
    }

    free(bloom);
    *out_stab = u128_mul_small(*out_stab, UINT64_C(24));
    *out_log = u128_mul_small(*out_log, UINT64_C(24));
    return 0;
}

/* ---------- PG(4, 25) exact completeness checker (--pg4-complete) ---------- */

static const uint32_t PG4_OFF[5] = {0u, 390625u, 406250u, 406875u, 406900u};

static inline uint32_t pg4_pt_to_idx(const uint8_t v[5]) {
    int lead = 0;
    while (lead < 5 && v[lead] == 0u) lead++;
    if (lead == 5) return UINT32_MAX;
    uint8_t iv = f25_inv[v[lead]];
    uint32_t acc = 0u;
    for (int i = lead + 1; i < 5; i++) acc = acc * 25u + (uint32_t)f25_mul[iv][v[i]];
    return PG4_OFF[lead] + acc;
}

static inline void pg4_idx_to_pt(uint32_t idx, uint8_t v[5]) {
    memset(v, 0, 5);
    int lead = 0;
    while (lead < 4 && idx >= PG4_OFF[lead + 1]) lead++;
    uint32_t rem = idx - PG4_OFF[lead];
    v[lead] = 1u;
    for (int i = 4; i > lead; i--) {
        v[i] = (uint8_t)(rem % 25u);
        rem /= 25u;
    }
}

typedef struct {
    int n;
    int tid;
    int nthreads;
    uint8_t cols[MAX_N][5];
    uint8_t *bm;
} Pg4WorkerArg;

static void *pg4_worker_fn(void *arg_void) {
    Pg4WorkerArg *wa = (Pg4WorkerArg *)arg_void;
    int n = wa->n;
    uint8_t *bm = wa->bm;
    for (int i = wa->tid; i < n; i += wa->nthreads) {
        uint32_t idx0 = pg4_pt_to_idx(wa->cols[i]);
        if (idx0 != UINT32_MAX) bm[idx0 >> 3u] |= (uint8_t)(1u << (idx0 & 7u));
        for (int j = i + 1; j < n; j++) {
            uint8_t line[24][5];
            for (int c1 = 1; c1 < 25; c1++) {
                for (int r = 0; r < 5; r++) {
                    line[c1 - 1][r] = f25_add[wa->cols[i][r]][f25_mul[c1][wa->cols[j][r]]];
                }
                uint32_t li = pg4_pt_to_idx(line[c1 - 1]);
                if (li != UINT32_MAX) bm[li >> 3u] |= (uint8_t)(1u << (li & 7u));
            }
            for (int k = j + 1; k < n; k++) {
                uint8_t ck_mul[25][5];
                for (int c2 = 1; c2 < 25; c2++) {
                    for (int r = 0; r < 5; r++) ck_mul[c2][r] = f25_mul[c2][wa->cols[k][r]];
                }
                for (int c1 = 1; c1 < 25; c1++) {
                    const uint8_t *L = line[c1 - 1];
                    for (int c2 = 1; c2 < 25; c2++) {
                        uint8_t v[5];
                        v[0] = f25_add[L[0]][ck_mul[c2][0]];
                        v[1] = f25_add[L[1]][ck_mul[c2][1]];
                        v[2] = f25_add[L[2]][ck_mul[c2][2]];
                        v[3] = f25_add[L[3]][ck_mul[c2][3]];
                        v[4] = f25_add[L[4]][ck_mul[c2][4]];
                        uint32_t pidx = pg4_pt_to_idx(v);
                        if (pidx != UINT32_MAX) bm[pidx >> 3u] |= (uint8_t)(1u << (pidx & 7u));
                    }
                }
            }
        }
    }
    return NULL;
}

static int finish_stdout(void) {
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}

static int run_pg4_complete_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int r = 0, n = 0;
    int rc_r = read_int_token_strict(fp, 1, MAX_R, &r);
    int rc_n = (rc_r == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_r;
    if (rc_r != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (r != 5) {
        fprintf(stderr, "ERROR: --pg4-complete requires r == 5, got %d\n", r);
        fclose(fp);
        return 2;
    }
    uint8_t H[5][MAX_N];
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 24, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(25) entry at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            H[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    size_t bm_bytes = (PG4_25_POINTS + 7u) / 8u;
    uint8_t *bms[MAX_THREADS];
    for (int t = 0; t < MAX_THREADS; t++) bms[t] = NULL;
    for (int t = 0; t < nthreads; t++) {
        bms[t] = (uint8_t *)calloc(bm_bytes, 1u);
        if (!bms[t]) {
            fprintf(stderr, "ERROR: bitmap allocation failed\n");
            for (int j = 0; j < t; j++) free(bms[j]);
            return 3;
        }
    }

    Pg4WorkerArg args[MAX_THREADS];
    for (int t = 0; t < nthreads; t++) {
        args[t].n = n;
        args[t].tid = t;
        args[t].nthreads = nthreads;
        args[t].bm = bms[t];
        for (int j = 0; j < n; j++) {
            for (int i = 0; i < 5; i++) args[t].cols[j][i] = H[i][j];
        }
    }

    if (nthreads == 1) {
        pg4_worker_fn(&args[0]);
    } else {
        pthread_t threads[MAX_THREADS];
        int started = 0;
        for (int t = 0; t < nthreads; t++) {
            int rc = pthread_create(&threads[t], NULL, pg4_worker_fn, &args[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
                for (int j = 0; j < started; j++) {
                    if (pthread_join(threads[j], NULL) != 0) {
                        for (int q = 0; q < nthreads; q++) free(bms[q]);
                        return 3;
                    }
                }
                for (int q = 0; q < nthreads; q++) free(bms[q]);
                return 3;
            }
            started++;
        }
        for (int t = 0; t < nthreads; t++) {
            int rc = pthread_join(threads[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
                for (int q = 0; q < nthreads; q++) free(bms[q]);
                return 3;
            }
        }
        for (int t = 1; t < nthreads; t++) {
            for (size_t b = 0u; b < bm_bytes; b++) bms[0][b] |= bms[t][b];
        }
    }

    uint32_t missing = 0u;
    uint32_t sample_uncov[32];
    uint32_t sample_cnt = 0u;
    for (uint32_t idx = 0u; idx < PG4_25_POINTS; idx++) {
        if (((bms[0][idx >> 3u] >> (idx & 7u)) & 1u) == 0u) {
            missing++;
            if (sample_cnt < 32u) sample_uncov[sample_cnt++] = idx;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    printf("{\"mode\":\"pg4_complete\",\"n\":%d,\"projective_points\":%u,\"missing\":%u,"
           "\"complete\":%s,\"elapsed_us\":%" PRIu64 ",\"uncovered_points\":[",
           n, PG4_25_POINTS, missing, (missing == 0u) ? "true" : "false", elapsed_us);
    for (uint32_t i = 0u; i < sample_cnt; i++) {
        uint8_t pt[5];
        pg4_idx_to_pt(sample_uncov[i], pt);
        if (i > 0u) putchar(',');
        printf("[%u,%u,%u,%u,%u]", (unsigned)pt[0], (unsigned)pt[1], (unsigned)pt[2],
               (unsigned)pt[3], (unsigned)pt[4]);
    }
    printf("]}\n");

    for (int t = 0; t < nthreads; t++) free(bms[t]);
    return finish_stdout();
}

/* ---------- GF(5) symplectic direct MITM mode (--gf5) for verbatim [[20,10,5]]_5 baseline ---------- */

typedef struct {
    int s;
    int n;
    uint8_t X[MAX_S][MAX_N];
    uint8_t Z[MAX_S][MAX_N];
    uint8_t rref[MAX_S][2 * MAX_N];
    int piv_col[MAX_S];
    /* syn_tbl[j][pauli] for pauli in 1..24 (px = pauli%5, pz = pauli/5):
       symplectic syndrome entry i = (X[i][j]*pz - Z[i][j]*px) mod 5, packed 3 bits/entry! */
    uint64_t syn_tbl[MAX_N][25];
} CodeF5;

static inline uint64_t syn_add_f5(uint64_t a, uint64_t b, int s) {
    uint64_t out = 0u;
    for (int i = 0; i < s; i++) {
        unsigned ua = (unsigned)((a >> (unsigned)(3 * i)) & UINT64_C(0x7));
        unsigned ub = (unsigned)((b >> (unsigned)(3 * i)) & UINT64_C(0x7));
        out |= ((uint64_t)((ua + ub) % 5u)) << (unsigned)(3 * i);
    }
    return out;
}

static inline uint64_t syn_neg_f5(uint64_t a, int s) {
    uint64_t out = 0u;
    for (int i = 0; i < s; i++) {
        unsigned ua = (unsigned)((a >> (unsigned)(3 * i)) & UINT64_C(0x7));
        out |= ((uint64_t)((5u - ua) % 5u)) << (unsigned)(3 * i);
    }
    return out;
}

static int build_rref_f5(CodeF5 *code) {
    int s = code->s, n = code->n, cols = 2 * n;
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            code->rref[i][j] = code->X[i][j];
            code->rref[i][n + j] = code->Z[i][j];
        }
    }
    int row_i = 0;
    for (int col = 0; col < cols && row_i < s; col++) {
        int piv = -1;
        for (int rr = row_i; rr < s; rr++) {
            if (code->rref[rr][col] != 0u) { piv = rr; break; }
        }
        if (piv < 0) continue;
        if (piv != row_i) {
            for (int c = 0; c < cols; c++) {
                uint8_t tmp = code->rref[row_i][c];
                code->rref[row_i][c] = code->rref[piv][c];
                code->rref[piv][c] = tmp;
            }
        }
        uint8_t iv = gf5_inv[code->rref[row_i][col]];
        for (int c = 0; c < cols; c++) code->rref[row_i][c] = (uint8_t)(((unsigned)code->rref[row_i][c] * iv) % 5u);
        for (int rr = 0; rr < s; rr++) {
            if (rr != row_i && code->rref[rr][col] != 0u) {
                unsigned f = code->rref[rr][col];
                for (int c = 0; c < cols; c++) {
                    code->rref[rr][c] = (uint8_t)((code->rref[rr][c] + 5u - ((f * code->rref[row_i][c]) % 5u)) % 5u);
                }
            }
        }
        code->piv_col[row_i] = col;
        row_i++;
    }
    return row_i;
}

static bool in_rowspace_f5(const CodeF5 *code, const int *pos, const uint8_t *val, int w) {
    uint8_t vec[2 * MAX_N];
    int n = code->n;
    memset(vec, 0, (size_t)(2 * n));
    for (int t = 0; t < w; t++) {
        vec[pos[t]] = (uint8_t)(val[t] % 5u);
        vec[n + pos[t]] = (uint8_t)(val[t] / 5u);
    }
    for (int i = 0; i < code->s; i++) {
        unsigned c = vec[code->piv_col[i]];
        if (c != 0u) {
            for (int j = 0; j < 2 * n; j++) {
                if (code->rref[i][j] != 0u) {
                    vec[j] = (uint8_t)((vec[j] + 5u - ((c * code->rref[i][j]) % 5u)) % 5u);
                }
            }
        }
    }
    for (int j = 0; j < 2 * n; j++) {
        if (vec[j] != 0u) return false;
    }
    return true;
}

static int run_gf5_direct_mode(const char *path, int max_w, int nthreads, bool find_witness) {
    (void)nthreads; /* GF(5) baseline [[20,10,5]]_5 runs in < 5ms single-threaded cleanly */
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int s = 0, n = 0;
    int rc_s = read_int_token_strict(fp, 1, MAX_S, &s);
    int rc_n = (rc_s == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_s;
    if (rc_s != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (s > n) {
        fprintf(stderr, "ERROR: capacity bound violated: s=%d > n=%d\n", s, n);
        fclose(fp);
        return 2;
    }
    CodeF5 *code = (CodeF5 *)calloc(1u, sizeof(CodeF5));
    if (!code) {
        fprintf(stderr, "ERROR: allocation failed\n");
        fclose(fp);
        return 3;
    }
    code->s = s;
    code->n = n;
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 4, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(5) X entry at (%d,%d)\n", i, j);
                free(code);
                fclose(fp);
                return 1;
            }
            code->X[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 4, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(5) Z entry at (%d,%d)\n", i, j);
                free(code);
                fclose(fp);
                return 1;
            }
            code->Z[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: trailing tokens or CR/NUL in %s\n", path);
        free(code);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    for (int a = 0; a < s; a++) {
        for (int b = a; b < s; b++) {
            unsigned acc = 0u;
            for (int j = 0; j < n; j++) {
                unsigned xz = ((unsigned)code->X[a][j] * code->Z[b][j]) % 5u;
                unsigned zx = ((unsigned)code->Z[a][j] * code->X[b][j]) % 5u;
                acc = (acc + xz + 5u - zx) % 5u;
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT GF(5)-symplectic isotropic at (%d,%d)\n", a, b);
                free(code);
                return 2;
            }
        }
    }
    if (build_rref_f5(code) != s) {
        fprintf(stderr, "ERROR: H is rank-deficient over GF(5)\n");
        free(code);
        return 3;
    }

    for (int j = 0; j < n; j++) {
        for (unsigned pauli = 1u; pauli < 25u; pauli++) {
            unsigned px = pauli % 5u;
            unsigned pz = pauli / 5u;
            uint64_t syn = 0u;
            for (int i = 0; i < s; i++) {
                unsigned xz = ((unsigned)code->X[i][j] * pz) % 5u;
                unsigned zx = ((unsigned)code->Z[i][j] * px) % 5u;
                unsigned d = (xz + 5u - zx) % 5u;
                syn |= ((uint64_t)d) << (unsigned)(3 * i);
            }
            code->syn_tbl[j][pauli] = syn;
        }
    }

    /* Projective GF(5)* canonical representatives of GF(5)^2 \ {0}: 6 reps (1, 5, 6, 11, 16, 21)
       Wait: (px, pz) normalized so first nonzero of (px, pz) is 1:
       px=1, pz in 0..4 => 1, 6, 11, 16, 21; px=0, pz=1 => 5. Total 6 reps (orbit size 4)! */
    static const uint8_t f5_proj_reps[6] = {1u, 5u, 6u, 11u, 16u, 21u};

    /* Upfront capacity bound check across all requested weights before doing any work */
    for (int w = 1; w <= max_w; w++) {
        if (w > n) break;
        int lw = (w <= 6) ? ((w - 1) / 2) : 3;
        int rw = w - 1 - lw;
        int max_p = n - 1 - rw;
        if (max_p >= lw) {
            int crc = ht_check_capacity(expected_left_items(max_p, lw));
            if (crc != 0) {
                free(code);
                return crc;
            }
        }
    }
    if (find_witness && (max_w + 1 <= n)) {
        int ww = max_w + 1;
        int lw = (ww <= 6) ? ((ww - 1) / 2) : 2;
        int rw = ww - 1 - lw;
        int max_p = n - 1 - rw;
        if (max_p >= lw) {
            int crc = ht_check_capacity(expected_left_items(max_p, lw));
            if (crc != 0) {
                free(code);
                return crc;
            }
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    U128 stab_counts[MAX_W + 1];
    U128 log_counts[MAX_W + 1];
    for (int w = 0; w <= max_w; w++) {
        stab_counts[w] = u128_zero();
        log_counts[w] = u128_zero();
    }

    int upper_w = find_witness ? (max_w + 1) : max_w;
    WitnessF25 wit;
    wit.found = false;

    for (int w = 1; w <= upper_w; w++) {
        if (w > n) break;
        bool is_wit_w = (w == max_w + 1);
        int left_w = (w <= 6) ? ((w - 1) / 2) : 2;
        int right_w = w - 1 - left_w;
        if (left_w < 0 || left_w > 2 || right_w < 0 || right_w > 2) {
            fprintf(stderr, "ERROR: unsupported GF(5) MITM weight %d (max supported weight is 5)\n", w);
            free(code);
            return 1;
        }
        int max_p = n - 1 - right_w;
        if (max_p < left_w) continue;
        int crc = ht_check_capacity(expected_left_items(max_p, left_w));
        if (crc != 0) { free(code); return crc; }

        U128 sc = u128_zero(), lc = u128_zero();
        for (int p = left_w; p <= max_p; p++) {
            if (is_wit_w && wit.found) break;
            HashTable ht;
            int hrc = ht_init(&ht, expected_left_items(p, left_w));
            if (hrc != 0) { free(code); return hrc; }
            if (left_w == 0) {
                ht_insert(&ht, 0u, 0u);
            } else if (left_w == 1) {
                for (int i0 = 0; i0 < p; i0++)
                    for (int c0 = 1; c0 < 25; c0++)
                        ht_insert(&ht, code->syn_tbl[i0][c0], pack1(i0, c0));
            } else if (left_w == 2) {
                for (int i0 = 0; i0 < p - 1; i0++)
                    for (int c0 = 1; c0 < 25; c0++) {
                        uint64_t s0 = code->syn_tbl[i0][c0];
                        for (int i1 = i0 + 1; i1 < p; i1++)
                            for (int c1 = 1; c1 < 25; c1++)
                                ht_insert(&ht, syn_add_f5(s0, code->syn_tbl[i1][c1], s), pack2(i0, c0, i1, c1));
                    }
            }

            for (int ri = 0; ri < 6 && !(is_wit_w && wit.found); ri++) {
                uint8_t cp = f5_proj_reps[ri];
                uint64_t sp = code->syn_tbl[p][cp];

                /* Helper macro-like inline loop for right_w in 0..3 */
                int rpos[4] = {0, 0, 0, 0};
                uint8_t rval[4] = {0u, 0u, 0u, 0u};
                if (right_w == 0) {
                    uint64_t tgt = syn_neg_f5(sp, s);
                    size_t idx = (size_t)mix64(tgt) & ht.mask;
                    while (ht.entries[idx].syn != EMPTY_SYN) {
                        if (ht.entries[idx].syn == tgt) {
                            int pos[MAX_W + 2]; uint8_t val[MAX_W + 2];
                            if (left_w > 0) unpack_k(ht.entries[idx].payload, left_w, pos, val);
                            pos[left_w] = p; val[left_w] = cp;
                            if (in_rowspace_f5(code, pos, val, w)) sc = u128_add_u64(sc, 1u);
                            else {
                                lc = u128_add_u64(lc, 1u);
                                if (is_wit_w && !wit.found) {
                                    wit.found = true; wit.w = w;
                                    for (int t = 0; t < w; t++) { wit.pos[t] = pos[t]; wit.val[t] = val[t]; }
                                    break;
                                }
                            }
                        }
                        idx = (idx + 1u) & ht.mask;
                    }
                } else if (right_w == 1) {
                    for (int j0 = p + 1; j0 < n && !(is_wit_w && wit.found); j0++) {
                        rpos[0] = j0;
                        for (int c0 = 1; c0 < 25 && !(is_wit_w && wit.found); c0++) {
                            rval[0] = (uint8_t)c0;
                            uint64_t tgt = syn_neg_f5(syn_add_f5(sp, code->syn_tbl[j0][c0], s), s);
                            size_t idx = (size_t)mix64(tgt) & ht.mask;
                            while (ht.entries[idx].syn != EMPTY_SYN) {
                                if (ht.entries[idx].syn == tgt) {
                                    int pos[MAX_W + 2]; uint8_t val[MAX_W + 2];
                                    if (left_w > 0) unpack_k(ht.entries[idx].payload, left_w, pos, val);
                                    pos[left_w] = p; val[left_w] = cp;
                                    pos[left_w + 1] = rpos[0]; val[left_w + 1] = rval[0];
                                    if (in_rowspace_f5(code, pos, val, w)) sc = u128_add_u64(sc, 1u);
                                    else {
                                        lc = u128_add_u64(lc, 1u);
                                        if (is_wit_w && !wit.found) {
                                            wit.found = true; wit.w = w;
                                            for (int t = 0; t < w; t++) { wit.pos[t] = pos[t]; wit.val[t] = val[t]; }
                                            break;
                                        }
                                    }
                                }
                                idx = (idx + 1u) & ht.mask;
                            }
                        }
                    }
                } else if (right_w == 2) {
                    for (int j0 = p + 1; j0 < n - 1 && !(is_wit_w && wit.found); j0++) {
                        rpos[0] = j0;
                        for (int c0 = 1; c0 < 25 && !(is_wit_w && wit.found); c0++) {
                            rval[0] = (uint8_t)c0;
                            uint64_t s0 = syn_add_f5(sp, code->syn_tbl[j0][c0], s);
                            for (int j1 = j0 + 1; j1 < n && !(is_wit_w && wit.found); j1++) {
                                rpos[1] = j1;
                                for (int c1 = 1; c1 < 25 && !(is_wit_w && wit.found); c1++) {
                                    rval[1] = (uint8_t)c1;
                                    uint64_t tgt = syn_neg_f5(syn_add_f5(s0, code->syn_tbl[j1][c1], s), s);
                                    size_t idx = (size_t)mix64(tgt) & ht.mask;
                                    while (ht.entries[idx].syn != EMPTY_SYN) {
                                        if (ht.entries[idx].syn == tgt) {
                                            int pos[MAX_W + 2]; uint8_t val[MAX_W + 2];
                                            if (left_w > 0) unpack_k(ht.entries[idx].payload, left_w, pos, val);
                                            pos[left_w] = p; val[left_w] = cp;
                                            pos[left_w + 1] = rpos[0]; val[left_w + 1] = rval[0];
                                            pos[left_w + 2] = rpos[1]; val[left_w + 2] = rval[1];
                                            if (in_rowspace_f5(code, pos, val, w)) sc = u128_add_u64(sc, 1u);
                                            else {
                                                lc = u128_add_u64(lc, 1u);
                                                if (is_wit_w && !wit.found) {
                                                    wit.found = true; wit.w = w;
                                                    for (int t = 0; t < w; t++) { wit.pos[t] = pos[t]; wit.val[t] = val[t]; }
                                                    break;
                                                }
                                            }
                                        }
                                        idx = (idx + 1u) & ht.mask;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ht_free(&ht);
        }
        if (!is_wit_w) {
            stab_counts[w] = u128_mul_small(sc, UINT64_C(4));
            log_counts[w] = u128_mul_small(lc, UINT64_C(4));
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    printf("{\"mode\":\"f5\",\"n\":%d,\"s\":%d,\"max_w\":%d,\"elapsed_us\":%" PRIu64 ",\"stab_counts\":[",
           n, s, max_w, elapsed_us);
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(log_counts[w]);
    }
    printf("],\"witness\":");
    if (wit.found) {
        printf("{\"w\":%d,\"pos\":[", wit.w);
        for (int t = 0; t < wit.w; t++) printf("%s%d", t ? "," : "", wit.pos[t]);
        printf("],\"val\":[");
        for (int t = 0; t < wit.w; t++) printf("%s%u", t ? "," : "", (unsigned)wit.val[t]);
        printf("]}");
    } else {
        printf("null");
    }
    printf("}\n");

    free(code);
    return finish_stdout();
}

static int run_f25_direct_mode(const char *path, int max_w, int nthreads, bool find_witness) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int r = 0, n = 0;
    int rc_r = read_int_token_strict(fp, 1, MAX_R, &r);
    int rc_n = (rc_r == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_r;
    if (rc_r != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (2 * r > n) {
        fprintf(stderr, "ERROR: capacity bound violated: 2*r=%d > n=%d\n", 2 * r, n);
        fclose(fp);
        return 2;
    }
    CodeF25 *code = (CodeF25 *)calloc(1u, sizeof(CodeF25));
    if (!code) {
        fprintf(stderr, "ERROR: allocation failed\n");
        fclose(fp);
        return 3;
    }
    code->r = r;
    code->n = n;
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 24, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(25) entry at (%d,%d)\n", i, j);
                free(code);
                fclose(fp);
                return 1;
            }
            code->H[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: trailing tokens or CR/NUL in %s\n", path);
        free(code);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    /* Verify exact Hermitian self-orthogonality H * (H^{(5)})^T == 0 */
    for (int a = 0; a < r; a++) {
        for (int b = a; b < r; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc = f25_add[acc][f25_mul[code->H[a][j]][f25_conj[code->H[b][j]]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT Hermitian self-orthogonal at (%d,%d): %u\n",
                        a, b, (unsigned)acc);
                free(code);
                return 2;
            }
        }
    }
    if (build_rref_f25(code) != r) {
        fprintf(stderr, "ERROR: H is rank-deficient over GF(25)\n");
        free(code);
        return 3;
    }

    for (int j = 0; j < n; j++) {
        for (unsigned v = 1u; v < 25u; v++) {
            uint8_t vc = f25_conj[v];
            uint8_t syn_vec[MAX_R];
            for (int i = 0; i < r; i++) syn_vec[i] = f25_mul[code->H[i][j]][vc];
            code->syn_tbl[j][v] = pack_syn_f25(syn_vec, r);
        }
    }

    /* Upfront capacity bound check across all requested weights before doing any work */
    for (int w = 1; w <= max_w; w++) {
        if (w > n) break;
        int lw = (w <= 6) ? ((w - 1) / 2) : 3;
        int rw = w - 1 - lw;
        int max_p = n - 1 - rw;
        if (max_p >= lw) {
            int crc = ht_check_capacity(expected_left_items(max_p, lw));
            if (crc != 0) {
                free(code);
                return crc;
            }
        }
    }
    if (find_witness && (max_w + 1 <= n)) {
        int ww = max_w + 1;
        int lw = (ww <= 6) ? ((ww - 1) / 2) : 2;
        int rw = ww - 1 - lw;
        int max_p = n - 1 - rw;
        if (max_p >= lw) {
            int crc = ht_check_capacity(expected_left_items(max_p, lw));
            if (crc != 0) {
                free(code);
                return crc;
            }
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    U128 stab_counts[MAX_W + 1];
    U128 log_counts[MAX_W + 1];
    for (int w = 1; w <= max_w; w++) {
        int rc;
        bool d_ge_4 = (w == 6 &&
                       stab_counts[1].hi == 0u && stab_counts[1].lo == 0u &&
                       log_counts[1].hi == 0u && log_counts[1].lo == 0u &&
                       stab_counts[2].hi == 0u && stab_counts[2].lo == 0u &&
                       log_counts[2].hi == 0u && log_counts[2].lo == 0u &&
                       stab_counts[3].hi == 0u && stab_counts[3].lo == 0u &&
                       log_counts[3].hi == 0u && log_counts[3].lo == 0u);
        if (d_ge_4) {
            rc = run_weight_mitm_f25_proj6(code, nthreads, &stab_counts[w], &log_counts[w]);
        } else {
            rc = run_weight_mitm_f25(code, w, nthreads, false, &stab_counts[w], &log_counts[w], NULL);
        }
        if (rc != 0) {
            free(code);
            return rc;
        }
    }

    WitnessF25 wit;
    wit.found = false;
    if (find_witness && (max_w + 1 <= n)) {
        U128 dummy_s, dummy_l;
        int rc = run_weight_mitm_f25(code, max_w + 1, nthreads, true, &dummy_s, &dummy_l, &wit);
        if (rc != 0) {
            free(code);
            return rc;
        }
        if (wit.found) {
            if (!verify_hermitian_perp_f25(code, wit.pos, wit.val, wit.w) ||
                in_rowspace_f25(code, wit.pos, wit.val, wit.w)) {
                fprintf(stderr, "ERROR: internal witness self-check failed\n");
                free(code);
                return 3;
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    printf("{\"mode\":\"f25\",\"n\":%d,\"r\":%d,\"max_w\":%d,\"elapsed_us\":%" PRIu64 ",\"stab_counts\":[",
           n, r, max_w, elapsed_us);
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= max_w; w++) {
        if (w > 1) putchar(',');
        print_u128(log_counts[w]);
    }
    printf("],\"witness\":");
    if (wit.found) {
        printf("{\"w\":%d,\"pos\":[", wit.w);
        for (int t = 0; t < wit.w; t++) printf("%s%d", t ? "," : "", wit.pos[t]);
        printf("],\"val\":[");
        for (int t = 0; t < wit.w; t++) printf("%s%u", t ? "," : "", (unsigned)wit.val[t]);
        printf("]}");
    } else {
        printf("null");
    }
    printf("}\n");

    free(code);
    return finish_stdout();
}

int main(int argc, char **argv) {
    init_f25();
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <matrix_file> [--max-w 1..%d] [--threads 1..%d] [--find-witness] [--gf5] [--pg4-complete]\n",
                argv[0], MAX_W, MAX_THREADS);
        return 1;
    }
    const char *path = argv[1];
    int max_w = 4;
    int nthreads = 1;
    bool find_witness = false;
    bool gf5_mode = false;
    bool pg4_mode = false;

    bool seen_max_w = false;
    bool seen_threads = false;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--max-w") == 0) {
            if (seen_max_w || i + 1 >= argc || parse_int_strict(argv[i + 1], 1, MAX_W, &max_w) != 0) {
                fprintf(stderr, "ERROR: invalid or duplicate --max-w argument\n");
                return 1;
            }
            seen_max_w = true;
            i++;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (seen_threads || i + 1 >= argc || parse_int_strict(argv[i + 1], 1, MAX_THREADS, &nthreads) != 0) {
                fprintf(stderr, "ERROR: invalid or duplicate --threads argument\n");
                return 1;
            }
            seen_threads = true;
            i++;
        } else if (strcmp(argv[i], "--find-witness") == 0) {
            find_witness = true;
        } else if (strcmp(argv[i], "--gf5") == 0) {
            gf5_mode = true;
        } else if (strcmp(argv[i], "--pg4-complete") == 0) {
            pg4_mode = true;
        } else {
            fprintf(stderr, "ERROR: unknown argument '%s'\n", argv[i]);
            return 1;
        }
    }
    if (gf5_mode && pg4_mode) {
        fprintf(stderr, "ERROR: --gf5 and --pg4-complete are mutually exclusive\n");
        return 1;
    }
    if (pg4_mode && (seen_max_w || find_witness)) {
        fprintf(stderr, "ERROR: --pg4-complete cannot be combined with --max-w or --find-witness\n");
        return 1;
    }
    if (gf5_mode) {
        int upper_w = find_witness ? (max_w + 1) : max_w;
        if (upper_w > 5) {
            fprintf(stderr, "ERROR: --gf5 mode supports weights up to 5 (got max_w=%d, find_witness=%d)\n",
                    max_w, find_witness ? 1 : 0);
            return 1;
        }
        return run_gf5_direct_mode(path, max_w, nthreads, find_witness);
    }
    if (pg4_mode) return run_pg4_complete_mode(path, nthreads);
    if (find_witness && max_w >= MAX_W) {
        fprintf(stderr, "ERROR: GF(25) --find-witness supports --max-w <= %d (witness weight <= %d)\n",
                MAX_W - 1, MAX_W);
        return 1;
    }
    return run_f25_direct_mode(path, max_w, nthreads, find_witness);
}
