#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Engine 2: Independent exact GF(7) symplectic minimum-weight verifier
 * via Exact Midpoint-Pivot Syndrome Meet-in-the-Middle (MITM).
 *
 * Completely independent of MacWilliams / Krawtchouk transforms and weight
 * enumerators: works directly on the parity-check matrix H = [X | Z] in
 * GF(7)^{s x 2n} (n <= 64, 1 <= s <= 21), verifies H J H^T = 0 (mod 7)
 * and full row rank s, and exhaustively partitions ALL projective vectors
 * of symplectic weight w = 1 .. max_w (max_w <= MAX_W = 9) to find every
 * zero-syndrome vector v in S^{perp_s} and classify it via exact RREF
 * membership (v in S vs v in S^{perp_s} \ S).
 *
 * Exact Midpoint-Pivot Partition Theorem for support T subset {0..n-1}, |T|=w:
 *   - Odd w = 2t + 1: unique (t+1)-th element p in [t, n-1-t], with t elements
 *     in [0, p) and t elements in (p, n).
 *   - Even w = 2t (M = n/2): disjoint union of 3 exhaustive cases:
 *       (1) |T cap [0, M)| = t and |T cap [M, n)| = t;
 *       (2) |T cap [0, M)| < t: unique t-th element p in [M, n-1-t],
 *           t-1 elements in [0, p), t elements in (p, n);
 *       (3) |T cap [0, M)| > t: unique (t+1)-th element p in [t, M-1],
 *           t elements in [0, p), t-1 elements in (p, n).
 *
 * Bit-packed coordinate capacity:
 *   Each (pos, val) uses 12 bits = (pos:6 | val:6), where pos in 0..63 and
 *   val = x + 7*z in 1..48. A uint64_t holds up to floor(64/12) = 5 coordinates.
 *   Since each MITM side holds at most floor(w/2) + 1 coordinates, MAX_W = 9
 *   guarantees side count <= 5 (60 bits <= 64) with zero shift overflow.
 *
 * Every nonzero vector up to GF(7)* scaling (orbit size 6) is visited EXACTLY ONCE.
 */

#define MAX_N 64
#define MAX_S 21
#define MAX_W 9

typedef struct {
    uint64_t hi;
    uint64_t lo;
} U128;

static inline void u128_inc(U128 *a) {
    a->lo += 1u;
    if (a->lo == 0) a->hi += 1u;
}

static inline U128 u128_mul6(U128 a) {
    uint64_t lo_lo = a.lo & UINT64_C(0xFFFFFFFF);
    uint64_t lo_hi = a.lo >> 32;
    uint64_t p0 = lo_lo * UINT64_C(6);
    uint64_t p1 = lo_hi * UINT64_C(6) + (p0 >> 32);
    U128 r;
    r.lo = (p0 & UINT64_C(0xFFFFFFFF)) | (p1 << 32);
    r.hi = a.hi * UINT64_C(6) + (p1 >> 32);
    return r;
}

static void print_u128(U128 v) {
    if (v.hi == 0) {
        printf("%" PRIu64, v.lo);
        return;
    }
    char buf[40];
    int len = 0;
    while (v.hi != 0 || v.lo != 0) {
        uint64_t rem = 0;
        uint32_t limbs[4] = {
            (uint32_t)(v.hi >> 32),
            (uint32_t)(v.hi & UINT64_C(0xFFFFFFFF)),
            (uint32_t)(v.lo >> 32),
            (uint32_t)(v.lo & UINT64_C(0xFFFFFFFF)),
        };
        uint32_t q[4];
        for (int i = 0; i < 4; i++) {
            uint64_t cur = (rem << 32) | (uint64_t)limbs[i];
            q[i] = (uint32_t)(cur / 10u);
            rem = cur % 10u;
        }
        buf[len++] = (char)('0' + rem);
        v.hi = ((uint64_t)q[0] << 32) | (uint64_t)q[1];
        v.lo = ((uint64_t)q[2] << 32) | (uint64_t)q[3];
    }
    for (int i = len - 1; i >= 0; i--) putchar(buf[i]);
}

/* Canonical 3-bit-per-row GF(7)^s syndrome (values strictly in 0..6, never 7) */
typedef struct {
    uint32_t s0;
    uint32_t s1;
    uint32_t s2;
} Syn32;

static inline Syn32 syn_zero(void) {
    Syn32 s = {0, 0, 0};
    return s;
}

static inline Syn32 syn_add(Syn32 a, Syn32 b) {
    uint32_t t0 = a.s0 ^ b.s0;
    uint32_t c0 = a.s0 & b.s0;
    uint32_t p1 = a.s1 ^ b.s1;
    uint32_t t1 = p1 ^ c0;
    uint32_t c1 = (a.s1 & b.s1) | (p1 & c0);
    uint32_t p2 = a.s2 ^ b.s2;
    uint32_t t2 = p2 ^ c1;
    uint32_t c2 = (a.s2 & b.s2) | (p2 & c1);
    uint32_t r0 = t0 ^ c2;
    uint32_t k0 = t0 & c2;
    uint32_t r1 = t1 ^ k0;
    uint32_t r2 = t2 ^ (t1 & k0);
    /* Normalize 7 (111) -> 0 (000) so key representation is canonical */
    uint32_t is7 = r0 & r1 & r2;
    Syn32 out;
    out.s0 = r0 ^ is7;
    out.s1 = r1 ^ is7;
    out.s2 = r2 ^ is7;
    return out;
}

static inline uint64_t syn_key(Syn32 s) {
    return ((uint64_t)s.s0) | ((uint64_t)s.s1 << 21) | ((uint64_t)s.s2 << 42);
}

static inline uint64_t syn_neg_key(Syn32 s) {
    /* For canonical x in 0..6, -x mod 7 == 0 if x==0 else 7-x == (~x)&7 */
    uint32_t nz = s.s0 | s.s1 | s.s2;
    Syn32 neg;
    neg.s0 = s.s0 ^ nz;
    neg.s1 = s.s1 ^ nz;
    neg.s2 = s.s2 ^ nz;
    return syn_key(neg);
}

/*
 * Nonzero Pauli values 1..48 encode (x, z) in GF(7)^2 \ {(0,0)}:
 *   val = x + 7*z (1..48).
 * Projective representatives mod GF(7)* (8 choices, orbit size 6 each):
 *   (0,1)->7, (1,0)->1, (1,1)->8, (1,2)->15, (1,3)->22, (1,4)->29, (1,5)->36, (1,6)->43.
 */
static const int PROJ_VALS[8] = {1, 7, 8, 15, 22, 29, 36, 43};
static const int F7_INV[7] = {0, 1, 4, 5, 2, 3, 6};

typedef struct {
    uint64_t key;
    uint64_t packed; /* up to 5 coords: each 12 bits = (pos:6 | val:6) */
} Entry;

static inline uint64_t pack_push(uint64_t packed, int idx, int pos, int val) {
    return packed | (((uint64_t)(((pos & 63) << 6) | (val & 63))) << (unsigned)(idx * 12));
}

static inline void unpack_into(uint64_t packed, int count, int *x_out, int *z_out) {
    for (int i = 0; i < count; i++) {
        unsigned chunk = (unsigned)((packed >> (unsigned)(i * 12)) & 0xFFFU);
        int pos = (int)(chunk >> 6);
        int val = (int)(chunk & 63U);
        x_out[pos] = val % 7;
        z_out[pos] = val / 7;
    }
}

/* 8-pass LSD radix sort for Entry array by 64-bit key */
static int sort_entries(Entry *arr, size_t count) {
    if (count <= 1) return 0;
    if (count > SIZE_MAX / sizeof(Entry)) return -1;
    Entry *tmp = (Entry *)malloc(count * sizeof(Entry));
    if (!tmp) return -1;
    Entry *src = arr;
    Entry *dst = tmp;
    for (unsigned shift = 0; shift < 64; shift += 8) {
        size_t cnt[256];
        memset(cnt, 0, sizeof(cnt));
        for (size_t i = 0; i < count; i++) {
            cnt[(src[i].key >> shift) & 0xFFU]++;
        }
        int single = 0;
        for (int b = 0; b < 256; b++) {
            if (cnt[b] == count) {
                single = 1;
                break;
            }
        }
        if (single) continue;
        size_t off = 0;
        for (int b = 0; b < 256; b++) {
            size_t c = cnt[b];
            cnt[b] = off;
            off += c;
        }
        for (size_t i = 0; i < count; i++) {
            unsigned byte = (unsigned)((src[i].key >> shift) & 0xFFU);
            dst[cnt[byte]++] = src[i];
        }
        Entry *sw = src;
        src = dst;
        dst = sw;
    }
    if (src != arr) {
        memcpy(arr, src, count * sizeof(Entry));
    }
    free(tmp);
    return 0;
}

typedef struct {
    int n;
    int s;
    int H[MAX_S][2 * MAX_N];
    int rref[MAX_S][2 * MAX_N];
    int pivot_col[MAX_S];
    Syn32 col_syn[MAX_N][49]; /* col_syn[j][val] for val=0..48 */

    int stop_on_first_logical;
    int found_logical_stop;

    U128 stab_proj[MAX_W + 1];
    U128 log_proj[MAX_W + 1];

    int has_witness;
    int witness_weight;
    int witness_x[MAX_N];
    int witness_z[MAX_N];
} Verifier;

static int init_verifier(Verifier *vf) {
    int n = vf->n, s = vf->s;
    /* 1. Verify symplectic orthogonality H J H^T == 0 mod 7 */
    for (int i = 0; i < s; i++) {
        for (int j = i; j < s; j++) {
            int acc = 0;
            for (int c = 0; c < n; c++) {
                acc += vf->H[i][c] * vf->H[j][n + c] - vf->H[i][n + c] * vf->H[j][c];
            }
            acc %= 7;
            if (acc != 0) {
                fprintf(stderr, "Error: stabilizer rows %d and %d do not commute symplectically (mod 7)\n", i, j);
                return -1;
            }
        }
    }

    /* 2. Compute RREF of H over GF(7) and verify rank == s */
    memcpy(vf->rref, vf->H, sizeof(vf->H));
    int row = 0;
    for (int col = 0; col < 2 * n && row < s; col++) {
        int piv = -1;
        for (int r = row; r < s; r++) {
            if (vf->rref[r][col] != 0) {
                piv = r;
                break;
            }
        }
        if (piv == -1) continue;
        if (piv != row) {
            for (int c = 0; c < 2 * n; c++) {
                int tmp = vf->rref[row][c];
                vf->rref[row][c] = vf->rref[piv][c];
                vf->rref[piv][c] = tmp;
            }
        }
        int inv = F7_INV[vf->rref[row][col]];
        if (inv != 1) {
            for (int c = 0; c < 2 * n; c++) {
                vf->rref[row][c] = (vf->rref[row][c] * inv) % 7;
            }
        }
        for (int r = 0; r < s; r++) {
            if (r == row) continue;
            int f = vf->rref[r][col];
            if (f != 0) {
                for (int c = 0; c < 2 * n; c++) {
                    int v = (vf->rref[r][c] - f * vf->rref[row][c]) % 7;
                    if (v < 0) v += 7;
                    vf->rref[r][c] = v;
                }
            }
        }
        vf->pivot_col[row] = col;
        row++;
    }
    if (row != s) {
        fprintf(stderr, "Error: H is rank-deficient (rank=%d < s=%d)\n", row, s);
        return -1;
    }

    /* 3. Precompute canonical symplectic syndrome of single-qudit operator (x_j, z_j) */
    for (int j = 0; j < n; j++) {
        vf->col_syn[j][0] = syn_zero();
        for (int val = 1; val <= 48; val++) {
            int x = val % 7;
            int z = val / 7;
            Syn32 syn = syn_zero();
            for (int r = 0; r < s; r++) {
                int ip = (vf->H[r][j] * z - vf->H[r][n + j] * x) % 7;
                if (ip < 0) ip += 7;
                uint32_t bit = UINT32_C(1) << (unsigned)r;
                if (ip & 1) syn.s0 |= bit;
                if (ip & 2) syn.s1 |= bit;
                if (ip & 4) syn.s2 |= bit;
            }
            vf->col_syn[j][val] = syn;
        }
    }
    return 0;
}

static int is_in_stabilizer(const Verifier *vf, const int *x, const int *z) {
    int vec[2 * MAX_N];
    int n = vf->n, s = vf->s;
    for (int j = 0; j < n; j++) {
        vec[j] = x[j];
        vec[n + j] = z[j];
    }
    for (int r = 0; r < s; r++) {
        int pc = vf->pivot_col[r];
        int coeff = vec[pc];
        if (coeff != 0) {
            for (int c = 0; c < 2 * n; c++) {
                int v = (vec[c] - coeff * vf->rref[r][c]) % 7;
                if (v < 0) v += 7;
                vec[c] = v;
            }
        }
    }
    for (int c = 0; c < 2 * n; c++) {
        if (vec[c] != 0) return 0;
    }
    return 1;
}

static void record_zero_syndrome(Verifier *vf, int w,
                                 uint64_t pack_a, int cnt_a,
                                 uint64_t pack_b, int cnt_b,
                                 int pivot_pos, int pivot_val) {
    int x[MAX_N], z[MAX_N];
    memset(x, 0, sizeof(x));
    memset(z, 0, sizeof(z));
    unpack_into(pack_a, cnt_a, x, z);
    unpack_into(pack_b, cnt_b, x, z);
    if (pivot_pos >= 0) {
        x[pivot_pos] = pivot_val % 7;
        z[pivot_pos] = pivot_val / 7;
    }

    int n = vf->n, s = vf->s;
    for (int r = 0; r < s; r++) {
        int ip = 0;
        for (int j = 0; j < n; j++) {
            ip += vf->H[r][j] * z[j] - vf->H[r][n + j] * x[j];
        }
        if (ip % 7 != 0) {
            fprintf(stderr, "FATAL: internal syndrome mismatch!\n");
            exit(EXIT_FAILURE);
        }
    }

    if (is_in_stabilizer(vf, x, z)) {
        u128_inc(&vf->stab_proj[w]);
    } else {
        u128_inc(&vf->log_proj[w]);
        if (!vf->has_witness || w < vf->witness_weight) {
            vf->has_witness = 1;
            vf->witness_weight = w;
            memcpy(vf->witness_x, x, sizeof(x));
            memcpy(vf->witness_z, z, sizeof(z));
        }
        if (vf->stop_on_first_logical) {
            vf->found_logical_stop = 1;
        }
    }
}

static size_t gcd_size(size_t a, size_t b) {
    while (b != 0) {
        size_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static int binom_checked(int n, int k, size_t *out) {
    if (k < 0 || k > n) {
        *out = 0;
        return 0;
    }
    if (k > n - k) k = n - k;
    size_t res = 1;
    for (int i = 1; i <= k; i++) {
        size_t num = (size_t)(n - k + i);
        size_t den = (size_t)i;
        size_t g1 = gcd_size(num, den);
        num /= g1;
        den /= g1;
        size_t g2 = gcd_size(res, den);
        res /= g2;
        den /= g2;
        if (den != 1) return -1;
        if (num > 0 && res > SIZE_MAX / num) return -1;
        res *= num;
    }
    *out = res;
    return 0;
}

static int side_count_checked(int len, int k, int proj_first, int has_pivot_proj, size_t *out) {
    size_t c = 0;
    if (binom_checked(len, k, &c) != 0) return -1;
    for (int i = 0; i < k; i++) {
        size_t mult = (i == 0 && proj_first) ? 8U : 48U;
        if (c > SIZE_MAX / mult) return -1;
        c *= mult;
    }
    if (has_pivot_proj) {
        if (c > SIZE_MAX / 8U) return -1;
        c *= 8U;
    }
    *out = c;
    return 0;
}

typedef struct {
    Entry *buf;
    size_t pos;
    size_t cap;
} EntryBuf;

static void gen_fill_rec(const Verifier *vf, EntryBuf *eb,
                         int lo, int hi, int k, int depth,
                         int proj_first, int pivot_pos,
                         Syn32 cur_syn, uint64_t cur_pack) {
    if (depth == k) {
        if (pivot_pos >= 0) {
            for (int pi = 0; pi < 8; pi++) {
                if (eb->pos >= eb->cap) {
                    fprintf(stderr, "FATAL: MITM entry buffer overflow\n");
                    exit(EXIT_FAILURE);
                }
                int pv = PROJ_VALS[pi];
                Syn32 ns = syn_add(cur_syn, vf->col_syn[pivot_pos][pv]);
                uint64_t np = pack_push(cur_pack, depth, pivot_pos, pv);
                eb->buf[eb->pos].key = syn_key(ns);
                eb->buf[eb->pos].packed = np;
                eb->pos++;
            }
        } else {
            if (eb->pos >= eb->cap) {
                fprintf(stderr, "FATAL: MITM entry buffer overflow\n");
                exit(EXIT_FAILURE);
            }
            eb->buf[eb->pos].key = syn_key(cur_syn);
            eb->buf[eb->pos].packed = cur_pack;
            eb->pos++;
        }
        return;
    }
    int rem = k - depth;
    for (int c = lo; c <= hi - rem; c++) {
        if (depth == 0 && proj_first) {
            for (int vi = 0; vi < 8; vi++) {
                int val = PROJ_VALS[vi];
                gen_fill_rec(vf, eb, c + 1, hi, k, depth + 1, proj_first, pivot_pos,
                             syn_add(cur_syn, vf->col_syn[c][val]),
                             pack_push(cur_pack, depth, c, val));
            }
        } else {
            for (int val = 1; val <= 48; val++) {
                gen_fill_rec(vf, eb, c + 1, hi, k, depth + 1, proj_first, pivot_pos,
                             syn_add(cur_syn, vf->col_syn[c][val]),
                             pack_push(cur_pack, depth, c, val));
            }
        }
    }
}

static void probe_sorted(Verifier *vf, const Entry *tbl, size_t tbl_len, int tbl_cnt,
                         int w, uint64_t target_key, uint64_t q_pack, int q_cnt) {
    size_t lo = 0, hi = tbl_len;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        if (tbl[mid].key < target_key) lo = mid + 1;
        else hi = mid;
    }
    while (lo < tbl_len && tbl[lo].key == target_key) {
        record_zero_syndrome(vf, w, tbl[lo].packed, tbl_cnt, q_pack, q_cnt, -1, 0);
        if (vf->found_logical_stop) return;
        lo++;
    }
}

static void gen_probe_rec(Verifier *vf, const Entry *tbl, size_t tbl_len, int tbl_cnt,
                          int w, int lo, int hi, int k, int depth,
                          int proj_first, int pivot_pos,
                          Syn32 cur_syn, uint64_t cur_pack) {
    if (vf->found_logical_stop) return;
    if (depth == k) {
        if (pivot_pos >= 0) {
            for (int pi = 0; pi < 8; pi++) {
                int pv = PROJ_VALS[pi];
                Syn32 ns = syn_add(cur_syn, vf->col_syn[pivot_pos][pv]);
                uint64_t np = pack_push(cur_pack, depth, pivot_pos, pv);
                probe_sorted(vf, tbl, tbl_len, tbl_cnt, w, syn_neg_key(ns), np, depth + 1);
                if (vf->found_logical_stop) return;
            }
        } else {
            probe_sorted(vf, tbl, tbl_len, tbl_cnt, w, syn_neg_key(cur_syn), cur_pack, depth);
        }
        return;
    }
    int rem = k - depth;
    for (int c = lo; c <= hi - rem; c++) {
        if (depth == 0 && proj_first) {
            for (int vi = 0; vi < 8; vi++) {
                int val = PROJ_VALS[vi];
                gen_probe_rec(vf, tbl, tbl_len, tbl_cnt, w, c + 1, hi, k, depth + 1,
                              proj_first, pivot_pos,
                              syn_add(cur_syn, vf->col_syn[c][val]),
                              pack_push(cur_pack, depth, c, val));
                if (vf->found_logical_stop) return;
            }
        } else {
            for (int val = 1; val <= 48; val++) {
                gen_probe_rec(vf, tbl, tbl_len, tbl_cnt, w, c + 1, hi, k, depth + 1,
                              proj_first, pivot_pos,
                              syn_add(cur_syn, vf->col_syn[c][val]),
                              pack_push(cur_pack, depth, c, val));
                if (vf->found_logical_stop) return;
            }
        }
    }
}

static int run_mitm_pair(Verifier *vf, int w,
                         int loA, int hiA, int kA, int projA,
                         int loB, int hiB, int kB, int projB,
                         int pivot_pos) {
    if (vf->found_logical_stop) return 0;
    size_t szA = 0, szB = 0;
    int okA = side_count_checked(hiA - loA, kA, projA, 0, &szA);
    int okB = side_count_checked(hiB - loB, kB, projB, 0, &szB);
    if ((okA == 0 && szA == 0) || (okB == 0 && szB == 0)) return 0;
    if (okA != 0 && okB != 0) {
        fprintf(stderr, "Error: both MITM sides exceed size_t capacity\n");
        return -1;
    }

    int pivA = -1, pivB = -1;
    int build_A = 1;
    if (pivot_pos >= 0) {
        if (okA == 0 && (okB != 0 || szA <= szB)) {
            pivA = pivot_pos;
            build_A = (okB != 0 || szA <= szB / 8U) ? 1 : 0;
        } else {
            pivB = pivot_pos;
            build_A = (okA == 0 && (okB != 0 || szA / 8U <= szB)) ? 1 : 0;
        }
    } else {
        build_A = (okA == 0 && (okB != 0 || szA <= szB)) ? 1 : 0;
    }

    size_t tbl_cap = 0;
    int cap_rc = build_A ? side_count_checked(hiA - loA, kA, projA, pivA >= 0, &tbl_cap)
                         : side_count_checked(hiB - loB, kB, projB, pivB >= 0, &tbl_cap);
    if (cap_rc != 0 || tbl_cap > SIZE_MAX / sizeof(Entry)) {
        fprintf(stderr, "Error: MITM table allocation exceeds size_t capacity\n");
        return -1;
    }
    Entry *tbl = (Entry *)malloc(tbl_cap * sizeof(Entry));
    if (!tbl) {
        fprintf(stderr, "Error: out of memory allocating %zu MITM entries\n", tbl_cap);
        return -1;
    }

    EntryBuf eb = {tbl, 0, tbl_cap};
    int tbl_cnt = 0;
    if (build_A) {
        tbl_cnt = kA + (pivA >= 0 ? 1 : 0);
        gen_fill_rec(vf, &eb, loA, hiA, kA, 0, projA, pivA, syn_zero(), 0);
    } else {
        tbl_cnt = kB + (pivB >= 0 ? 1 : 0);
        gen_fill_rec(vf, &eb, loB, hiB, kB, 0, projB, pivB, syn_zero(), 0);
    }
    if (eb.pos != tbl_cap) {
        fprintf(stderr, "Error: MITM table fill count mismatch (%zu != %zu)\n", eb.pos, tbl_cap);
        free(tbl);
        return -1;
    }
    if (sort_entries(tbl, tbl_cap) != 0) {
        fprintf(stderr, "Error: out of memory sorting MITM entries\n");
        free(tbl);
        return -1;
    }

    if (build_A) {
        gen_probe_rec(vf, tbl, tbl_cap, tbl_cnt, w, loB, hiB, kB, 0, projB, pivB, syn_zero(), 0);
    } else {
        gen_probe_rec(vf, tbl, tbl_cap, tbl_cnt, w, loA, hiA, kA, 0, projA, pivA, syn_zero(), 0);
    }

    free(tbl);
    return 0;
}

static int check_weight(Verifier *vf, int w) {
    int n = vf->n;
    if (w == 1) {
        for (int c = 0; c < n; c++) {
            for (int vi = 0; vi < 8; vi++) {
                int val = PROJ_VALS[vi];
                if (syn_key(vf->col_syn[c][val]) == 0) {
                    record_zero_syndrome(vf, 1, 0, 0, 0, 0, c, val);
                    if (vf->found_logical_stop) return 0;
                }
            }
        }
        return 0;
    }
    if (w % 2 == 1) {
        int t = w / 2;
        for (int p = t; p <= n - 1 - t; p++) {
            if (run_mitm_pair(vf, w, 0, p, t, 0, p + 1, n, t, 0, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        return 0;
    } else {
        int t = w / 2;
        int M = n / 2;
        if (M >= t && (n - M) >= t) {
            if (run_mitm_pair(vf, w, 0, M, t, 1, M, n, t, 0, -1) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        for (int p = M; p <= n - 1 - t; p++) {
            if (p < t - 1) continue;
            if (run_mitm_pair(vf, w, 0, p, t - 1, 0, p + 1, n, t, 0, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        for (int p = t; p <= M - 1; p++) {
            if ((n - 1 - p) < t - 1) continue;
            if (run_mitm_pair(vf, w, 0, p, t, 0, p + 1, n, t - 1, 0, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        return 0;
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

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <n> <s> <max_w> <stop_on_first:0|1>\n", argv[0]);
        return EXIT_FAILURE;
    }

    Verifier *vf = (Verifier *)calloc(1, sizeof(Verifier));
    if (!vf) return EXIT_FAILURE;

    int max_w = 0;
    if (parse_strict_int(argv[1], 1, MAX_N, &vf->n) != 0 ||
        parse_strict_int(argv[2], 1, MAX_S, &vf->s) != 0 ||
        parse_strict_int(argv[3], 1, MAX_W, &max_w) != 0 ||
        parse_strict_int(argv[4], 0, 1, &vf->stop_on_first_logical) != 0) {
        fprintf(stderr, "Error: invalid arguments n='%s' s='%s' max_w='%s' stop='%s'\n",
                argv[1], argv[2], argv[3], argv[4]);
        free(vf);
        return EXIT_FAILURE;
    }

    for (int r = 0; r < vf->s; r++) {
        for (int c = 0; c < 2 * vf->n; c++) {
            if (read_int_token(stdin, 0, 6, &vf->H[r][c]) != 0) {
                fprintf(stderr, "Error: invalid GF(7) entry at row %d col %d\n", r, c);
                free(vf);
                return EXIT_FAILURE;
            }
        }
    }
    if (check_eof_strict(stdin) != 0) {
        fprintf(stderr, "Error: unexpected trailing data on stdin\n");
        free(vf);
        return EXIT_FAILURE;
    }

    if (init_verifier(vf) != 0) {
        free(vf);
        return EXIT_FAILURE;
    }

    int checked_up_to = 0;
    for (int w = 1; w <= max_w; w++) {
        if (check_weight(vf, w) != 0) {
            free(vf);
            return EXIT_FAILURE;
        }
        if (vf->found_logical_stop) {
            checked_up_to = w;
            break;
        }
        checked_up_to = w;
    }

    int exhaustive_up_to = vf->found_logical_stop ? (checked_up_to - 1) : checked_up_to;
    printf("{\"n\":%d,\"s\":%d,\"k\":%d,\"max_w\":%d,\"checked_up_to\":%d,\"exhaustive_up_to\":%d,"
           "\"final_weight_partial\":%s,\"stop_on_first\":%d",
           vf->n, vf->s, vf->n - vf->s, max_w, checked_up_to, exhaustive_up_to,
           vf->found_logical_stop ? "true" : "false", vf->stop_on_first_logical);
    printf(",\"stab_counts\":[");
    for (int w = 1; w <= checked_up_to; w++) {
        if (w > 1) putchar(',');
        print_u128(u128_mul6(vf->stab_proj[w]));
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= checked_up_to; w++) {
        if (w > 1) putchar(',');
        print_u128(u128_mul6(vf->log_proj[w]));
    }
    printf("]");
    if (vf->has_witness) {
        printf(",\"witness\":{\"weight\":%d,\"x\":[", vf->witness_weight);
        for (int j = 0; j < vf->n; j++) {
            if (j > 0) putchar(',');
            printf("%d", vf->witness_x[j]);
        }
        printf("],\"z\":[");
        for (int j = 0; j < vf->n; j++) {
            if (j > 0) putchar(',');
            printf("%d", vf->witness_z[j]);
        }
        printf("]}");
    } else {
        printf(",\"witness\":null");
    }
    printf("}\n");

    free(vf);
    return EXIT_SUCCESS;
}
