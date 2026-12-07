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
 * Engine 2: Independent exact GF(2)-symplectic ququart (q = 4) minimum-weight
 * verifier via Exact Midpoint-Pivot Syndrome Meet-in-the-Middle (MITM).
 *
 * Completely independent of MacWilliams / Krawtchouk transforms and weight
 * enumerators: works directly on the GF(2)-symplectic parity-check matrix
 *   H = [X0 | X1 | Z0 | Z1] in GF(2)^{s2 x 4n}
 * with 1 <= n <= 64, 1 <= s2 <= 64 (even s2 = 2*(n - k) for valid codes).
 * Verifies exact symplectic isotropy H J H^T = 0 (mod 2) and full GF(2) row
 * rank s2, then exhaustively partitions ALL nonzero vectors in (GF(2)^4)^n
 * of ququart weight w = 1 .. max_w to find every zero-syndrome vector
 * v in S^{perp_s} and classify it via exact GF(2) RREF membership
 * (v in S vs v in S^{perp_s} \ S).
 *
 * Bit-packed coordinate capacity:
 *   Each Entry.packed holds up to MAX_PACK_COORDS = 6 coordinates, 10 bits each:
 *     (pos:6 [0..63] | val:4 [1..15])  -> 6 * 10 = 60 <= 64 bits.
 *   Since a single side stores at most floor(w/2) + 1 coordinates,
 *   MAX_W = 10 guarantees floor(MAX_W/2) + 1 = 6 <= MAX_PACK_COORDS.
 */

#define MAX_N 64
#define MAX_S2 64
#define MAX_W 10
#define MAX_PACK_COORDS 6
#define MAX_PIVOT_IN_TABLE 16000000U

typedef struct {
    uint64_t hi;
    uint64_t lo;
} U128;

static inline void u128_inc(U128 *v) {
    v->lo++;
    if (v->lo == 0) {
        if (v->hi == UINT64_MAX) {
            fprintf(stderr, "FATAL: 128-bit counter overflow\n");
            exit(EXIT_FAILURE);
        }
        v->hi++;
    }
}

static void print_u128(U128 v) {
    if (v.hi == 0) {
        printf("%" PRIu64, v.lo);
        return;
    }
    char buf[48];
    int len = 0;
    while (v.hi != 0 || v.lo != 0) {
        uint64_t rem = 0;
        uint64_t new_hi = 0;
        uint64_t new_lo = 0;
        for (int bit = 63; bit >= 0; bit--) {
            rem = (rem << 1) | ((v.hi >> (unsigned)bit) & UINT64_C(1));
            if (rem >= 10U) {
                rem -= 10U;
                new_hi |= (UINT64_C(1) << (unsigned)bit);
            }
        }
        for (int bit = 63; bit >= 0; bit--) {
            rem = (rem << 1) | ((v.lo >> (unsigned)bit) & UINT64_C(1));
            if (rem >= 10U) {
                rem -= 10U;
                new_lo |= (UINT64_C(1) << (unsigned)bit);
            }
        }
        buf[len++] = (char)('0' + rem);
        v.hi = new_hi;
        v.lo = new_lo;
    }
    for (int i = len - 1; i >= 0; i--) {
        putchar(buf[i]);
    }
}

typedef struct {
    uint64_t key;    /* exact s2-bit GF(2) syndrome (s2 <= 64) */
    uint64_t packed; /* up to 6 coords: 10 bits each = (pos:6 | val:4) */
} Entry;

static inline uint64_t pack_push(uint64_t packed, int idx, int pos, int val) {
    if (idx < 0 || idx >= MAX_PACK_COORDS) {
        fprintf(stderr, "FATAL: pack_push idx=%d exceeds MAX_PACK_COORDS=%d\n", idx, MAX_PACK_COORDS);
        exit(EXIT_FAILURE);
    }
    return packed | (((uint64_t)(((pos & 63) << 4) | (val & 15))) << (unsigned)(idx * 10));
}

static inline void unpack_into(uint64_t packed, int count, int *x0, int *x1, int *z0, int *z1) {
    for (int i = 0; i < count; i++) {
        unsigned chunk = (unsigned)((packed >> (unsigned)(i * 10)) & 0x3FFU);
        int pos = (int)(chunk >> 4);
        int val = (int)(chunk & 15U);
        x0[pos] = (val >> 0) & 1;
        x1[pos] = (val >> 1) & 1;
        z0[pos] = (val >> 2) & 1;
        z1[pos] = (val >> 3) & 1;
    }
}

/* Deterministic 8-pass LSD radix sort for Entry array by 64-bit key */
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
    int s2;
    int H[MAX_S2][4 * MAX_N];
    uint64_t rref_w[MAX_S2][4]; /* 256-bit row storage for fast GF(2) RREF */
    int pivot_col[MAX_S2];
    uint64_t col_syn[MAX_N][16]; /* exact s2-bit syndrome for val=0..15 at coordinate j */

    int stop_on_first_logical;
    int found_logical_stop;

    U128 stab_counts[MAX_W + 1];
    U128 log_counts[MAX_W + 1];

    int has_witness;
    int witness_weight;
    int witness_x0[MAX_N];
    int witness_x1[MAX_N];
    int witness_z0[MAX_N];
    int witness_z1[MAX_N];
} Verifier;

static inline int bit_get(const uint64_t row[4], int col) {
    return (int)((row[col >> 6] >> (unsigned)(col & 63)) & UINT64_C(1));
}

static inline void bit_set(uint64_t row[4], int col) {
    row[col >> 6] |= (UINT64_C(1) << (unsigned)(col & 63));
}

static inline void row_xor(uint64_t dst[4], const uint64_t src[4]) {
    dst[0] ^= src[0];
    dst[1] ^= src[1];
    dst[2] ^= src[2];
    dst[3] ^= src[3];
}

/* Exact GF(2) symplectic check and RREF */
static int init_verifier(Verifier *vf) {
    int n = vf->n, s2 = vf->s2;
    int cols = 4 * n;
    int half = 2 * n;

    /* 1. Verify exact symplectic isotropy H J H^T == 0 (mod 2) */
    for (int i = 0; i < s2; i++) {
        for (int j = i; j < s2; j++) {
            int acc = 0;
            for (int c = 0; c < half; c++) {
                acc ^= (vf->H[i][c] & vf->H[j][half + c]) ^ (vf->H[i][half + c] & vf->H[j][c]);
            }
            if (acc != 0) {
                fprintf(stderr, "Error: stabilizer rows %d and %d fail GF(2) symplectic commutation\n", i, j);
                return -1;
            }
        }
    }

    /* 2. Compute exact GF(2) RREF and verify rank == s2 */
    memset(vf->rref_w, 0, sizeof(vf->rref_w));
    for (int r = 0; r < s2; r++) {
        for (int c = 0; c < cols; c++) {
            if (vf->H[r][c]) bit_set(vf->rref_w[r], c);
        }
    }
    int row = 0;
    for (int col = 0; col < cols && row < s2; col++) {
        int piv = -1;
        for (int r = row; r < s2; r++) {
            if (bit_get(vf->rref_w[r], col)) {
                piv = r;
                break;
            }
        }
        if (piv == -1) continue;
        if (piv != row) {
            for (int k = 0; k < 4; k++) {
                uint64_t t = vf->rref_w[row][k];
                vf->rref_w[row][k] = vf->rref_w[piv][k];
                vf->rref_w[piv][k] = t;
            }
        }
        for (int r = 0; r < s2; r++) {
            if (r != row && bit_get(vf->rref_w[r], col)) {
                row_xor(vf->rref_w[r], vf->rref_w[row]);
            }
        }
        vf->pivot_col[row] = col;
        row++;
    }
    if (row != s2) {
        fprintf(stderr, "Error: H is rank-deficient over GF(2) (rank=%d < s2=%d)\n", row, s2);
        return -1;
    }

    /* 3. Precompute exact s2-bit syndrome for each single-ququart operator val=0..15 */
    for (int j = 0; j < n; j++) {
        vf->col_syn[j][0] = 0;
        for (int val = 1; val <= 15; val++) {
            int x0 = (val >> 0) & 1;
            int x1 = (val >> 1) & 1;
            int z0 = (val >> 2) & 1;
            int z1 = (val >> 3) & 1;
            uint64_t syn = 0;
            for (int r = 0; r < s2; r++) {
                int ip = (vf->H[r][j] & z0) ^ (vf->H[r][n + j] & z1)
                       ^ (vf->H[r][2 * n + j] & x0) ^ (vf->H[r][3 * n + j] & x1);
                if (ip) syn |= (UINT64_C(1) << (unsigned)r);
            }
            vf->col_syn[j][val] = syn;
        }
    }
    return 0;
}

static int is_in_stabilizer(const Verifier *vf, const int *x0, const int *x1, const int *z0, const int *z1) {
    uint64_t vec[4] = {0, 0, 0, 0};
    int n = vf->n, s2 = vf->s2;
    for (int j = 0; j < n; j++) {
        if (x0[j]) bit_set(vec, j);
        if (x1[j]) bit_set(vec, n + j);
        if (z0[j]) bit_set(vec, 2 * n + j);
        if (z1[j]) bit_set(vec, 3 * n + j);
    }
    for (int r = 0; r < s2; r++) {
        if (bit_get(vec, vf->pivot_col[r])) {
            row_xor(vec, vf->rref_w[r]);
        }
    }
    return (vec[0] | vec[1] | vec[2] | vec[3]) == 0;
}

static void record_zero_syndrome(Verifier *vf, int w,
                                 uint64_t pack_a, int cnt_a,
                                 uint64_t pack_b, int cnt_b,
                                 int pivot_pos, int pivot_val) {
    int x0[MAX_N], x1[MAX_N], z0[MAX_N], z1[MAX_N];
    memset(x0, 0, sizeof(x0));
    memset(x1, 0, sizeof(x1));
    memset(z0, 0, sizeof(z0));
    memset(z1, 0, sizeof(z1));
    unpack_into(pack_a, cnt_a, x0, x1, z0, z1);
    unpack_into(pack_b, cnt_b, x0, x1, z0, z1);
    if (pivot_pos >= 0) {
        x0[pivot_pos] = (pivot_val >> 0) & 1;
        x1[pivot_pos] = (pivot_val >> 1) & 1;
        z0[pivot_pos] = (pivot_val >> 2) & 1;
        z1[pivot_pos] = (pivot_val >> 3) & 1;
    }

    /* Independently double-check exact zero syndrome directly against original H */
    int n = vf->n, s2 = vf->s2;
    for (int r = 0; r < s2; r++) {
        int ip = 0;
        for (int j = 0; j < n; j++) {
            ip ^= (vf->H[r][j] & z0[j]) ^ (vf->H[r][n + j] & z1[j])
                ^ (vf->H[r][2 * n + j] & x0[j]) ^ (vf->H[r][3 * n + j] & x1[j]);
        }
        if (ip != 0) {
            fprintf(stderr, "FATAL: internal syndrome mismatch!\n");
            exit(EXIT_FAILURE);
        }
    }

    if (is_in_stabilizer(vf, x0, x1, z0, z1)) {
        u128_inc(&vf->stab_counts[w]);
    } else {
        u128_inc(&vf->log_counts[w]);
        if (!vf->has_witness || w < vf->witness_weight) {
            vf->has_witness = 1;
            vf->witness_weight = w;
            memcpy(vf->witness_x0, x0, sizeof(x0));
            memcpy(vf->witness_x1, x1, sizeof(x1));
            memcpy(vf->witness_z0, z0, sizeof(z0));
            memcpy(vf->witness_z1, z1, sizeof(z1));
        }
        if (vf->stop_on_first_logical) {
            vf->found_logical_stop = 1;
        }
    }
}

static int mul_sz_checked(size_t a, size_t b, size_t *out) {
    if (a != 0 && b > SIZE_MAX / a) return -1;
    *out = a * b;
    return 0;
}

static int binom_sz_checked(int n, int k, size_t *out) {
    if (k < 0 || k > n) {
        *out = 0;
        return 0;
    }
    if (k > n - k) k = n - k;
    size_t res = 1;
    for (int i = 1; i <= k; i++) {
        size_t num = (size_t)(n - k + i);
        size_t g = num;
        size_t d = (size_t)i;
        while (d != 0) {
            size_t t = g % d;
            g = d;
            d = t;
        }
        size_t num_r = num / g;
        size_t den_r = (size_t)i / g;
        size_t q = res / den_r;
        if (mul_sz_checked(q, num_r, &res) != 0) return -1;
    }
    *out = res;
    return 0;
}

static int side_count_checked(int len, int k, int has_pivot, size_t *out) {
    size_t c = 0;
    if (binom_sz_checked(len, k, &c) != 0) return -1;
    for (int i = 0; i < k; i++) {
        if (mul_sz_checked(c, 15U, &c) != 0) return -1;
    }
    if (has_pivot) {
        if (mul_sz_checked(c, 15U, &c) != 0) return -1;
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
                         int pivot_pos,
                         uint64_t cur_syn, uint64_t cur_pack) {
    if (depth == k) {
        if (pivot_pos >= 0) {
            for (int pv = 1; pv <= 15; pv++) {
                if (eb->pos >= eb->cap) {
                    fprintf(stderr, "FATAL: EntryBuf overflow (pos=%zu cap=%zu)\n", eb->pos, eb->cap);
                    exit(EXIT_FAILURE);
                }
                eb->buf[eb->pos].key = cur_syn ^ vf->col_syn[pivot_pos][pv];
                eb->buf[eb->pos].packed = pack_push(cur_pack, depth, pivot_pos, pv);
                eb->pos++;
            }
        } else {
            if (eb->pos >= eb->cap) {
                fprintf(stderr, "FATAL: EntryBuf overflow (pos=%zu cap=%zu)\n", eb->pos, eb->cap);
                exit(EXIT_FAILURE);
            }
            eb->buf[eb->pos].key = cur_syn;
            eb->buf[eb->pos].packed = cur_pack;
            eb->pos++;
        }
        return;
    }
    int rem = k - depth;
    for (int c = lo; c <= hi - rem; c++) {
        for (int val = 1; val <= 15; val++) {
            gen_fill_rec(vf, eb, c + 1, hi, k, depth + 1, pivot_pos,
                         cur_syn ^ vf->col_syn[c][val],
                         pack_push(cur_pack, depth, c, val));
        }
    }
}

/* Exact prefix-indexed binary search over radix-sorted Entry array */
static void probe_sorted(Verifier *vf, const Entry *tbl, const size_t *bucket,
                         unsigned bucket_shift, int tbl_cnt,
                         int w, uint64_t target_key, uint64_t q_pack, int q_cnt) {
    size_t lo, hi;
    if (bucket != NULL) {
        unsigned b = (unsigned)(target_key >> bucket_shift);
        lo = bucket[b];
        hi = bucket[b + 1];
    } else {
        return;
    }
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        if (tbl[mid].key < target_key) lo = mid + 1;
        else hi = mid;
    }
    while (lo < bucket[(unsigned)(target_key >> bucket_shift) + 1] && tbl[lo].key == target_key) {
        record_zero_syndrome(vf, w, tbl[lo].packed, tbl_cnt, q_pack, q_cnt, -1, 0);
        if (vf->found_logical_stop) return;
        lo++;
    }
}

static void gen_probe_rec(Verifier *vf, const Entry *tbl, const size_t *bucket,
                          unsigned bucket_shift, int tbl_cnt,
                          int w, int lo, int hi, int k, int depth,
                          int pivot_pos,
                          uint64_t cur_syn, uint64_t cur_pack) {
    if (vf->found_logical_stop) return;
    if (depth == k) {
        if (pivot_pos >= 0) {
            for (int pv = 1; pv <= 15; pv++) {
                uint64_t ns = cur_syn ^ vf->col_syn[pivot_pos][pv];
                uint64_t np = pack_push(cur_pack, depth, pivot_pos, pv);
                probe_sorted(vf, tbl, bucket, bucket_shift, tbl_cnt, w, ns, np, depth + 1);
                if (vf->found_logical_stop) return;
            }
        } else {
            probe_sorted(vf, tbl, bucket, bucket_shift, tbl_cnt, w, cur_syn, cur_pack, depth);
        }
        return;
    }
    int rem = k - depth;
    for (int c = lo; c <= hi - rem; c++) {
        for (int val = 1; val <= 15; val++) {
            gen_probe_rec(vf, tbl, bucket, bucket_shift, tbl_cnt, w,
                          c + 1, hi, k, depth + 1, pivot_pos,
                          cur_syn ^ vf->col_syn[c][val],
                          pack_push(cur_pack, depth, c, val));
            if (vf->found_logical_stop) return;
        }
    }
}

static int run_mitm_pair(Verifier *vf, int w,
                         int loA, int hiA, int kA,
                         int loB, int hiB, int kB,
                         int pivot_pos) {
    if (vf->found_logical_stop) return 0;
    size_t szA = 0, szB = 0;
    if (side_count_checked(hiA - loA, kA, 0, &szA) != 0 ||
        side_count_checked(hiB - loB, kB, 0, &szB) != 0) {
        fprintf(stderr, "Error: MITM side cardinality overflow\n");
        return -1;
    }
    if (szA == 0 || szB == 0) return 0;

    int pivA = -1, pivB = -1;
    int build_A = 1;
    if (pivot_pos >= 0) {
        if (szA <= szB) {
            size_t szA15 = 0;
            if (mul_sz_checked(szA, 15U, &szA15) == 0 && szA15 <= szB && szA15 <= MAX_PIVOT_IN_TABLE) {
                pivA = pivot_pos;
                build_A = 1;
            } else {
                pivB = pivot_pos;
                build_A = 1;
            }
        } else {
            size_t szB15 = 0;
            if (mul_sz_checked(szB, 15U, &szB15) == 0 && szB15 <= szA && szB15 <= MAX_PIVOT_IN_TABLE) {
                pivB = pivot_pos;
                build_A = 0;
            } else {
                pivA = pivot_pos;
                build_A = 0;
            }
        }
    } else {
        build_A = (szA <= szB) ? 1 : 0;
    }

    size_t tbl_cap = 0;
    int cap_rc = build_A ? side_count_checked(hiA - loA, kA, pivA >= 0, &tbl_cap)
                         : side_count_checked(hiB - loB, kB, pivB >= 0, &tbl_cap);
    size_t tbl_bytes = 0;
    if (cap_rc != 0 || mul_sz_checked(tbl_cap, sizeof(Entry), &tbl_bytes) != 0) {
        fprintf(stderr, "Error: MITM table size overflow\n");
        return -1;
    }
    Entry *tbl = (Entry *)malloc(tbl_bytes);
    if (!tbl) {
        fprintf(stderr, "Error: out of memory allocating %zu MITM entries\n", tbl_cap);
        return -1;
    }

    EntryBuf eb = {tbl, 0, tbl_cap};
    int tbl_cnt = 0;
    if (build_A) {
        tbl_cnt = kA + (pivA >= 0 ? 1 : 0);
        gen_fill_rec(vf, &eb, loA, hiA, kA, 0, pivA, 0, 0);
    } else {
        tbl_cnt = kB + (pivB >= 0 ? 1 : 0);
        gen_fill_rec(vf, &eb, loB, hiB, kB, 0, pivB, 0, 0);
    }
    if (eb.pos != tbl_cap) {
        fprintf(stderr, "Error: MITM table fill mismatch (%zu != %zu)\n", eb.pos, tbl_cap);
        free(tbl);
        return -1;
    }
    if (sort_entries(tbl, tbl_cap) != 0) {
        fprintf(stderr, "Error: out of memory sorting MITM entries\n");
        free(tbl);
        return -1;
    }

    /* Build exact 16-bit prefix directory on top 16 active syndrome bits */
    unsigned bucket_shift = (vf->s2 > 16) ? (unsigned)(vf->s2 - 16) : 0U;
    size_t num_buckets = (vf->s2 > 16) ? (size_t)(1U << 16) : ((size_t)1U << (unsigned)vf->s2);
    size_t *bucket = (size_t *)calloc(num_buckets + 1, sizeof(size_t));
    if (!bucket) {
        free(tbl);
        return -1;
    }
    for (size_t i = 0; i < tbl_cap; i++) {
        bucket[(size_t)(tbl[i].key >> bucket_shift) + 1]++;
    }
    for (size_t b = 1; b <= num_buckets; b++) {
        bucket[b] += bucket[b - 1];
    }

    if (build_A) {
        gen_probe_rec(vf, tbl, bucket, bucket_shift, tbl_cnt, w, loB, hiB, kB, 0, pivB, 0, 0);
    } else {
        gen_probe_rec(vf, tbl, bucket, bucket_shift, tbl_cnt, w, loA, hiA, kA, 0, pivA, 0, 0);
    }

    free(bucket);
    free(tbl);
    return 0;
}

static int check_weight(Verifier *vf, int w) {
    int n = vf->n;
    if (w == 1) {
        for (int c = 0; c < n; c++) {
            for (int val = 1; val <= 15; val++) {
                if (vf->col_syn[c][val] == 0) {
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
            if (run_mitm_pair(vf, w, 0, p, t, p + 1, n, t, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        return 0;
    } else {
        int t = w / 2;
        int M = n / 2;
        /* Case 1: t in [0, M) and t in [M, n) */
        if (M >= t && (n - M) >= t) {
            if (run_mitm_pair(vf, w, 0, M, t, M, n, t, -1) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        /* Case 2: |T cap [0, M)| < t => unique t-th element p in [M, n-1-t] */
        for (int p = M; p <= n - 1 - t; p++) {
            if (p < t - 1) continue;
            if (run_mitm_pair(vf, w, 0, p, t - 1, p + 1, n, t, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        /* Case 3: |T cap [0, M)| > t => unique (t+1)-th element p in [t, M-1] */
        for (int p = t; p <= M - 1; p++) {
            if ((n - 1 - p) < t - 1) continue;
            if (run_mitm_pair(vf, w, 0, p, t, p + 1, n, t - 1, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        return 0;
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

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <n> <s2> <max_w> <stop_on_first:0|1>\n", argv[0]);
        return EXIT_FAILURE;
    }

    Verifier *vf = (Verifier *)calloc(1, sizeof(Verifier));
    if (!vf) return EXIT_FAILURE;

    int max_w = 0;
    if (parse_strict_int(argv[1], 1, MAX_N, &vf->n) != 0 ||
        parse_strict_int(argv[2], 1, MAX_S2, &vf->s2) != 0 ||
        vf->s2 > 2 * vf->n ||
        parse_strict_int(argv[3], 1, MAX_W, &max_w) != 0 ||
        parse_strict_int(argv[4], 0, 1, &vf->stop_on_first_logical) != 0) {
        fprintf(stderr, "Error: invalid arguments (n=%s s2=%s max_w=%s stop=%s)\n",
                argv[1], argv[2], argv[3], argv[4]);
        free(vf);
        return EXIT_FAILURE;
    }

    for (int r = 0; r < vf->s2; r++) {
        for (int c = 0; c < 4 * vf->n; c++) {
            if (read_int_token(0, 1, &vf->H[r][c]) != 0) {
                fprintf(stderr, "Error: invalid GF(2) entry at row %d col %d\n", r, c);
                free(vf);
                return EXIT_FAILURE;
            }
        }
    }
    if (check_eof_strict() != 0) {
        fprintf(stderr, "Error: unexpected trailing input after matrix\n");
        free(vf);
        return EXIT_FAILURE;
    }

    if (init_verifier(vf) != 0) {
        free(vf);
        return EXIT_FAILURE;
    }

    int checked_up_to = 0;
    int exhaustive_up_to = 0;
    int final_weight_partial = 0;
    for (int w = 1; w <= max_w; w++) {
        if (check_weight(vf, w) != 0) {
            free(vf);
            return EXIT_FAILURE;
        }
        checked_up_to = w;
        if (vf->found_logical_stop) {
            final_weight_partial = 1;
            break;
        }
        exhaustive_up_to = w;
    }

    printf("{\"n\":%d,\"s2\":%d,\"log2_dim\":%d", vf->n, vf->s2, 2 * vf->n - vf->s2);
    if (vf->s2 % 2 == 0) {
        printf(",\"s4\":%d,\"k\":%d", vf->s2 / 2, vf->n - vf->s2 / 2);
    } else {
        printf(",\"s4\":null,\"k\":null");
    }
    printf(",\"max_w\":%d,\"checked_up_to\":%d,\"exhaustive_up_to\":%d,\"final_weight_partial\":%s,\"stop_on_first\":%d",
           max_w, checked_up_to, exhaustive_up_to, final_weight_partial ? "true" : "false",
           vf->stop_on_first_logical);
    printf(",\"stab_counts\":[");
    for (int w = 1; w <= checked_up_to; w++) {
        if (w > 1) putchar(',');
        print_u128(vf->stab_counts[w]);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= checked_up_to; w++) {
        if (w > 1) putchar(',');
        print_u128(vf->log_counts[w]);
    }
    printf("]");
    if (vf->has_witness) {
        printf(",\"witness\":{\"weight\":%d,\"x0\":[", vf->witness_weight);
        for (int j = 0; j < vf->n; j++) {
            if (j > 0) putchar(',');
            printf("%d", vf->witness_x0[j]);
        }
        printf("],\"x1\":[");
        for (int j = 0; j < vf->n; j++) {
            if (j > 0) putchar(',');
            printf("%d", vf->witness_x1[j]);
        }
        printf("],\"z0\":[");
        for (int j = 0; j < vf->n; j++) {
            if (j > 0) putchar(',');
            printf("%d", vf->witness_z0[j]);
        }
        printf("],\"z1\":[");
        for (int j = 0; j < vf->n; j++) {
            if (j > 0) putchar(',');
            printf("%d", vf->witness_z1[j]);
        }
        printf("]}");
    } else {
        printf(",\"witness\":null");
    }
    printf("}\n");

    free(vf);
    return EXIT_SUCCESS;
}
