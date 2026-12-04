#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Engine 2: Independent exact GF(3) symplectic minimum-weight verifier
 * via Exact Midpoint-Pivot Syndrome Meet-in-the-Middle (MITM).
 *
 * Completely independent of MacWilliams / Krawtchouk transforms and weight
 * enumerators: works directly on the parity-check matrix H = [X | Z] in
 * GF(3)^{s x 2n} (n <= 64, 1 <= s <= 30), verifies H J H^T = 0 (mod 3)
 * and full row rank s, and exhaustively partitions ALL projective vectors
 * of symplectic weight w = 1 .. max_w to find every zero-syndrome vector
 * v in S^{perp_s} and classify it via exact RREF membership (v in S vs
 * v in S^{perp_s} \ S).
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
 * Every nonzero vector up to GF(3)* scaling (+/- v) is visited EXACTLY ONCE.
 */

#define MAX_N 64
#define MAX_S 30
#define MAX_W 12

typedef struct {
    uint32_t s0;
    uint32_t s1;
} Syn32;

static inline Syn32 syn_zero(void) {
    Syn32 s = {0, 0};
    return s;
}

static inline Syn32 syn_add(Syn32 a, Syn32 b) {
    Syn32 c;
    uint32_t t = (a.s0 | b.s0) ^ (a.s1 | b.s1);
    c.s0 = t & ~((a.s1 ^ b.s1) | (a.s0 & b.s0));
    c.s1 = t ^ c.s0;
    return c;
}

static inline uint64_t syn_key(Syn32 s) {
    return ((uint64_t)s.s0 << 32) | (uint64_t)s.s1;
}

static inline uint64_t syn_neg_key(Syn32 s) {
    /* In one-hot GF(3), -s swaps s0 and s1 */
    return ((uint64_t)s.s1 << 32) | (uint64_t)s.s0;
}

/*
 * Nonzero Pauli values 1..8 encode (x, z) in GF(3)^2 \ {(0,0)}:
 *   val = x + 3*z (1..8).
 * Projective representatives mod +/-1 (4 choices):
 *   (x=1,z=0)->1, (x=1,z=1)->4, (x=1,z=2)->7, (x=0,z=1)->3.
 * Their negatives are:
 *   (2,0)->2, (2,2)->8, (2,1)->5, (0,2)->6.
 */
static const int PROJ_VALS[4] = {1, 3, 4, 7};

/* Entry in MITM table: exact 64-bit syndrome key + packed coordinates/values (up to 6 coords) */
typedef struct {
    uint64_t key;
    uint64_t packed; /* up to 6 coords: each 10 bits = (pos:6 | val:4) */
} Entry;

static inline uint64_t pack_push(uint64_t packed, int idx, int pos, int val) {
    return packed | (((uint64_t)(((pos & 63) << 4) | (val & 15))) << (unsigned)(idx * 10));
}

static inline void unpack_into(uint64_t packed, int count, int *x_out, int *z_out) {
    for (int i = 0; i < count; i++) {
        unsigned chunk = (unsigned)((packed >> (unsigned)(i * 10)) & 0x3FFU);
        int pos = (int)(chunk >> 4);
        int val = (int)(chunk & 15U);
        x_out[pos] = val % 3;
        z_out[pos] = val / 3;
    }
}

/* Radix sort for Entry array by key (8-pass LSD radix sort, O(N), fast & deterministic) */
static int sort_entries(Entry *arr, size_t count) {
    if (count <= 1) return 0;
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
        /* Skip pass if all keys share the same byte */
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
    Syn32 col_syn[MAX_N][9]; /* col_syn[j][val] for val=0..8 */

    int stop_on_first_logical;
    int found_logical_stop;

    uint64_t stab_proj[MAX_W + 1];
    uint64_t log_proj[MAX_W + 1];

    int has_witness;
    int witness_weight;
    int witness_x[MAX_N];
    int witness_z[MAX_N];
} Verifier;

/* Exact GF(3) Gaussian elimination and symplectic check */
static int init_verifier(Verifier *vf) {
    int n = vf->n, s = vf->s;
    /* 1. Verify symplectic orthogonality H J H^T == 0 mod 3 */
    for (int i = 0; i < s; i++) {
        for (int j = i; j < s; j++) {
            int acc = 0;
            for (int c = 0; c < n; c++) {
                acc += vf->H[i][c] * vf->H[j][n + c] - vf->H[i][n + c] * vf->H[j][c];
            }
            acc %= 3;
            if (acc != 0) {
                fprintf(stderr, "Error: stabilizer rows %d and %d do not commute symplectically (mod 3)\n", i, j);
                return -1;
            }
        }
    }

    /* 2. Compute RREF of H over GF(3) and verify rank == s */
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
        if (vf->rref[row][col] == 2) {
            for (int c = 0; c < 2 * n; c++) {
                vf->rref[row][c] = (vf->rref[row][c] * 2) % 3;
            }
        }
        for (int r = 0; r < s; r++) {
            if (r == row) continue;
            int f = vf->rref[r][col];
            if (f != 0) {
                for (int c = 0; c < 2 * n; c++) {
                    int v = vf->rref[r][c] - f * vf->rref[row][c];
                    v %= 3;
                    if (v < 0) v += 3;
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

    /* 3. Precompute symplectic syndrome of single-qutrit operator (x_j, z_j) at coordinate j */
    for (int j = 0; j < n; j++) {
        vf->col_syn[j][0] = syn_zero();
        for (int val = 1; val <= 8; val++) {
            int x = val % 3;
            int z = val / 3;
            Syn32 syn = syn_zero();
            for (int r = 0; r < s; r++) {
                int ip = (vf->H[r][j] * z - vf->H[r][n + j] * x) % 3;
                if (ip < 0) ip += 3;
                if (ip == 1) syn.s0 |= (UINT32_C(1) << (unsigned)r);
                else if (ip == 2) syn.s1 |= (UINT32_C(1) << (unsigned)r);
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
                int v = vec[c] - coeff * vf->rref[r][c];
                v %= 3;
                if (v < 0) v += 3;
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
        x[pivot_pos] = pivot_val % 3;
        z[pivot_pos] = pivot_val / 3;
    }

    /* Double-check exact zero syndrome directly against original H */
    int n = vf->n, s = vf->s;
    for (int r = 0; r < s; r++) {
        int ip = 0;
        for (int j = 0; j < n; j++) {
            ip += vf->H[r][j] * z[j] - vf->H[r][n + j] * x[j];
        }
        if (ip % 3 != 0) {
            fprintf(stderr, "FATAL: internal syndrome mismatch!\n");
            exit(EXIT_FAILURE);
        }
    }

    if (is_in_stabilizer(vf, x, z)) {
        vf->stab_proj[w]++;
    } else {
        vf->log_proj[w]++;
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

static size_t binom_u64(int n, int k) {
    if (k < 0 || k > n) return 0;
    if (k > n - k) k = n - k;
    size_t res = 1;
    for (int i = 1; i <= k; i++) {
        res = (res * (size_t)(n - k + i)) / (size_t)i;
    }
    return res;
}

static size_t side_count(int len, int k, int proj_first, int has_pivot_proj) {
    size_t c = binom_u64(len, k);
    for (int i = 0; i < k; i++) {
        c *= (i == 0 && proj_first) ? 4U : 8U;
    }
    if (has_pivot_proj) c *= 4U;
    return c;
}

/* Fill buffer with all weight-k vectors on coords [lo, hi), optionally projective on first nonzero,
   and optionally including a fixed pivot coordinate with its 4 projective values. */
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
            for (int pi = 0; pi < 4; pi++) {
                int pv = PROJ_VALS[pi];
                Syn32 ns = syn_add(cur_syn, vf->col_syn[pivot_pos][pv]);
                uint64_t np = pack_push(cur_pack, depth, pivot_pos, pv);
                eb->buf[eb->pos].key = syn_key(ns);
                eb->buf[eb->pos].packed = np;
                eb->pos++;
            }
        } else {
            eb->buf[eb->pos].key = syn_key(cur_syn);
            eb->buf[eb->pos].packed = cur_pack;
            eb->pos++;
        }
        return;
    }
    int rem = k - depth;
    for (int c = lo; c <= hi - rem; c++) {
        if (depth == 0 && proj_first) {
            for (int vi = 0; vi < 4; vi++) {
                int val = PROJ_VALS[vi];
                gen_fill_rec(vf, eb, c + 1, hi, k, depth + 1, proj_first, pivot_pos,
                             syn_add(cur_syn, vf->col_syn[c][val]),
                             pack_push(cur_pack, depth, c, val));
            }
        } else {
            for (int val = 1; val <= 8; val++) {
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
            for (int pi = 0; pi < 4; pi++) {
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
            for (int vi = 0; vi < 4; vi++) {
                int val = PROJ_VALS[vi];
                gen_probe_rec(vf, tbl, tbl_len, tbl_cnt, w, c + 1, hi, k, depth + 1,
                              proj_first, pivot_pos,
                              syn_add(cur_syn, vf->col_syn[c][val]),
                              pack_push(cur_pack, depth, c, val));
                if (vf->found_logical_stop) return;
            }
        } else {
            for (int val = 1; val <= 8; val++) {
                gen_probe_rec(vf, tbl, tbl_len, tbl_cnt, w, c + 1, hi, k, depth + 1,
                              proj_first, pivot_pos,
                              syn_add(cur_syn, vf->col_syn[c][val]),
                              pack_push(cur_pack, depth, c, val));
                if (vf->found_logical_stop) return;
            }
        }
    }
}

/* Run MITM between side A ([loA, hiA), kA, projA) and side B ([loB, hiB), kB, projB),
   attaching pivot_pos (if >= 0, with its 4 projective choices) to whichever side is smaller! */
static int run_mitm_pair(Verifier *vf, int w,
                         int loA, int hiA, int kA, int projA,
                         int loB, int hiB, int kB, int projB,
                         int pivot_pos) {
    if (vf->found_logical_stop) return 0;
    size_t szA = side_count(hiA - loA, kA, projA, 0);
    size_t szB = side_count(hiB - loB, kB, projB, 0);
    if (szA == 0 || szB == 0) return 0;

    int pivA = -1, pivB = -1;
    int build_A = 1;
    if (pivot_pos >= 0) {
        if (szA <= szB) {
            pivA = pivot_pos;
            build_A = (szA * 4U <= szB) ? 1 : 0;
        } else {
            pivB = pivot_pos;
            build_A = (szA <= szB * 4U) ? 1 : 0;
        }
    } else {
        build_A = (szA <= szB) ? 1 : 0;
    }

    size_t tbl_cap = build_A ? side_count(hiA - loA, kA, projA, pivA >= 0)
                             : side_count(hiB - loB, kB, projB, pivB >= 0);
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
            for (int vi = 0; vi < 4; vi++) {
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
        /* Case 1: t in [0, M) (projective on first nonzero) and t in [M, n) */
        if (M >= t && (n - M) >= t) {
            if (run_mitm_pair(vf, w, 0, M, t, 1, M, n, t, 0, -1) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        /* Case 2: |T cap [0, M)| < t => t-th element p in [M, n-1-t] */
        for (int p = M; p <= n - 1 - t; p++) {
            if (p < t - 1) continue;
            if (run_mitm_pair(vf, w, 0, p, t - 1, 0, p + 1, n, t, 0, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        /* Case 3: |T cap [0, M)| > t => (t+1)-th element p in [t, M-1] */
        for (int p = t; p <= M - 1; p++) {
            if ((n - 1 - p) < t - 1) continue;
            if (run_mitm_pair(vf, w, 0, p, t, 0, p + 1, n, t - 1, 0, p) != 0) return -1;
            if (vf->found_logical_stop) return 0;
        }
        return 0;
    }
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <n> <s> <max_w> <stop_on_first:0|1>\n", argv[0]);
        return EXIT_FAILURE;
    }

    Verifier *vf = (Verifier *)calloc(1, sizeof(Verifier));
    if (!vf) return EXIT_FAILURE;

    vf->n = atoi(argv[1]);
    vf->s = atoi(argv[2]);
    int max_w = atoi(argv[3]);
    vf->stop_on_first_logical = atoi(argv[4]);

    if (vf->n < 1 || vf->n > MAX_N || vf->s < 1 || vf->s > MAX_S || max_w < 1 || max_w > MAX_W) {
        fprintf(stderr, "Error: invalid arguments n=%d s=%d max_w=%d\n", vf->n, vf->s, max_w);
        free(vf);
        return EXIT_FAILURE;
    }

    for (int r = 0; r < vf->s; r++) {
        for (int c = 0; c < 2 * vf->n; c++) {
            if (scanf("%d", &vf->H[r][c]) != 1 || vf->H[r][c] < 0 || vf->H[r][c] > 2) {
                fprintf(stderr, "Error: invalid GF(3) entry at row %d col %d\n", r, c);
                free(vf);
                return EXIT_FAILURE;
            }
        }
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

    printf("{\"n\":%d,\"s\":%d,\"k\":%d,\"max_w\":%d,\"checked_up_to\":%d,\"stop_on_first\":%d",
           vf->n, vf->s, vf->n - vf->s, max_w, checked_up_to, vf->stop_on_first_logical);
    printf(",\"stab_counts\":[");
    for (int w = 1; w <= checked_up_to; w++) {
        if (w > 1) putchar(',');
        printf("%" PRIu64, vf->stab_proj[w] * 2U);
    }
    printf("],\"logical_counts\":[");
    for (int w = 1; w <= checked_up_to; w++) {
        if (w > 1) putchar(',');
        printf("%" PRIu64, vf->log_proj[w] * 2U);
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
