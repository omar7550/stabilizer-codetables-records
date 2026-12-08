/*
 * Exact Dual Weight Enumerator for Ququart (q=4, GF(16) / GF(4)-additive) Stabilizer Codes — Phase 2 (Engine 1).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 *
 * Modes:
 *   1) f16 (default): r x n Hermitian self-orthogonal matrix H over
 *      GF(16) = GF(2)[a] / (a^4 + a + 1), integer encoding u = u0 + 2*u1 + 4*u2 + 8*u3 (0..15),
 *      conjugation conj(u) = u^4.
 *      Verifies H * (H^{(4)})^T == 0 and rank(H) == r over GF(16), enumerates all
 *      (16^r - 1)/15 projective nonzero vectors in rowspace(H) via 1-bit Gray-code
 *      bit-sliced GF(2)^4 arithmetic across 1..4 POSIX threads, and outputs exact A_0..A_n
 *      with sum(A_w) == 16^r.
 *   2) gf4 (--gf4): s4 x 2n GF(4)-additive symplectic stabilizer matrix H = [X | Z] over
 *      GF(4) = {0, 1, 2=w, 3=w^2} (w^2 = w + 1).
 *      Verifies X Z^T + Z X^T == 0 over GF(4) and rank_{GF(4)}(H) == s4, enumerates all
 *      (4^{s4} - 1)/3 projective nonzero vectors via 1-bit Gray-code bit-sliced arithmetic
 *      across 1..4 POSIX threads, and outputs exact A_0..A_n with sum(A_w) == 4^{s4}.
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
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_N 128
#define MAX_R 8
#define MAX_S4 14
#define MAX_THREADS 4

static uint8_t f16_mul_tbl[16][16];
static uint8_t f16_inv_tbl[16];
static uint8_t f16_conj_tbl[16];

static const uint8_t f4_mul_tbl[4][4] = {
    {0u, 0u, 0u, 0u},
    {0u, 1u, 2u, 3u},
    {0u, 2u, 3u, 1u},
    {0u, 3u, 1u, 2u}
};
static const uint8_t f4_inv_tbl[4] = {0u, 1u, 3u, 2u};

static const uint8_t DEBRUIJN_CTZ32[32] = {
    0u,  1u, 28u,  2u, 29u, 14u, 24u, 3u,
   30u, 22u, 20u, 15u, 25u, 17u,  4u, 8u,
   31u, 27u, 13u, 23u, 21u, 19u, 16u, 7u,
   26u, 12u, 18u,  6u, 11u,  5u, 10u, 9u
};

static inline unsigned ctz32_nonzero(uint32_t x) {
    uint32_t lsb = x & (UINT32_C(0) - x);
    return (unsigned)DEBRUIJN_CTZ32[(uint32_t)(lsb * UINT32_C(0x077CB531)) >> 27u];
}

static inline int popcount64(uint64_t x) {
    x = x - ((x >> 1u) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2u) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (int)((x * UINT64_C(0x0101010101010101)) >> 56u);
}

static void init_f16_tables(void) {
    for (unsigned x = 0u; x < 16u; x++) {
        for (unsigned y = 0u; y < 16u; y++) {
            uint8_t p = 0u;
            uint8_t a = (uint8_t)x;
            uint8_t b = (uint8_t)y;
            for (int k = 0; k < 4; k++) {
                if (b & 1u) {
                    p ^= a;
                }
                uint8_t hi = (uint8_t)(a & 8u);
                a = (uint8_t)((a << 1u) & 15u);
                if (hi) {
                    a ^= 3u;
                }
                b >>= 1u;
            }
            f16_mul_tbl[x][y] = p;
        }
    }
    f16_inv_tbl[0] = 0u;
    for (unsigned x = 1u; x < 16u; x++) {
        uint8_t inv = 0u;
        for (unsigned y = 1u; y < 16u; y++) {
            if (f16_mul_tbl[x][y] == 1u) {
                inv = (uint8_t)y;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(16) inverse failed for %u\n", x);
            exit(3);
        }
        f16_inv_tbl[x] = inv;
    }
    for (unsigned x = 0u; x < 16u; x++) {
        uint8_t x2 = f16_mul_tbl[x][x];
        f16_conj_tbl[x] = f16_mul_tbl[x2][x2];
    }
}

static uint64_t monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000) + (uint64_t)(ts.tv_nsec / 1000L);
}

static int finish_stdout(void) {
    if (ferror(stdout) || fflush(stdout) != 0) {
        fprintf(stderr, "ERROR: stdout write failed\n");
        return 1;
    }
    return 0;
}

/* ---------- Strict LF-only ASCII decimal token reader ---------- */

typedef struct {
    FILE *fp;
    int err;
} StrictReader;

static int read_next_uint(StrictReader *sr, uint64_t max_val, uint64_t *out) {
    int ch;
    for (;;) {
        ch = fgetc(sr->fp);
        if (ch == EOF) {
            if (ferror(sr->fp)) {
                sr->err = 1;
                return -1;
            }
            return 0; /* clean EOF */
        }
        if (ch == 0 || ch == '\r') {
            sr->err = 1;
            return -1;
        }
        if (ch == ' ' || ch == '\t' || ch == '\n') {
            continue;
        }
        break;
    }
    if (ch < '0' || ch > '9') {
        sr->err = 1;
        return -1;
    }
    uint64_t val = (uint64_t)(ch - '0');
    if (val > max_val) {
        sr->err = 1;
        return -1;
    }
    for (;;) {
        ch = fgetc(sr->fp);
        if (ch == EOF) {
            if (ferror(sr->fp)) {
                sr->err = 1;
                return -1;
            }
            break;
        }
        if (ch == 0 || ch == '\r') {
            sr->err = 1;
            return -1;
        }
        if (ch == ' ' || ch == '\t' || ch == '\n') {
            break;
        }
        if (ch < '0' || ch > '9') {
            sr->err = 1;
            return -1;
        }
        uint64_t d = (uint64_t)(ch - '0');
        if (d > max_val || val > (max_val - d) / UINT64_C(10)) {
            sr->err = 1;
            return -1;
        }
        val = val * UINT64_C(10) + d;
    }
    if (val > max_val) {
        sr->err = 1;
        return -1;
    }
    *out = val;
    return 1;
}

static int ensure_clean_eof(StrictReader *sr) {
    for (;;) {
        int ch = fgetc(sr->fp);
        if (ch == EOF) {
            return ferror(sr->fp) ? 0 : 1;
        }
        if (ch == ' ' || ch == '\t' || ch == '\n') {
            continue;
        }
        return 0;
    }
}

static int parse_cli_uint(const char *s, uint64_t min_v, uint64_t max_v, uint64_t *out) {
    if (!s || s[0] == '\0') {
        return 0;
    }
    uint64_t val = 0u;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
        uint64_t d = (uint64_t)(s[i] - '0');
        if (d > max_v || val > (max_v - d) / UINT64_C(10)) {
            return 0;
        }
        val = val * UINT64_C(10) + d;
    }
    if (val < min_v || val > max_v) {
        return 0;
    }
    *out = val;
    return 1;
}

/* ---------- Bit-sliced 4-bit-per-coord vector (n <= 128) ---------- */
/* Used for BOTH GF(16) (4 bitplanes) AND GF(4) symplectic (x0, x1, z0, z1 = 4 bitplanes!) */
typedef struct {
    uint64_t lo[4];
    uint64_t hi[4];
} Vec4;

static inline Vec4 vec4_zero(void) {
    Vec4 v = {{0u, 0u, 0u, 0u}, {0u, 0u, 0u, 0u}};
    return v;
}

static inline void vec4_xor_inplace(Vec4 *dst, const Vec4 *src) {
    dst->lo[0] ^= src->lo[0];
    dst->lo[1] ^= src->lo[1];
    dst->lo[2] ^= src->lo[2];
    dst->lo[3] ^= src->lo[3];
    dst->hi[0] ^= src->hi[0];
    dst->hi[1] ^= src->hi[1];
    dst->hi[2] ^= src->hi[2];
    dst->hi[3] ^= src->hi[3];
}

static inline int vec4_weight(const Vec4 *v) {
    uint64_t m_lo = v->lo[0] | v->lo[1] | v->lo[2] | v->lo[3];
    uint64_t m_hi = v->hi[0] | v->hi[1] | v->hi[2] | v->hi[3];
    return popcount64(m_lo) + popcount64(m_hi);
}

/* ---------- GF(16) Hermitian mode ---------- */

static int verify_f16_hso(uint8_t H[MAX_R][MAX_N], int r, int n) {
    for (int i = 0; i < r; i++) {
        for (int k = i; k < r; k++) {
            uint8_t s = 0u;
            for (int j = 0; j < n; j++) {
                s ^= f16_mul_tbl[H[i][j]][f16_conj_tbl[H[k][j]]];
            }
            if (s != 0u) {
                return 0;
            }
        }
    }
    return 1;
}

static int verify_f16_rank(uint8_t H[MAX_R][MAX_N], int r, int n) {
    uint8_t A[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) {
        memcpy(A[i], H[i], (size_t)n);
    }
    int cur = 0;
    for (int col = 0; col < n && cur < r; col++) {
        int piv = -1;
        for (int i = cur; i < r; i++) {
            if (A[i][col] != 0u) {
                piv = i;
                break;
            }
        }
        if (piv < 0) {
            continue;
        }
        if (piv != cur) {
            for (int j = col; j < n; j++) {
                uint8_t tmp = A[cur][j];
                A[cur][j] = A[piv][j];
                A[piv][j] = tmp;
            }
        }
        uint8_t inv = f16_inv_tbl[A[cur][col]];
        for (int j = col; j < n; j++) {
            A[cur][j] = f16_mul_tbl[A[cur][j]][inv];
        }
        for (int i = cur + 1; i < r; i++) {
            if (A[i][col] != 0u) {
                uint8_t f = A[i][col];
                for (int j = col; j < n; j++) {
                    A[i][j] ^= f16_mul_tbl[f][A[cur][j]];
                }
            }
        }
        cur++;
    }
    return cur == r;
}

typedef struct {
    int tid;
    int nthreads;
    int r;
    int n;
    int n_jobs;
    int split_bits;
    int inner_bits;
    Vec4 bit_basis[MAX_R * 4]; /* bit_basis[4*i + b] = (a^b) * H[i] */
    uint64_t counts[MAX_N + 1];
    uint64_t items_done;
} F16Worker;

static void *f16_worker_fn(void *arg_void) {
    F16Worker *w = (F16Worker *)arg_void;
    memset(w->counts, 0, sizeof(w->counts));
    w->items_done = 0u;
    int r = w->r;

    /* Job 0..n_jobs-1: top level L = r - 1 partitioned by top split_bits of the 4*(r-1) coeff bits.
     * Job n_jobs: all lower levels L = 0..r-2.
     */
    int total_jobs = w->n_jobs + 1;
    for (int job = w->tid; job < total_jobs; job += w->nthreads) {
        if (job == w->n_jobs) {
            for (int L = 0; L < r - 1; L++) {
                Vec4 acc = w->bit_basis[4 * L]; /* 1 * H[L] */
                uint32_t total = UINT32_C(1) << (unsigned)(4 * L);
                w->counts[vec4_weight(&acc)]++;
                for (uint32_t step = 1u; step < total; step++) {
                    unsigned bit = ctz32_nonzero(step);
                    vec4_xor_inplace(&acc, &w->bit_basis[bit]);
                    w->counts[vec4_weight(&acc)]++;
                }
                w->items_done += (uint64_t)total;
            }
        } else {
            Vec4 acc = w->bit_basis[4 * (r - 1)]; /* 1 * H[r-1] */
            for (int sb = 0; sb < w->split_bits; sb++) {
                if ((job >> sb) & 1) {
                    vec4_xor_inplace(&acc, &w->bit_basis[w->inner_bits + sb]);
                }
            }
            uint32_t total = UINT32_C(1) << (unsigned)w->inner_bits;
            w->counts[vec4_weight(&acc)]++;
            for (uint32_t step = 1u; step < total; step++) {
                unsigned bit = ctz32_nonzero(step);
                vec4_xor_inplace(&acc, &w->bit_basis[bit]);
                w->counts[vec4_weight(&acc)]++;
            }
            w->items_done += (uint64_t)total;
        }
    }
    return NULL;
}

static int run_f16_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    StrictReader sr = {fp, 0};
    uint64_t r_u = 0u, n_u = 0u;
    if (read_next_uint(&sr, MAX_R, &r_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid header (r, n) in %s\n", path);
        return 1;
    }
    int r = (int)r_u;
    int n = (int)n_u;
    if (r < 1 || r > MAX_R || n < 2 || n > MAX_N || 2 * r > n) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid dimensions r=%d n=%d (need 1<=r<=%d, 2*r<=n<=%d)\n", r, n, MAX_R, MAX_N);
        return 1;
    }
    uint8_t H[MAX_R][MAX_N];
    memset(H, 0, sizeof(H));
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            uint64_t val = 0u;
            if (read_next_uint(&sr, 15u, &val) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(16) entry at (%d, %d)\n", i, j);
                return 1;
            }
            H[i][j] = (uint8_t)val;
        }
    }
    if (!ensure_clean_eof(&sr)) {
        fclose(fp);
        fprintf(stderr, "ERROR: trailing data or invalid framing in %s\n", path);
        return 1;
    }
    fclose(fp);

    if (!verify_f16_hso(H, r, n)) {
        fprintf(stderr, "ERROR: matrix is NOT Hermitian self-orthogonal over GF(16)\n");
        return 2;
    }
    if (!verify_f16_rank(H, r, n)) {
        fprintf(stderr, "ERROR: matrix does not have full GF(16) rank %d\n", r);
        return 3;
    }

    Vec4 bit_basis[MAX_R * 4];
    static const uint8_t basis_scalars[4] = {1u, 2u, 4u, 8u}; /* 1, a, a^2, a^3 */
    for (int i = 0; i < r; i++) {
        for (int b = 0; b < 4; b++) {
            Vec4 v = vec4_zero();
            uint8_t sc = basis_scalars[b];
            for (int j = 0; j < n; j++) {
                uint8_t e = f16_mul_tbl[sc][H[i][j]];
                for (int plane = 0; plane < 4; plane++) {
                    if ((e >> plane) & 1u) {
                        if (j < 64) {
                            v.lo[plane] |= UINT64_C(1) << (unsigned)j;
                        } else {
                            v.hi[plane] |= UINT64_C(1) << (unsigned)(j - 64);
                        }
                    }
                }
            }
            bit_basis[4 * i + b] = v;
        }
    }

    uint64_t t0 = monotonic_us();
    int top_bits = 4 * (r - 1);
    int split_bits = (top_bits >= 8) ? 8 : top_bits;
    int inner_bits = top_bits - split_bits;
    int n_jobs = 1 << split_bits;

    int actual_threads = nthreads;
    if (actual_threads > n_jobs + 1) {
        actual_threads = n_jobs + 1;
    }
    if (actual_threads < 1) {
        actual_threads = 1;
    }

    F16Worker workers[MAX_THREADS];
    for (int t = 0; t < actual_threads; t++) {
        workers[t].tid = t;
        workers[t].nthreads = actual_threads;
        workers[t].r = r;
        workers[t].n = n;
        workers[t].n_jobs = n_jobs;
        workers[t].split_bits = split_bits;
        workers[t].inner_bits = inner_bits;
        memcpy(workers[t].bit_basis, bit_basis, sizeof(bit_basis));
    }

    if (actual_threads == 1) {
        f16_worker_fn(&workers[0]);
    } else {
        pthread_t th[MAX_THREADS];
        int spawned = 0;
        int create_err = 0;
        for (int t = 0; t < actual_threads; t++) {
            int rc = pthread_create(&th[t], NULL, f16_worker_fn, &workers[t]);
            if (rc != 0) {
                create_err = rc;
                break;
            }
            spawned++;
        }
        if (create_err != 0) {
            for (int t = 0; t < spawned; t++) {
                (void)pthread_join(th[t], NULL);
            }
            fprintf(stderr, "ERROR: pthread_create failed (rc=%d: %s)\n", create_err, strerror(create_err));
            return 3;
        }
        for (int t = 0; t < spawned; t++) {
            int jrc = pthread_join(th[t], NULL);
            if (jrc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (rc=%d: %s)\n", jrc, strerror(jrc));
                return 3;
            }
        }
    }

    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));
    uint64_t items_total = 0u;
    for (int t = 0; t < actual_threads; t++) {
        items_total += workers[t].items_done;
        for (int w = 0; w <= n; w++) {
            proj_counts[w] += workers[t].counts[w];
        }
    }
    uint64_t expected_proj = 0u;
    uint64_t p16 = 1u;
    for (int L = 0; L < r; L++) {
        expected_proj += p16;
        p16 *= UINT64_C(16);
    }
    if (items_total != expected_proj) {
        fprintf(stderr, "ERROR: worker item mismatch %" PRIu64 " != %" PRIu64 "\n", items_total, expected_proj);
        return 3;
    }
    uint64_t sum_counts = 0u;
    for (int w = 0; w <= n; w++) {
        sum_counts += proj_counts[w];
    }
    if (sum_counts != expected_proj || proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: count conservation failed (sum=%" PRIu64 ", A0_proj=%" PRIu64 ")\n", sum_counts, proj_counts[0]);
        return 3;
    }

    uint64_t elapsed_us = monotonic_us() - t0;
    printf("{\"mode\":\"f16\",\"r\":%d,\"n\":%d,\"threads\":%d,\"projective_total\":%" PRIu64 ",\"total_stabilizers\":%" PRIu64 ",\"A\":[1",
           r, n, actual_threads, expected_proj, UINT64_C(1) + UINT64_C(15) * expected_proj);
    for (int w = 1; w <= n; w++) {
        printf(",%" PRIu64, proj_counts[w] * UINT64_C(15));
    }
    printf("],\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

/* ---------- GF(4)-additive symplectic mode (--gf4) ---------- */

static int verify_gf4_symplectic(uint8_t X[MAX_S4][MAX_N], uint8_t Z[MAX_S4][MAX_N], int s4, int n) {
    for (int i = 0; i < s4; i++) {
        for (int k = i + 1; k < s4; k++) {
            uint8_t s = 0u;
            for (int j = 0; j < n; j++) {
                s ^= f4_mul_tbl[X[i][j]][Z[k][j]] ^ f4_mul_tbl[Z[i][j]][X[k][j]];
            }
            if (s != 0u) {
                return 0;
            }
        }
    }
    return 1;
}

static int verify_gf4_rank(uint8_t X[MAX_S4][MAX_N], uint8_t Z[MAX_S4][MAX_N], int s4, int n) {
    uint8_t A[MAX_S4][2 * MAX_N];
    for (int i = 0; i < s4; i++) {
        memcpy(A[i], X[i], (size_t)n);
        memcpy(A[i] + n, Z[i], (size_t)n);
    }
    int cur = 0;
    int cols = 2 * n;
    for (int col = 0; col < cols && cur < s4; col++) {
        int piv = -1;
        for (int i = cur; i < s4; i++) {
            if (A[i][col] != 0u) {
                piv = i;
                break;
            }
        }
        if (piv < 0) {
            continue;
        }
        if (piv != cur) {
            for (int j = col; j < cols; j++) {
                uint8_t tmp = A[cur][j];
                A[cur][j] = A[piv][j];
                A[piv][j] = tmp;
            }
        }
        uint8_t inv = f4_inv_tbl[A[cur][col]];
        for (int j = col; j < cols; j++) {
            A[cur][j] = f4_mul_tbl[A[cur][j]][inv];
        }
        for (int i = cur + 1; i < s4; i++) {
            if (A[i][col] != 0u) {
                uint8_t f = A[i][col];
                for (int j = col; j < cols; j++) {
                    A[i][j] ^= f4_mul_tbl[f][A[cur][j]];
                }
            }
        }
        cur++;
    }
    return cur == s4;
}

typedef struct {
    int tid;
    int nthreads;
    int s4;
    int n;
    int n_jobs;
    int split_bits;
    int inner_bits;
    Vec4 bit_basis[MAX_S4 * 2]; /* bit_basis[2*i + b] = (w^b) * (X[i] | Z[i]) */
    uint64_t counts[MAX_N + 1];
    uint64_t items_done;
} GF4Worker;

static void *gf4_worker_fn(void *arg_void) {
    GF4Worker *w = (GF4Worker *)arg_void;
    memset(w->counts, 0, sizeof(w->counts));
    w->items_done = 0u;
    int s4 = w->s4;
    int total_jobs = w->n_jobs + 1;

    for (int job = w->tid; job < total_jobs; job += w->nthreads) {
        if (job == w->n_jobs) {
            for (int L = 0; L < s4 - 1; L++) {
                Vec4 acc = w->bit_basis[2 * L]; /* 1 * row L */
                uint32_t total = UINT32_C(1) << (unsigned)(2 * L);
                w->counts[vec4_weight(&acc)]++;
                for (uint32_t step = 1u; step < total; step++) {
                    unsigned bit = ctz32_nonzero(step);
                    vec4_xor_inplace(&acc, &w->bit_basis[bit]);
                    w->counts[vec4_weight(&acc)]++;
                }
                w->items_done += (uint64_t)total;
            }
        } else {
            Vec4 acc = w->bit_basis[2 * (s4 - 1)];
            for (int sb = 0; sb < w->split_bits; sb++) {
                if ((job >> sb) & 1) {
                    vec4_xor_inplace(&acc, &w->bit_basis[w->inner_bits + sb]);
                }
            }
            uint32_t total = UINT32_C(1) << (unsigned)w->inner_bits;
            w->counts[vec4_weight(&acc)]++;
            for (uint32_t step = 1u; step < total; step++) {
                unsigned bit = ctz32_nonzero(step);
                vec4_xor_inplace(&acc, &w->bit_basis[bit]);
                w->counts[vec4_weight(&acc)]++;
            }
            w->items_done += (uint64_t)total;
        }
    }
    return NULL;
}

static int run_gf4_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    StrictReader sr = {fp, 0};
    uint64_t s_u = 0u, n_u = 0u;
    if (read_next_uint(&sr, MAX_S4, &s_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid header (s4, n) in %s\n", path);
        return 1;
    }
    int s4 = (int)s_u;
    int n = (int)n_u;
    if (s4 < 1 || s4 > MAX_S4 || n < 1 || n > MAX_N || s4 > n) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid dimensions s4=%d n=%d (need 1<=s4<=%d, s4<=n<=%d)\n", s4, n, MAX_S4, MAX_N);
        return 1;
    }
    uint8_t X[MAX_S4][MAX_N], Z[MAX_S4][MAX_N];
    memset(X, 0, sizeof(X));
    memset(Z, 0, sizeof(Z));
    for (int i = 0; i < s4; i++) {
        for (int j = 0; j < n; j++) {
            uint64_t val = 0u;
            if (read_next_uint(&sr, 3u, &val) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(4) X entry at (%d, %d)\n", i, j);
                return 1;
            }
            X[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < n; j++) {
            uint64_t val = 0u;
            if (read_next_uint(&sr, 3u, &val) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(4) Z entry at (%d, %d)\n", i, j);
                return 1;
            }
            Z[i][j] = (uint8_t)val;
        }
    }
    if (!ensure_clean_eof(&sr)) {
        fclose(fp);
        fprintf(stderr, "ERROR: trailing data or invalid framing in %s\n", path);
        return 1;
    }
    fclose(fp);

    if (!verify_gf4_symplectic(X, Z, s4, n)) {
        fprintf(stderr, "ERROR: matrix is NOT symplectic isotropic over GF(4)\n");
        return 2;
    }
    if (!verify_gf4_rank(X, Z, s4, n)) {
        fprintf(stderr, "ERROR: matrix does not have full GF(4) rank %d\n", s4);
        return 3;
    }

    Vec4 bit_basis[MAX_S4 * 2];
    static const uint8_t basis_sc[2] = {1u, 2u}; /* 1, w */
    for (int i = 0; i < s4; i++) {
        for (int b = 0; b < 2; b++) {
            Vec4 v = vec4_zero();
            uint8_t sc = basis_sc[b];
            for (int j = 0; j < n; j++) {
                uint8_t xv = f4_mul_tbl[sc][X[i][j]];
                uint8_t zv = f4_mul_tbl[sc][Z[i][j]];
                uint8_t packed = (uint8_t)(xv | (uint8_t)(zv << 2u));
                for (int plane = 0; plane < 4; plane++) {
                    if ((packed >> plane) & 1u) {
                        if (j < 64) {
                            v.lo[plane] |= UINT64_C(1) << (unsigned)j;
                        } else {
                            v.hi[plane] |= UINT64_C(1) << (unsigned)(j - 64);
                        }
                    }
                }
            }
            bit_basis[2 * i + b] = v;
        }
    }

    uint64_t t0 = monotonic_us();
    int top_bits = 2 * (s4 - 1);
    int split_bits = (top_bits >= 6) ? 6 : top_bits;
    int inner_bits = top_bits - split_bits;
    int n_jobs = 1 << split_bits;

    int actual_threads = nthreads;
    if (actual_threads > n_jobs + 1) {
        actual_threads = n_jobs + 1;
    }
    if (actual_threads < 1) {
        actual_threads = 1;
    }

    GF4Worker workers[MAX_THREADS];
    for (int t = 0; t < actual_threads; t++) {
        workers[t].tid = t;
        workers[t].nthreads = actual_threads;
        workers[t].s4 = s4;
        workers[t].n = n;
        workers[t].n_jobs = n_jobs;
        workers[t].split_bits = split_bits;
        workers[t].inner_bits = inner_bits;
        memcpy(workers[t].bit_basis, bit_basis, sizeof(bit_basis));
    }

    if (actual_threads == 1) {
        gf4_worker_fn(&workers[0]);
    } else {
        pthread_t th[MAX_THREADS];
        int spawned = 0;
        int create_err = 0;
        for (int t = 0; t < actual_threads; t++) {
            int rc = pthread_create(&th[t], NULL, gf4_worker_fn, &workers[t]);
            if (rc != 0) {
                create_err = rc;
                break;
            }
            spawned++;
        }
        if (create_err != 0) {
            for (int t = 0; t < spawned; t++) {
                (void)pthread_join(th[t], NULL);
            }
            fprintf(stderr, "ERROR: pthread_create failed (rc=%d: %s)\n", create_err, strerror(create_err));
            return 3;
        }
        for (int t = 0; t < spawned; t++) {
            int jrc = pthread_join(th[t], NULL);
            if (jrc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (rc=%d: %s)\n", jrc, strerror(jrc));
                return 3;
            }
        }
    }

    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));
    uint64_t items_total = 0u;
    for (int t = 0; t < actual_threads; t++) {
        items_total += workers[t].items_done;
        for (int w = 0; w <= n; w++) {
            proj_counts[w] += workers[t].counts[w];
        }
    }
    uint64_t expected_proj = 0u;
    uint64_t p4 = 1u;
    for (int L = 0; L < s4; L++) {
        expected_proj += p4;
        p4 *= UINT64_C(4);
    }
    if (items_total != expected_proj) {
        fprintf(stderr, "ERROR: worker item mismatch %" PRIu64 " != %" PRIu64 "\n", items_total, expected_proj);
        return 3;
    }
    uint64_t sum_counts = 0u;
    for (int w = 0; w <= n; w++) {
        sum_counts += proj_counts[w];
    }
    if (sum_counts != expected_proj || proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: count conservation failed\n");
        return 3;
    }

    uint64_t elapsed_us = monotonic_us() - t0;
    printf("{\"mode\":\"gf4\",\"s4\":%d,\"n\":%d,\"threads\":%d,\"projective_total\":%" PRIu64 ",\"total_stabilizers\":%" PRIu64 ",\"A\":[1",
           s4, n, actual_threads, expected_proj, UINT64_C(1) + UINT64_C(3) * expected_proj);
    for (int w = 1; w <= n; w++) {
        printf(",%" PRIu64, proj_counts[w] * UINT64_C(3));
    }
    printf("],\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

int main(int argc, char **argv) {
    init_f16_tables();
    const char *path = NULL;
    int gf4_mode = 0;
    int nthreads = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf4") == 0) {
            gf4_mode = 1;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ERROR: --threads requires an integer argument\n");
                return 1;
            }
            uint64_t t_u = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_THREADS, &t_u)) {
                fprintf(stderr, "ERROR: invalid --threads value (must be 1..%d)\n", MAX_THREADS);
                return 1;
            }
            nthreads = (int)t_u;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ERROR: unknown flag %s\n", argv[i]);
            return 1;
        } else {
            if (path != NULL) {
                fprintf(stderr, "ERROR: unexpected extra positional argument %s\n", argv[i]);
                return 1;
            }
            path = argv[i];
        }
    }
    if (path == NULL) {
        fprintf(stderr, "Usage: %s [--gf4] [--threads T] <matrix_file>\n", argv[0]);
        return 1;
    }
    if (gf4_mode) {
        return run_gf4_mode(path, nthreads);
    }
    return run_f16_mode(path, nthreads);
}
