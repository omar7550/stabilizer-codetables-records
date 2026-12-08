/*
 * Exact Dual Weight Enumerator for Septenary (q=7, GF(49)) Stabilizer Codes — Phase 2 (Engine 1).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions.
 *
 * Modes:
 *   1) f49 (default): r x n Hermitian self-orthogonal matrix H over
 *      GF(49) = GF(7)[i]/(i^2 + 1), element u = a + 7*b (a, b in 0..6),
 *      conjugation conj(a + b*i) = a - b*i = u^7.
 *      Verifies H * (H^{(7)})^T == 0 and rank(H) == r over GF(49), enumerates all
 *      (49^r - 1)/48 projective nonzero vectors in rowspace(H) via 3-bit one's-complement
 *      bit-sliced GF(7) arithmetic across 1..4 POSIX threads, and outputs exact A_0..A_n
 *      with sum(A_w) == 49^r.
 *   2) gf7 (--gf7): s x 2n GF(7)-linear symplectic stabilizer matrix H = [X | Z]
 *      for verbatim verification of codetables.de GF(7) stabilizer matrices.
 *      Verifies H J H^T == 0 (mod 7) and rank(H) == s, enumerates all (7^s - 1)/6
 *      projective nonzero vectors, and outputs exact A_0..A_n with sum(A_w) == 7^s.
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
#define MAX_S 15
#define MAX_THREADS 4

/*
 * Bit-sliced GF(7)^n pair (x, z) using 3-bit one's-complement arithmetic (7 = 2^3 - 1).
 * For coordinates 0..63 we use lo; for 64..127 we use hi.
 * Both 000 (0) and 111 (7) represent 0 mod 7; nonzero iff (r0 ^ r1) | (r1 ^ r2).
 */
typedef struct {
    uint64_t x0, x1, x2;
    uint64_t z0, z1, z2;
} HalfVec;

typedef struct {
    HalfVec lo;
    HalfVec hi;
} FullVec;

static uint8_t f49_add_tbl[49][49];
static uint8_t f49_sub_tbl[49][49];
static uint8_t f49_mul_tbl[49][49];
static uint8_t f49_inv_tbl[49];
static uint8_t f49_conj_tbl[49];
static const uint8_t f7_inv_tbl[7] = {0u, 1u, 4u, 5u, 2u, 3u, 6u};

static void init_f49_tables(void) {
    for (unsigned u = 0u; u < 49u; u++) {
        unsigned a = u % 7u;
        unsigned b = u / 7u;
        f49_conj_tbl[u] = (uint8_t)(a + 7u * ((7u - b) % 7u));
        for (unsigned v = 0u; v < 49u; v++) {
            unsigned c = v % 7u;
            unsigned d = v / 7u;
            f49_add_tbl[u][v] = (uint8_t)(((a + c) % 7u) + 7u * ((b + d) % 7u));
            f49_sub_tbl[u][v] = (uint8_t)(((a + 7u - c) % 7u) + 7u * ((b + 7u - d) % 7u));
            unsigned re = (a * c + 7u * 7u - b * d) % 7u;
            unsigned im = (a * d + b * c) % 7u;
            f49_mul_tbl[u][v] = (uint8_t)(re + 7u * im);
        }
    }
    f49_inv_tbl[0] = 0u;
    for (unsigned u = 1u; u < 49u; u++) {
        uint8_t inv = 0u;
        for (unsigned v = 1u; v < 49u; v++) {
            if (f49_mul_tbl[u][v] == 1u) {
                inv = (uint8_t)v;
                break;
            }
        }
        if (inv == 0u) {
            fprintf(stderr, "FATAL: GF(49) inverse failed for %u\n", u);
            exit(3);
        }
        f49_inv_tbl[u] = inv;
    }
}

static inline int popcount64(uint64_t x) {
    x = x - ((x >> 1u) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2u) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (int)((x * UINT64_C(0x0101010101010101)) >> 56u);
}

static inline HalfVec half_zero(void) {
    HalfVec v = {0u, 0u, 0u, 0u, 0u, 0u};
    return v;
}

static inline FullVec full_zero(void) {
    FullVec v;
    v.lo = half_zero();
    v.hi = half_zero();
    return v;
}

static inline HalfVec half_add(HalfVec a, HalfVec b) {
    HalfVec c;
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
        c.x2 = s2 ^ (s1 & k0);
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
        c.z2 = s2 ^ (s1 & k0);
    }
    return c;
}

static inline FullVec full_add(FullVec a, FullVec b, bool wide) {
    FullVec c;
    c.lo = half_add(a.lo, b.lo);
    if (wide) {
        c.hi = half_add(a.hi, b.hi);
    } else {
        c.hi = half_zero();
    }
    return c;
}

static inline int half_add_weight(HalfVec a, HalfVec b) {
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
    return popcount64(nzx | nzz);
}

static inline int half_weight(HalfVec a) {
    uint64_t nzx = (a.x0 ^ a.x1) | (a.x1 ^ a.x2);
    uint64_t nzz = (a.z0 ^ a.z1) | (a.z1 ^ a.z2);
    return popcount64(nzx | nzz);
}

static inline int full_weight(FullVec a, bool wide) {
    int w = half_weight(a.lo);
    if (wide) w += half_weight(a.hi);
    return w;
}

static inline int full_add_weight(FullVec a, FullVec b, bool wide) {
    int w = half_add_weight(a.lo, b.lo);
    if (wide) w += half_add_weight(a.hi, b.hi);
    return w;
}

static void encode_row_f49(const uint8_t *row, int n, uint8_t scalar, FullVec *out) {
    *out = full_zero();
    for (int j = 0; j < n; j++) {
        uint8_t val = f49_mul_tbl[scalar][row[j]];
        uint8_t x = val % 7u;
        uint8_t z = val / 7u;
        if (j < 64) {
            uint64_t bit = UINT64_C(1) << (unsigned)j;
            if (x & 1u) out->lo.x0 |= bit;
            if (x & 2u) out->lo.x1 |= bit;
            if (x & 4u) out->lo.x2 |= bit;
            if (z & 1u) out->lo.z0 |= bit;
            if (z & 2u) out->lo.z1 |= bit;
            if (z & 4u) out->lo.z2 |= bit;
        } else {
            uint64_t bit = UINT64_C(1) << (unsigned)(j - 64);
            if (x & 1u) out->hi.x0 |= bit;
            if (x & 2u) out->hi.x1 |= bit;
            if (x & 4u) out->hi.x2 |= bit;
            if (z & 1u) out->hi.z0 |= bit;
            if (z & 2u) out->hi.z1 |= bit;
            if (z & 4u) out->hi.z2 |= bit;
        }
    }
}

static void encode_row_gf7(const uint8_t *rx, const uint8_t *rz, int n, uint8_t scalar, FullVec *out) {
    *out = full_zero();
    for (int j = 0; j < n; j++) {
        uint8_t x = (uint8_t)((rx[j] * scalar) % 7u);
        uint8_t z = (uint8_t)((rz[j] * scalar) % 7u);
        if (j < 64) {
            uint64_t bit = UINT64_C(1) << (unsigned)j;
            if (x & 1u) out->lo.x0 |= bit;
            if (x & 2u) out->lo.x1 |= bit;
            if (x & 4u) out->lo.x2 |= bit;
            if (z & 1u) out->lo.z0 |= bit;
            if (z & 2u) out->lo.z1 |= bit;
            if (z & 4u) out->lo.z2 |= bit;
        } else {
            uint64_t bit = UINT64_C(1) << (unsigned)(j - 64);
            if (x & 1u) out->hi.x0 |= bit;
            if (x & 2u) out->hi.x1 |= bit;
            if (x & 4u) out->hi.x2 |= bit;
            if (z & 1u) out->hi.z0 |= bit;
            if (z & 2u) out->hi.z1 |= bit;
            if (z & 4u) out->hi.z2 |= bit;
        }
    }
}

/* ---------- Strict ASCII whitespace-token parser (LF/space/tab only) ---------- */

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

/* ---------- Exact rank checks ---------- */

static int rank_f49(int r, int n, uint8_t H[MAX_R][MAX_N]) {
    uint8_t M[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) memcpy(M[i], H[i], (size_t)n);
    int row = 0;
    for (int col = 0; col < n && row < r; col++) {
        int piv = -1;
        for (int i = row; i < r; i++) {
            if (M[i][col] != 0u) { piv = i; break; }
        }
        if (piv < 0) continue;
        if (piv != row) {
            for (int j = col; j < n; j++) {
                uint8_t tmp = M[row][j];
                M[row][j] = M[piv][j];
                M[piv][j] = tmp;
            }
        }
        uint8_t inv = f49_inv_tbl[M[row][col]];
        for (int j = col; j < n; j++) M[row][j] = f49_mul_tbl[M[row][j]][inv];
        for (int i = row + 1; i < r; i++) {
            uint8_t f = M[i][col];
            if (!f) continue;
            for (int j = col; j < n; j++) {
                M[i][j] = f49_sub_tbl[M[i][j]][f49_mul_tbl[f][M[row][j]]];
            }
        }
        row++;
    }
    return row;
}

static int rank_gf7(int s, int cols, uint8_t M_in[MAX_S][2 * MAX_N]) {
    uint8_t M[MAX_S][2 * MAX_N];
    for (int i = 0; i < s; i++) memcpy(M[i], M_in[i], (size_t)cols);
    int row = 0;
    for (int col = 0; col < cols && row < s; col++) {
        int piv = -1;
        for (int i = row; i < s; i++) {
            if (M[i][col] != 0u) { piv = i; break; }
        }
        if (piv < 0) continue;
        if (piv != row) {
            for (int j = col; j < cols; j++) {
                uint8_t tmp = M[row][j];
                M[row][j] = M[piv][j];
                M[piv][j] = tmp;
            }
        }
        uint8_t inv = f7_inv_tbl[M[row][col]];
        for (int j = col; j < cols; j++) M[row][j] = (uint8_t)((M[row][j] * inv) % 7u);
        for (int i = row + 1; i < s; i++) {
            uint8_t f = M[i][col];
            if (!f) continue;
            for (int j = col; j < cols; j++) {
                unsigned sub = (unsigned)M[i][j] + 7u - (unsigned)((f * M[row][j]) % 7u);
                M[i][j] = (uint8_t)(sub % 7u);
            }
        }
        row++;
    }
    return row;
}

/* ---------- GF(49) projective enumerator ---------- */

typedef struct {
    int n;
    int r;
    int lead;
    int tid;
    int nthreads;
    const FullVec (*scaled)[49];
    uint64_t counts[MAX_N + 1];
    uint64_t visited;
} F49WorkerArg;

static void *f49_worker_fn(void *arg_void) {
    F49WorkerArg *arg = (F49WorkerArg *)arg_void;
    const int n = arg->n;
    const int r = arg->r;
    const int lead = arg->lead;
    const int rem = r - 1 - lead;
    const bool wide = (n > 64);
    memset(arg->counts, 0, sizeof(arg->counts));
    arg->visited = 0u;

    if (rem == 0) {
        if (arg->tid == 0) {
            int w = full_weight(arg->scaled[lead][1], wide);
            arg->counts[w] += 1u;
            arg->visited = 1u;
        }
        return NULL;
    }

    if (rem == 1) {
        if (arg->tid == 0) {
            const FullVec base = arg->scaled[lead][1];
            const FullVec *last = arg->scaled[r - 1];
            for (int c = 0; c < 49; c++) {
                int w = full_add_weight(base, last[c], wide);
                arg->counts[w] += 1u;
            }
            arg->visited = 49u;
        }
        return NULL;
    }

    const FullVec *last = arg->scaled[r - 1];
    int mid_count = rem - 2;
    uint64_t mid_total = 1u;
    for (int j = 0; j < mid_count; j++) mid_total *= UINT64_C(49);

    for (int c1 = arg->tid; c1 < 49; c1 += arg->nthreads) {
        FullVec base1 = full_add(arg->scaled[lead][1], arg->scaled[lead + 1][c1], wide);
        for (uint64_t m = 0u; m < mid_total; m++) {
            FullVec cur = base1;
            uint64_t tmp = m;
            for (int j = 0; j < mid_count; j++) {
                int cj = (int)(tmp % UINT64_C(49));
                tmp /= UINT64_C(49);
                if (cj) {
                    cur = full_add(cur, arg->scaled[lead + 2 + j][cj], wide);
                }
            }
            if (!wide) {
                HalfVec cur_lo = cur.lo;
                for (int cl = 0; cl < 49; cl++) {
                    arg->counts[half_add_weight(cur_lo, last[cl].lo)] += 1u;
                }
            } else {
                for (int cl = 0; cl < 49; cl++) {
                    arg->counts[full_add_weight(cur, last[cl], true)] += 1u;
                }
            }
            arg->visited += UINT64_C(49);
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

static int run_f49_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int r = 0, n = 0;
    int rc_r = read_int_token_strict(fp, 1, MAX_R, &r);
    int rc_n = (rc_r == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_r;
    if (rc_r != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid header (or CR/NUL byte) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (2 * r > n) {
        fprintf(stderr, "ERROR: capacity bound violated: 2*r=%d > n=%d\n", 2 * r, n);
        fclose(fp);
        return 2;
    }
    uint8_t H[MAX_R][MAX_N];
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 48, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(49) entry (or CR/NUL) at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            H[i][j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    /* Verify exact Hermitian self-orthogonality H * (H^{(7)})^T == 0 */
    for (int a = 0; a < r; a++) {
        for (int b = a; b < r; b++) {
            uint8_t acc = 0u;
            for (int j = 0; j < n; j++) {
                acc = f49_add_tbl[acc][f49_mul_tbl[H[a][j]][f49_conj_tbl[H[b][j]]]];
            }
            if (acc != 0u) {
                fprintf(stderr, "ERROR: H is NOT Hermitian self-orthogonal at (%d,%d): %u\n", a, b, (unsigned)acc);
                return 2;
            }
        }
    }

    int rk = rank_f49(r, n, H);
    if (rk != r) {
        fprintf(stderr, "ERROR: H is rank-deficient over GF(49): rank=%d < r=%d\n", rk, r);
        return 3;
    }

    FullVec scaled[MAX_R][49];
    for (int i = 0; i < r; i++) {
        for (int c = 0; c < 49; c++) {
            encode_row_f49(H[i], n, (uint8_t)c, &scaled[i][c]);
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));
    uint64_t total_visited = 0u;

    for (int lead = 0; lead < r; lead++) {
        int rem = r - 1 - lead;
        int nt = (rem >= 2) ? nthreads : 1;
        pthread_t threads[MAX_THREADS];
        F49WorkerArg args[MAX_THREADS];
        int started = 0;
        for (int t = 0; t < nt; t++) {
            args[t].n = n;
            args[t].r = r;
            args[t].lead = lead;
            args[t].tid = t;
            args[t].nthreads = nt;
            args[t].scaled = (const FullVec (*)[49])scaled;
            int rc = pthread_create(&threads[t], NULL, f49_worker_fn, &args[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
                for (int j = 0; j < started; j++) {
                    if (pthread_join(threads[j], NULL) != 0) {
                        fflush(stderr);
                        return 3;
                    }
                }
                return 3;
            }
            started++;
        }
        for (int t = 0; t < nt; t++) {
            int rc = pthread_join(threads[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
                return 3;
            }
            total_visited += args[t].visited;
            for (int w = 0; w <= n; w++) {
                proj_counts[w] += args[t].counts[w];
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    uint64_t expected_total = 1u;
    for (int i = 0; i < r; i++) expected_total *= UINT64_C(49);
    if (proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: nonzero codeword has weight 0 (rank deficiency)\n");
        return 3;
    }
    uint64_t total_stab = 1u + UINT64_C(48) * total_visited;
    if (total_stab != expected_total) {
        fprintf(stderr, "ERROR: total stabilizer mismatch %" PRIu64 " != %" PRIu64 "\n", total_stab, expected_total);
        return 3;
    }

    printf("{\"mode\":\"f49\",\"r\":%d,\"n\":%d,\"threads\":%d,\"total_stabilizers\":%" PRIu64 ",\"A\":[1",
           r, n, nthreads, total_stab);
    for (int w = 1; w <= n; w++) {
        printf(",%" PRIu64, proj_counts[w] * UINT64_C(48));
    }
    printf("],\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

/* ---------- GF(7) symplectic projective enumerator ---------- */

typedef struct {
    int n;
    int s;
    int lead;
    int tid;
    int nthreads;
    const FullVec (*scaled)[7];
    uint64_t counts[MAX_N + 1];
    uint64_t visited;
} GF7WorkerArg;

static void *gf7_worker_fn(void *arg_void) {
    GF7WorkerArg *arg = (GF7WorkerArg *)arg_void;
    const int n = arg->n;
    const int s = arg->s;
    const int lead = arg->lead;
    const int rem = s - 1 - lead;
    const bool wide = (n > 64);
    memset(arg->counts, 0, sizeof(arg->counts));
    arg->visited = 0u;

    if (rem == 0) {
        if (arg->tid == 0) {
            int w = full_weight(arg->scaled[lead][1], wide);
            arg->counts[w] += 1u;
            arg->visited = 1u;
        }
        return NULL;
    }
    if (rem == 1) {
        if (arg->tid == 0) {
            const FullVec base = arg->scaled[lead][1];
            const FullVec *last = arg->scaled[s - 1];
            for (int c = 0; c < 7; c++) {
                arg->counts[full_add_weight(base, last[c], wide)] += 1u;
            }
            arg->visited = 7u;
        }
        return NULL;
    }

    const FullVec *last = arg->scaled[s - 1];
    int mid_count = rem - 2;
    uint64_t mid_total = 1u;
    for (int j = 0; j < mid_count; j++) mid_total *= UINT64_C(7);

    for (int c1 = arg->tid; c1 < 7; c1 += arg->nthreads) {
        FullVec base1 = full_add(arg->scaled[lead][1], arg->scaled[lead + 1][c1], wide);
        for (uint64_t m = 0u; m < mid_total; m++) {
            FullVec cur = base1;
            uint64_t tmp = m;
            for (int j = 0; j < mid_count; j++) {
                int cj = (int)(tmp % UINT64_C(7));
                tmp /= UINT64_C(7);
                if (cj) {
                    cur = full_add(cur, arg->scaled[lead + 2 + j][cj], wide);
                }
            }
            if (!wide) {
                HalfVec cur_lo = cur.lo;
                for (int cl = 0; cl < 7; cl++) {
                    arg->counts[half_add_weight(cur_lo, last[cl].lo)] += 1u;
                }
            } else {
                for (int cl = 0; cl < 7; cl++) {
                    arg->counts[full_add_weight(cur, last[cl], true)] += 1u;
                }
            }
            arg->visited += UINT64_C(7);
        }
    }
    return NULL;
}

static int run_gf7_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s\n", path);
        return 1;
    }
    int s = 0, n = 0;
    int rc_s = read_int_token_strict(fp, 1, MAX_S, &s);
    int rc_n = (rc_s == 0) ? read_int_token_strict(fp, 1, MAX_N, &n) : rc_s;
    if (rc_s != 0 || rc_n != 0) {
        fprintf(stderr, "ERROR: invalid GF(7) header (or CR/NUL byte) in %s\n", path);
        fclose(fp);
        return 1;
    }
    if (s > n) {
        fprintf(stderr, "ERROR: capacity bound violated: s=%d > n=%d\n", s, n);
        fclose(fp);
        return 2;
    }
    uint8_t X[MAX_S][MAX_N];
    uint8_t Z[MAX_S][MAX_N];
    uint8_t M[MAX_S][2 * MAX_N];
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 6, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(7) X entry at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            X[i][j] = (uint8_t)val;
            M[i][j] = (uint8_t)val;
        }
        for (int j = 0; j < n; j++) {
            int val = -1;
            if (read_int_token_strict(fp, 0, 6, &val) != 0) {
                fprintf(stderr, "ERROR: invalid GF(7) Z entry at (%d,%d)\n", i, j);
                fclose(fp);
                return 1;
            }
            Z[i][j] = (uint8_t)val;
            M[i][n + j] = (uint8_t)val;
        }
    }
    if (check_eof_strict(fp) != 0) {
        fprintf(stderr, "ERROR: unexpected trailing tokens or CR/NUL in %s\n", path);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    /* Symplectic commutation check H J H^T == 0 (mod 7) */
    for (int a = 0; a < s; a++) {
        for (int b = a + 1; b < s; b++) {
            unsigned acc = 0u;
            for (int j = 0; j < n; j++) {
                acc += (unsigned)X[a][j] * (unsigned)Z[b][j] + 7u * 7u - (unsigned)Z[a][j] * (unsigned)X[b][j];
            }
            if (acc % 7u != 0u) {
                fprintf(stderr, "ERROR: GF(7) stabilizer rows (%d,%d) do not commute\n", a, b);
                return 2;
            }
        }
    }

    int rk = rank_gf7(s, 2 * n, M);
    if (rk != s) {
        fprintf(stderr, "ERROR: GF(7) stabilizer matrix rank-deficient: rank=%d < s=%d\n", rk, s);
        return 3;
    }

    FullVec scaled[MAX_S][7];
    for (int i = 0; i < s; i++) {
        for (int c = 0; c < 7; c++) {
            encode_row_gf7(X[i], Z[i], n, (uint8_t)c, &scaled[i][c]);
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint64_t proj_counts[MAX_N + 1];
    memset(proj_counts, 0, sizeof(proj_counts));
    uint64_t total_visited = 0u;

    for (int lead = 0; lead < s; lead++) {
        int rem = s - 1 - lead;
        int nt = (rem >= 2) ? nthreads : 1;
        pthread_t threads[MAX_THREADS];
        GF7WorkerArg args[MAX_THREADS];
        int started = 0;
        for (int t = 0; t < nt; t++) {
            args[t].n = n;
            args[t].s = s;
            args[t].lead = lead;
            args[t].tid = t;
            args[t].nthreads = nt;
            args[t].scaled = (const FullVec (*)[7])scaled;
            int rc = pthread_create(&threads[t], NULL, gf7_worker_fn, &args[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (%d)\n", rc);
                for (int j = 0; j < started; j++) {
                    if (pthread_join(threads[j], NULL) != 0) {
                        fflush(stderr);
                        return 3;
                    }
                }
                return 3;
            }
            started++;
        }
        for (int t = 0; t < nt; t++) {
            int rc = pthread_join(threads[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (%d)\n", rc);
                return 3;
            }
            total_visited += args[t].visited;
            for (int w = 0; w <= n; w++) {
                proj_counts[w] += args[t].counts[w];
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t elapsed_us = elapsed_us_since(t0, t1);

    uint64_t expected_total = 1u;
    for (int i = 0; i < s; i++) expected_total *= UINT64_C(7);
    if (proj_counts[0] != 0u) {
        fprintf(stderr, "ERROR: nonzero GF(7) stabilizer has weight 0\n");
        return 3;
    }
    uint64_t total_stab = 1u + UINT64_C(6) * total_visited;
    if (total_stab != expected_total) {
        fprintf(stderr, "ERROR: GF(7) stabilizer total mismatch %" PRIu64 " != %" PRIu64 "\n", total_stab, expected_total);
        return 3;
    }

    printf("{\"mode\":\"gf7\",\"s\":%d,\"n\":%d,\"threads\":%d,\"total_stabilizers\":%" PRIu64 ",\"A\":[1",
           s, n, nthreads, total_stab);
    for (int w = 1; w <= n; w++) {
        printf(",%" PRIu64, proj_counts[w] * UINT64_C(6));
    }
    printf("],\"elapsed_us\":%" PRIu64 "}\n", elapsed_us);
    return finish_stdout();
}

int main(int argc, char **argv) {
    init_f49_tables();
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <matrix_file> [--gf7] [--threads 1..4]\n", argv[0]);
        return 1;
    }
    const char *path = argv[1];
    bool gf7_mode = false;
    int nthreads = 1;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--gf7") == 0) {
            gf7_mode = true;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc || parse_int_strict(argv[i + 1], 1, MAX_THREADS, &nthreads) != 0) {
                fprintf(stderr, "ERROR: invalid --threads value\n");
                return 1;
            }
            i++;
        } else {
            fprintf(stderr, "ERROR: unknown argument %s\n", argv[i]);
            return 1;
        }
    }
    if (gf7_mode) {
        return run_gf7_mode(path, nthreads);
    }
    return run_f49_mode(path, nthreads);
}
