/*
 * Engine 1: Exact 256-Bit Binary (q=2, GF(2)-additive & GF(4)-linear) Stabilizer Weight Enumerator
 * for codetables.de Phase 10 (d = 6..8, r4 = 10..14, n = 50..256).
 *
 * Strict ISO C11 (-std=c11 -pedantic-errors -O3 -Wall -Wextra -Werror -DNDEBUG
 * -fsanitize=undefined -fno-sanitize-recover=all -pthread). Zero floats, zero GNU extensions,
 * zero __int128.
 *
 * Modes:
 *   1) --gf2 (default): s x 2n binary symplectic stabilizer matrix H = [X | Z]
 *      (1 <= n <= 256, 1 <= s <= 28, s <= n; entries in {0, 1}).
 *      Independently verifies X Z^T + Z X^T == 0 (mod 2) and rank_{GF(2)}(H) == s,
 *      exhaustively enumerates all 2^s stabilizer elements via 256-bit 1-bit Gray-code
 *      XOR traversal across 1..4 POSIX threads with 100% worker-completion accounting,
 *      verifies items_done == 2^s, sum(A_w) == 2^s, and A[0] == 1, and outputs exact A[0..n].
 *   2) --gf4: r x n GF(4)-linear Hermitian self-orthogonal matrix H
 *      (1 <= n <= 256, 1 <= r <= 14, 2*r <= n; GF(4) = {0, 1, 2=w, 3=w^2}, conj(u) = u^2).
 *      Independently verifies H * (H^{(2)})^T == 0 over GF(4) and rank_{GF(4)}(H) == r,
 *      exhaustively enumerates all (4^r - 1)/3 projective nonzero vectors via 256-bit
 *      1-bit Gray-code XOR traversal across 1..4 POSIX threads with 100% worker-completion
 *      accounting, scales nonzero counts by 3, verifies proj_items == (4^r - 1)/3,
 *      sum(A_w) == 4^r, and A[0] == 1, and outputs exact A[0..n].
 *
 * Input framing: ASCII whitespace-token grammar using space (' '), tab ('\t'), and LF ('\n').
 * CR, CRLF, NUL, non-decimal/overflowing tokens, stream read errors, and trailing tokens are rejected.
 *
 * Exit codes:
 *   0: success
 *   1: CLI, I/O, stdout write, syntax, CR/CRLF, NUL, or trailing-token error
 *   2: non-commuting / non-Hermitian matrix or capacity bound violation
 *   3: rank deficiency, allocation failure, worker-completion failure, or pthread failure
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

#define MAX_N 256
#define MAX_S 28
#define MAX_R 14
#define MAX_THREADS 4

static const uint8_t f4_mul_tbl[4][4] = {
    {0u, 0u, 0u, 0u},
    {0u, 1u, 2u, 3u},
    {0u, 2u, 3u, 1u},
    {0u, 3u, 1u, 2u}
};
static const uint8_t f4_inv_tbl[4] = {0u, 1u, 3u, 2u};
static const uint8_t f4_conj_tbl[4] = {0u, 1u, 3u, 2u};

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
            return 0;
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

/* ---------- 256-bit 2-bitplane vector ---------- */

typedef struct {
    uint64_t x[4];
    uint64_t z[4];
} Vec256;

static inline void vec256_xor_inplace(Vec256 *dst, const Vec256 *src, int words) {
    dst->x[0] ^= src->x[0];
    dst->z[0] ^= src->z[0];
    if (words > 1) {
        dst->x[1] ^= src->x[1];
        dst->z[1] ^= src->z[1];
    }
    if (words > 2) {
        dst->x[2] ^= src->x[2];
        dst->z[2] ^= src->z[2];
    }
    if (words > 3) {
        dst->x[3] ^= src->x[3];
        dst->z[3] ^= src->z[3];
    }
}

static inline int vec256_weight(const Vec256 *v, int words) {
    int w = popcount64(v->x[0] | v->z[0]);
    if (words > 1) {
        w += popcount64(v->x[1] | v->z[1]);
    }
    if (words > 2) {
        w += popcount64(v->x[2] | v->z[2]);
    }
    if (words > 3) {
        w += popcount64(v->x[3] | v->z[3]);
    }
    return w;
}

/* ---------- GF(2)-additive symplectic mode ---------- */

static int verify_gf2_symplectic(const Vec256 *rows, int s, int words) {
    for (int i = 0; i < s; i++) {
        for (int k = i + 1; k < s; k++) {
            int par = 0;
            for (int w = 0; w < words; w++) {
                uint64_t ov = (rows[i].x[w] & rows[k].z[w]) ^ (rows[i].z[w] & rows[k].x[w]);
                par ^= popcount64(ov);
            }
            if ((par & 1) != 0) {
                return 0;
            }
        }
    }
    return 1;
}

static inline int gf2_col_bit(const Vec256 *row, int n, int col) {
    if (col < n) {
        return (int)((row->x[col >> 6] >> (unsigned)(col & 63)) & UINT64_C(1));
    }
    int q = col - n;
    return (int)((row->z[q >> 6] >> (unsigned)(q & 63)) & UINT64_C(1));
}

static int verify_gf2_rank(const Vec256 *rows, int s, int n, int words) {
    Vec256 mat[MAX_S];
    memcpy(mat, rows, (size_t)s * sizeof(Vec256));
    int cur = 0;
    for (int col = 0; col < 2 * n && cur < s; col++) {
        int piv = -1;
        for (int i = cur; i < s; i++) {
            if (gf2_col_bit(&mat[i], n, col)) {
                piv = i;
                break;
            }
        }
        if (piv < 0) {
            continue;
        }
        if (piv != cur) {
            Vec256 tmp = mat[cur];
            mat[cur] = mat[piv];
            mat[piv] = tmp;
        }
        for (int i = cur + 1; i < s; i++) {
            if (gf2_col_bit(&mat[i], n, col)) {
                vec256_xor_inplace(&mat[i], &mat[cur], words);
            }
        }
        cur++;
    }
    return cur == s;
}

typedef struct {
    int tid;
    int s;
    int n;
    int words;
    int inner_bits;
    uint32_t pref_start;
    uint32_t pref_end;
    Vec256 basis[MAX_S];
    uint64_t counts[MAX_N + 1];
    uint64_t items_done;
    int completed;
} GF2Worker;

static void *gf2_worker_fn(void *arg) {
    GF2Worker *w = (GF2Worker *)arg;
    memset(w->counts, 0, sizeof(w->counts));
    w->items_done = 0u;
    w->completed = 0;
    const int inner = w->inner_bits;
    const int s = w->s;
    const int words = w->words;
    const uint32_t inner_cnt = UINT32_C(1) << (unsigned)inner;

    for (uint32_t pref = w->pref_start; pref < w->pref_end; pref++) {
        Vec256 acc;
        memset(&acc, 0, sizeof(acc));
        for (int b = inner; b < s; b++) {
            if ((pref >> (unsigned)(b - inner)) & UINT32_C(1)) {
                vec256_xor_inplace(&acc, &w->basis[b], words);
            }
        }
        w->counts[vec256_weight(&acc, words)]++;
        for (uint32_t step = 1u; step < inner_cnt; step++) {
            unsigned bit = ctz32_nonzero(step);
            vec256_xor_inplace(&acc, &w->basis[bit], words);
            w->counts[vec256_weight(&acc, words)]++;
        }
        w->items_done += (uint64_t)inner_cnt;
    }
    w->completed = 1;
    return NULL;
}

static int run_gf2_mode(const char *path, int nthreads) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    StrictReader sr = {fp, 0};
    uint64_t s_u = 0u, n_u = 0u;
    if (read_next_uint(&sr, MAX_S, &s_u) != 1 || read_next_uint(&sr, MAX_N, &n_u) != 1) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid header (s, n) in %s\n", path);
        return 1;
    }
    int s = (int)s_u;
    int n = (int)n_u;
    if (s < 1 || s > MAX_S || n < 1 || n > MAX_N || s > n) {
        fclose(fp);
        fprintf(stderr, "ERROR: invalid dimensions s=%d n=%d\n", s, n);
        return 1;
    }

    Vec256 rows[MAX_S];
    memset(rows, 0, sizeof(rows));
    for (int i = 0; i < s; i++) {
        for (int j = 0; j < n; j++) {
            uint64_t v = 0u;
            if (read_next_uint(&sr, 1u, &v) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid X entry at (%d, %d)\n", i, j);
                return 1;
            }
            if (v) {
                rows[i].x[j >> 6] |= (UINT64_C(1) << (unsigned)(j & 63));
            }
        }
        for (int j = 0; j < n; j++) {
            uint64_t v = 0u;
            if (read_next_uint(&sr, 1u, &v) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid Z entry at (%d, %d)\n", i, j);
                return 1;
            }
            if (v) {
                rows[i].z[j >> 6] |= (UINT64_C(1) << (unsigned)(j & 63));
            }
        }
    }
    if (!ensure_clean_eof(&sr)) {
        fclose(fp);
        fprintf(stderr, "ERROR: trailing data or read error in %s\n", path);
        return 1;
    }
    fclose(fp);

    int words = (n + 63) / 64;
    if (!verify_gf2_symplectic(rows, s, words)) {
        fprintf(stderr, "ERROR: matrix fails GF(2) symplectic commutation\n");
        return 2;
    }
    if (!verify_gf2_rank(rows, s, n, words)) {
        fprintf(stderr, "ERROR: matrix is rank-deficient over GF(2)\n");
        return 3;
    }

    uint64_t t0 = monotonic_us();

    int pref_bits = 0;
    if (nthreads > 1 && s >= 2) {
        while (pref_bits < s && (UINT32_C(1) << (unsigned)pref_bits) < (uint32_t)nthreads) {
            pref_bits++;
        }
        if (pref_bits + 2 <= s) {
            pref_bits += 2;
        }
    }
    int inner_bits = s - pref_bits;
    uint32_t total_prefs = UINT32_C(1) << (unsigned)pref_bits;
    int actual_threads = nthreads;
    if ((uint32_t)actual_threads > total_prefs) {
        actual_threads = (int)total_prefs;
    }

    GF2Worker workers[MAX_THREADS];
    pthread_t tids[MAX_THREADS];
    for (int t = 0; t < actual_threads; t++) {
        memset(&workers[t], 0, sizeof(workers[t]));
        workers[t].tid = t;
        workers[t].s = s;
        workers[t].n = n;
        workers[t].words = words;
        workers[t].inner_bits = inner_bits;
        workers[t].pref_start = (total_prefs * (uint32_t)t) / (uint32_t)actual_threads;
        workers[t].pref_end = (total_prefs * (uint32_t)(t + 1)) / (uint32_t)actual_threads;
        memcpy(workers[t].basis, rows, (size_t)s * sizeof(Vec256));
    }

    if (actual_threads == 1) {
        gf2_worker_fn(&workers[0]);
    } else {
        int spawned = 0;
        for (int t = 0; t < actual_threads; t++) {
            int rc = pthread_create(&tids[t], NULL, gf2_worker_fn, &workers[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (thread %d, rc=%d)\n", t, rc);
                int join_err = 0;
                for (int j = 0; j < spawned; j++) {
                    if (pthread_join(tids[j], NULL) != 0) {
                        join_err = 1;
                    }
                }
                if (join_err) {
                    _Exit(3);
                }
                return 3;
            }
            spawned++;
        }
        int join_err = 0;
        for (int t = 0; t < spawned; t++) {
            int rc = pthread_join(tids[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (thread %d, rc=%d)\n", t, rc);
                join_err = 1;
            }
        }
        if (join_err) {
            _Exit(3);
        }
    }

    uint64_t A[MAX_N + 1];
    memset(A, 0, sizeof(A));
    uint64_t total = 0u;
    uint64_t items_done = 0u;
    for (int t = 0; t < actual_threads; t++) {
        if (!workers[t].completed) {
            fprintf(stderr, "ERROR: worker %d did not complete\n", t);
            return 3;
        }
        items_done += workers[t].items_done;
        for (int w = 0; w <= n; w++) {
            A[w] += workers[t].counts[w];
            total += workers[t].counts[w];
        }
    }
    uint64_t expected = UINT64_C(1) << (unsigned)s;
    if (items_done != expected || total != expected || A[0] != UINT64_C(1)) {
        fprintf(stderr,
                "ERROR: weight enumerator invariant failed: items=%" PRIu64 " total=%" PRIu64
                " expected=%" PRIu64 " A[0]=%" PRIu64 "\n",
                items_done, total, expected, A[0]);
        return 3;
    }

    int min_stab_wt = 0;
    for (int w = 1; w <= n; w++) {
        if (A[w] > 0u) {
            min_stab_wt = w;
            break;
        }
    }
    uint64_t elapsed_us = monotonic_us() - t0;

    printf("{\"mode\":\"gf2\",\"n\":%d,\"s\":%d,\"k\":%d,\"total\":%" PRIu64
           ",\"min_stab_wt\":%d,\"elapsed_us\":%" PRIu64 ",\"A\":[",
           n, s, n - s, total, min_stab_wt, elapsed_us);
    for (int w = 0; w <= n; w++) {
        printf("%s%" PRIu64, (w ? "," : ""), A[w]);
    }
    printf("]}\n");
    return finish_stdout();
}

/* ---------- GF(4)-linear Hermitian mode ---------- */

static int verify_gf4_hso(uint8_t H[MAX_R][MAX_N], int r, int n) {
    for (int i = 0; i < r; i++) {
        for (int k = i; k < r; k++) {
            uint8_t s = 0u;
            for (int j = 0; j < n; j++) {
                s ^= f4_mul_tbl[H[i][j]][f4_conj_tbl[H[k][j]]];
            }
            if (s != 0u) {
                return 0;
            }
        }
    }
    return 1;
}

static int verify_gf4_rank(uint8_t H[MAX_R][MAX_N], int r, int n) {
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
        uint8_t inv = f4_inv_tbl[A[cur][col]];
        for (int j = col; j < n; j++) {
            A[cur][j] = f4_mul_tbl[A[cur][j]][inv];
        }
        for (int i = cur + 1; i < r; i++) {
            if (A[i][col] != 0u) {
                uint8_t f = A[i][col];
                for (int j = col; j < n; j++) {
                    A[i][j] ^= f4_mul_tbl[f][A[cur][j]];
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
    int words;
    int n_jobs;
    int split_bits;
    int inner_bits;
    Vec256 bit_basis[MAX_R * 2];
    uint64_t counts[MAX_N + 1];
    uint64_t items_done;
    int completed;
} GF4Worker;

static void *gf4_worker_fn(void *arg) {
    GF4Worker *w = (GF4Worker *)arg;
    memset(w->counts, 0, sizeof(w->counts));
    w->items_done = 0u;
    w->completed = 0;
    const int r = w->r;
    const int words = w->words;
    const int total_jobs = w->n_jobs + 1;

    for (int job = w->tid; job < total_jobs; job += w->nthreads) {
        if (job == w->n_jobs) {
            for (int L = 0; L < r - 1; L++) {
                Vec256 acc = w->bit_basis[2 * L];
                uint32_t total = UINT32_C(1) << (unsigned)(2 * L);
                w->counts[vec256_weight(&acc, words)]++;
                for (uint32_t step = 1u; step < total; step++) {
                    unsigned bit = ctz32_nonzero(step);
                    vec256_xor_inplace(&acc, &w->bit_basis[bit], words);
                    w->counts[vec256_weight(&acc, words)]++;
                }
                w->items_done += (uint64_t)total;
            }
        } else {
            Vec256 acc = w->bit_basis[2 * (r - 1)];
            for (int sb = 0; sb < w->split_bits; sb++) {
                if ((job >> sb) & 1) {
                    vec256_xor_inplace(&acc, &w->bit_basis[w->inner_bits + sb], words);
                }
            }
            uint32_t total = UINT32_C(1) << (unsigned)w->inner_bits;
            w->counts[vec256_weight(&acc, words)]++;
            for (uint32_t step = 1u; step < total; step++) {
                unsigned bit = ctz32_nonzero(step);
                vec256_xor_inplace(&acc, &w->bit_basis[bit], words);
                w->counts[vec256_weight(&acc, words)]++;
            }
            w->items_done += (uint64_t)total;
        }
    }
    w->completed = 1;
    return NULL;
}

static int run_gf4_mode(const char *path, int nthreads) {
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
        fprintf(stderr, "ERROR: invalid GF(4) dimensions r=%d n=%d\n", r, n);
        return 1;
    }

    uint8_t H[MAX_R][MAX_N];
    memset(H, 0, sizeof(H));
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            uint64_t v = 0u;
            if (read_next_uint(&sr, 3u, &v) != 1) {
                fclose(fp);
                fprintf(stderr, "ERROR: invalid GF(4) entry at (%d, %d)\n", i, j);
                return 1;
            }
            H[i][j] = (uint8_t)v;
        }
    }
    if (!ensure_clean_eof(&sr)) {
        fclose(fp);
        fprintf(stderr, "ERROR: trailing data or read error in %s\n", path);
        return 1;
    }
    fclose(fp);

    if (!verify_gf4_hso(H, r, n)) {
        fprintf(stderr, "ERROR: matrix fails GF(4) Hermitian self-orthogonality\n");
        return 2;
    }
    if (!verify_gf4_rank(H, r, n)) {
        fprintf(stderr, "ERROR: matrix is rank-deficient over GF(4)\n");
        return 3;
    }

    uint64_t t0 = monotonic_us();
    int words = (n + 63) / 64;
    Vec256 bit_basis[MAX_R * 2];
    memset(bit_basis, 0, sizeof(bit_basis));
    for (int i = 0; i < r; i++) {
        for (int j = 0; j < n; j++) {
            uint8_t v = H[i][j];
            uint8_t vw = f4_mul_tbl[2][v];
            uint64_t mask = UINT64_C(1) << (unsigned)(j & 63);
            int w = j >> 6;
            if (v & 1u) bit_basis[2 * i].x[w] |= mask;
            if (v & 2u) bit_basis[2 * i].z[w] |= mask;
            if (vw & 1u) bit_basis[2 * i + 1].x[w] |= mask;
            if (vw & 2u) bit_basis[2 * i + 1].z[w] |= mask;
        }
    }

    int top_bits = 2 * (r - 1);
    int split_bits = (nthreads > 1 && top_bits >= 4) ? 4 : 0;
    int inner_bits = top_bits - split_bits;
    int n_jobs = 1 << split_bits;
    int actual_threads = nthreads;
    if (actual_threads > n_jobs + 1) {
        actual_threads = n_jobs + 1;
    }

    GF4Worker workers[MAX_THREADS];
    pthread_t tids[MAX_THREADS];
    for (int t = 0; t < actual_threads; t++) {
        memset(&workers[t], 0, sizeof(workers[t]));
        workers[t].tid = t;
        workers[t].nthreads = actual_threads;
        workers[t].r = r;
        workers[t].n = n;
        workers[t].words = words;
        workers[t].n_jobs = n_jobs;
        workers[t].split_bits = split_bits;
        workers[t].inner_bits = inner_bits;
        memcpy(workers[t].bit_basis, bit_basis, (size_t)(2 * r) * sizeof(Vec256));
    }

    if (actual_threads == 1) {
        gf4_worker_fn(&workers[0]);
    } else {
        int spawned = 0;
        for (int t = 0; t < actual_threads; t++) {
            int rc = pthread_create(&tids[t], NULL, gf4_worker_fn, &workers[t]);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_create failed (thread %d, rc=%d)\n", t, rc);
                int join_err = 0;
                for (int j = 0; j < spawned; j++) {
                    if (pthread_join(tids[j], NULL) != 0) {
                        join_err = 1;
                    }
                }
                if (join_err) {
                    _Exit(3);
                }
                return 3;
            }
            spawned++;
        }
        int join_err = 0;
        for (int t = 0; t < spawned; t++) {
            int rc = pthread_join(tids[t], NULL);
            if (rc != 0) {
                fprintf(stderr, "ERROR: pthread_join failed (thread %d, rc=%d)\n", t, rc);
                join_err = 1;
            }
        }
        if (join_err) {
            _Exit(3);
        }
    }

    uint64_t A[MAX_N + 1];
    memset(A, 0, sizeof(A));
    A[0] = UINT64_C(1);
    uint64_t proj_items = 0u;
    for (int t = 0; t < actual_threads; t++) {
        if (!workers[t].completed) {
            fprintf(stderr, "ERROR: worker %d did not complete\n", t);
            return 3;
        }
        proj_items += workers[t].items_done;
        for (int w = 0; w <= n; w++) {
            A[w] += UINT64_C(3) * workers[t].counts[w];
        }
    }
    uint64_t total = 0u;
    for (int w = 0; w <= n; w++) {
        total += A[w];
    }
    uint64_t expected = UINT64_C(1) << (unsigned)(2 * r);
    uint64_t expected_proj = (expected - UINT64_C(1)) / UINT64_C(3);
    if (proj_items != expected_proj || total != expected || A[0] != UINT64_C(1)) {
        fprintf(stderr,
                "ERROR: GF(4) enumerator invariant failed: proj=%" PRIu64 "/%" PRIu64
                " total=%" PRIu64 "/%" PRIu64 "\n",
                proj_items, expected_proj, total, expected);
        return 3;
    }

    int min_stab_wt = 0;
    for (int w = 1; w <= n; w++) {
        if (A[w] > 0u) {
            min_stab_wt = w;
            break;
        }
    }
    uint64_t elapsed_us = monotonic_us() - t0;

    printf("{\"mode\":\"gf4\",\"n\":%d,\"r\":%d,\"s\":%d,\"k\":%d,\"total\":%" PRIu64
           ",\"min_stab_wt\":%d,\"elapsed_us\":%" PRIu64 ",\"A\":[",
           n, r, 2 * r, n - 2 * r, total, min_stab_wt, elapsed_us);
    for (int w = 0; w <= n; w++) {
        printf("%s%" PRIu64, (w ? "," : ""), A[w]);
    }
    printf("]}\n");
    return finish_stdout();
}

int main(int argc, char **argv) {
    int mode_gf2 = 0;
    int mode_gf4 = 0;
    int seen_threads = 0;
    int nthreads = 1;
    const char *path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gf2") == 0) {
            if (mode_gf2 || mode_gf4) {
                fprintf(stderr, "ERROR: duplicate or conflicting mode flag\n");
                return 1;
            }
            mode_gf2 = 1;
        } else if (strcmp(argv[i], "--gf4") == 0) {
            if (mode_gf2 || mode_gf4) {
                fprintf(stderr, "ERROR: duplicate or conflicting mode flag\n");
                return 1;
            }
            mode_gf4 = 1;
        } else if (strcmp(argv[i], "--threads") == 0) {
            if (seen_threads || i + 1 >= argc) {
                fprintf(stderr, "ERROR: duplicate or missing value for --threads\n");
                return 1;
            }
            uint64_t tv = 0u;
            if (!parse_cli_uint(argv[++i], 1u, MAX_THREADS, &tv)) {
                fprintf(stderr, "ERROR: invalid --threads value\n");
                return 1;
            }
            nthreads = (int)tv;
            seen_threads = 1;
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
        fprintf(stderr, "Usage: %s [--gf2 | --gf4] [--threads 1..4] <matrix_file>\n", argv[0]);
        return 1;
    }
    if (mode_gf4) {
        return run_gf4_mode(path, nthreads);
    }
    return run_gf2_mode(path, nthreads);
}
