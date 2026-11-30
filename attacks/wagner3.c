#define _POSIX_C_SOURCE 200809L
/* wagner3 — make two different files collide under brittle3.
 *
 *   wagner3 a.txt b.txt
 *
 * brittle3 adds its per-block values mod 2^128 instead of XORing them, so there
 * is no linear algebra to do. But it is still a sum of independent terms, and
 * Wagner's generalized birthday attack (CRYPTO 2002) finds k values, one from
 * each of k lists, that sum to any target in about k * 2^(n / (1 + lg k)) work.
 *
 * Here k = 256 lists of 2^15 candidates. Both files get 256 lines of trailing
 * whitespace appended (15 spaces-or-tabs and a newline: 2^15 choices per line,
 * and every one looks blank). A keeps all spaces. For B, 8 rounds of pairwise
 * merging find one line from each list whose values sum to exactly what B needs:
 * the first 7 rounds each zero 15 more low bits of the partial sums, the last
 * matches the remaining 23. 8.4 million AES-based values instead of 2^64.
 *
 * Rewrites both files in place.
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "io.h"

#define LG 8
#define K (1 << LG) /* lists = appended lines */
#define LB 15       /* bits zeroed per round = choices per line */
#define N (1 << LB) /* candidates per list */
#define CAP (1 << 17)

/* candidate c of a line: bit k of c chooses tab or space at column k */
static void line(uint8_t out[16], uint32_t c) {
    for (int k = 0; k < 15; k++) out[k] = (c >> k) & 1 ? '\t' : ' ';
    out[15] = '\n';
}

static bt_u128 F(uint64_t i, const uint8_t blk[16]) {
    uint8_t f[16];
    brittle23_block(3, i, blk, f);
    return bt_load128(f);
}

static size_t base;
static bt_u128 target;
typedef struct { uint32_t l, r; } bp_t;
static bp_t *bp[LG + 1][K];
static uint64_t evals;

typedef struct { uint32_t key, idx; } ki_t;
static int cmp_ki(const void *x, const void *y) {
    uint32_t a = ((const ki_t *)x)->key, b = ((const ki_t *)y)->key;
    return (a > b) - (a < b);
}

static void clear_backpointers(void) {
    for (int lvl = 1; lvl <= LG; lvl++)
        for (int idx = 0; idx < K; idx++) {
            free(bp[lvl][idx]);
            bp[lvl][idx] = NULL;
        }
}

/* returns the partial sums of node (lvl, idx); its back pointers go to bp[lvl][idx] */
static bt_u128 *build(int lvl, int idx, size_t *n) {
    if (lvl == 0) {
        bt_u128 *v = attack_xmalloc(N * sizeof *v);
        uint8_t blk[16];
        for (uint32_t c = 0; c < N; c++) {
            line(blk, c);
            v[c] = F(base + (uint64_t)idx, blk) - (idx == 0 ? target : 0);
        }
        evals += N;
        *n = N;
        return v;
    }
    size_t nl, nr;
    bt_u128 *L = build(lvl - 1, 2 * idx, &nl), *R = build(lvl - 1, 2 * idx + 1, &nr);
    int z = LB * (lvl - 1), w = lvl == LG ? 128 - z : LB; /* children are zero below bit z */
    uint32_t mask = (uint32_t)((1ULL << w) - 1);
    ki_t *rs = attack_xmalloc(nr * sizeof *rs);
    for (size_t j = 0; j < nr; j++) rs[j] = (ki_t){(uint32_t)(R[j] >> z) & mask, (uint32_t)j};
    qsort(rs, nr, sizeof *rs, cmp_ki);
    bt_u128 *out = attack_xmalloc(CAP * sizeof *out);
    bp_t *b = attack_xmalloc(CAP * sizeof *b);
    size_t m = 0;
    for (size_t i = 0; i < nl && m < CAP; i++) {
        uint32_t need = (uint32_t)(0 - (uint32_t)(L[i] >> z)) & mask; /* low w bits of l+r vanish */
        size_t lo = 0, hi = nr;
        while (lo < hi) { size_t mid = (lo + hi) / 2; if (rs[mid].key < need) lo = mid + 1; else hi = mid; }
        for (; lo < nr && rs[lo].key == need && m < CAP; lo++, m++) {
            out[m] = L[i] + R[rs[lo].idx];
            b[m] = (bp_t){(uint32_t)i, rs[lo].idx};
        }
    }
    free(L), free(R), free(rs);
    bp[lvl][idx] = b;
    *n = m;
    return out;
}

static void trace(int lvl, int idx, uint32_t e, uint32_t *pick) {
    if (lvl == 0) { pick[idx] = e; return; }
    trace(lvl - 1, 2 * idx, bp[lvl][idx][e].l, pick);
    trace(lvl - 1, 2 * idx + 1, bp[lvl][idx][e].r, pick);
}

static bt_u128 region(const uint8_t *p, size_t n) {
    bt_u128 acc = 0;
    for (size_t i = 0; i < n / 16; i++) acc += F(i, p + 16 * i);
    return acc;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: wagner3 A B\n"); return 2; }
    attack_file a, b;
    attack_read(&a, argv[1]);
    attack_read(&b, argv[2]);
    if (attack_same_file(&a, &b)) { fprintf(stderr, "input paths refer to the same file\n"); return 2; }
    size_t na = a.len, nb = b.len;
    size_t longest = na > nb ? na : nb;
    if (longest > SIZE_MAX - 16) { fprintf(stderr, "input too large\n"); return 1; }
    size_t H = (longest + 16) & ~(size_t)15;
    if (H > SIZE_MAX - 16 * K) { fprintf(stderr, "input too large\n"); return 1; }
    size_t total = H + 16 * K;
    base = H / 16;
    uint8_t *A = attack_xmalloc(total), *B = attack_xmalloc(total);
    memcpy(A, a.data, na), memset(A + na, ' ', H - na), A[H - 1] = '\n';
    memcpy(B, b.data, nb), memset(B + nb, ' ', H - nb), B[H - 1] = '\n';
    for (int j = 0; j < K; j++) line(A + H + 16 * j, 0);

    double t0 = (double)clock() / CLOCKS_PER_SEC;
    uint32_t pick[K];
    for (uint32_t attempt = 0;; attempt++) {
        line(A + H, attempt); /* on the rare failure, vary A's first line: new target */
        /* B's appended lines must sum to everything A has that B's content lacks */
        target = region(A, total) - region(B, H);
        size_t n;
        bt_u128 *top = build(LG, 0, &n);
        free(top);
        if (n) { trace(LG, 0, 0, pick); break; }
        clear_backpointers();
        fprintf(stderr, "no solution this time, retrying\n");
    }
    clear_backpointers();
    for (int j = 0; j < K; j++) line(B + H + 16 * j, pick[j]);
    double t = (double)clock() / CLOCKS_PER_SEC - t0;

    uint8_t ha[16], hb[16];
    brittle3(A, total, ha), brittle3(B, total, hb);
    if (memcmp(ha, hb, 16) || !memcmp(A, B, total)) { fprintf(stderr, "bug: no collision\n"); return 1; }
    if (attack_write_pair(&a, A, total, &b, B, total)) return 1;
    printf("brittle3 = ");
    for (int i = 0; i < 16; i++) printf("%02x", ha[i]);
    printf(" for both (%llu block values, %.1f s)\n", (unsigned long long)evals, t);
    return 0;
}
