#define _POSIX_C_SOURCE 200809L
/* gauss2 — make two different files collide under brittle2.
 *
 *   gauss2 a.txt b.txt
 *
 * Both files get the same 144 lines of boilerplate appended ("term 042 holds"),
 * each ending in an invisible space or tab. brittle2's accumulator is the XOR of
 * per-block values, and XOR is addition over GF(2): choosing tab instead of space
 * on line j flips the accumulator by a fixed 128-bit vector d_j. 144 such vectors
 * almost surely span GF(2)^128, so Gaussian elimination picks the tab lines that
 * cancel the difference between the two files' contents. Milliseconds.
 * (Bellare and Micciancio broke XHASH this way in 1997.)
 *
 * Rewrites both files in place.
 */
#include <stdio.h>
#include <stdlib.h>
#include "io.h"

#define LINES 144
#define W ((LINES + 63) / 64)

static void line(uint8_t out[16], int j, int tab) {
    snprintf((char *)out, 16, "term %03d holds", j); /* 14 chars */
    out[14] = tab ? '\t' : ' ';
    out[15] = '\n';
}

static bt_u128 F(uint64_t i, const uint8_t blk[16]) {
    uint8_t f[16];
    brittle23_block(2, i, blk, f);
    return bt_load128(f);
}

/* XOR of F over the header region (whole blocks, already padded) */
static bt_u128 region(const uint8_t *p, size_t n) {
    bt_u128 acc = 0;
    for (size_t i = 0; i < n / 16; i++) acc ^= F(i, p + 16 * i);
    return acc;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: gauss2 A B\n"); return 2; }
    attack_file a, b;
    attack_read(&a, argv[1]);
    attack_read(&b, argv[2]);
    if (attack_same_file(&a, &b)) { fprintf(stderr, "input paths refer to the same file\n"); return 2; }
    size_t na = a.len, nb = b.len;

    /* pad both contents to the same whole number of blocks: spaces, then a newline */
    size_t longest = na > nb ? na : nb;
    if (longest > SIZE_MAX - 16) { fprintf(stderr, "input too large\n"); return 1; }
    size_t H = (longest + 16) & ~(size_t)15;
    if (H > SIZE_MAX - 16 * LINES) { fprintf(stderr, "input too large\n"); return 1; }
    size_t base = H / 16, total = H + 16 * LINES;
    uint8_t *A = attack_xmalloc(total), *B = attack_xmalloc(total);
    memcpy(A, a.data, na), memset(A + na, ' ', H - na), A[H - 1] = '\n';
    memcpy(B, b.data, nb), memset(B + nb, ' ', H - nb), B[H - 1] = '\n';
    for (int j = 0; j < LINES; j++) line(A + H + 16 * j, j, 0), line(B + H + 16 * j, j, 0);

    /* target: the tab lines in B must XOR to region(A) ^ region(B) */
    bt_u128 target = region(A, H) ^ region(B, H);

    /* Gaussian elimination over GF(2), tracking which lines make up each basis vector */
    bt_u128 basis[128] = {0};
    uint64_t combo[128][W] = {{0}};
    int rank = 0;
    for (int j = 0; j < LINES; j++) {
        uint8_t s[16], t[16];
        line(s, j, 0), line(t, j, 1);
        bt_u128 v = F(base + j, s) ^ F(base + j, t);
        uint64_t c[W] = {0};
        c[j / 64] |= 1ULL << (j % 64);
        for (int bit = 127; bit >= 0 && v; bit--) {
            if (!((v >> bit) & 1)) continue;
            if (!basis[bit]) { basis[bit] = v, memcpy(combo[bit], c, sizeof c), rank++; break; }
            v ^= basis[bit];
            for (int w = 0; w < W; w++) c[w] ^= combo[bit][w];
        }
    }
    uint64_t pick[W] = {0};
    bt_u128 t = target;
    for (int bit = 127; bit >= 0; bit--)
        if ((t >> bit) & 1 && basis[bit]) {
            t ^= basis[bit];
            for (int w = 0; w < W; w++) pick[w] ^= combo[bit][w];
        }
    if (t) {
        fprintf(stderr, "rank %d: target not in span (about 1 in 130,000); append 16 bytes to the longer file and retry\n", rank);
        return 1;
    }

    int tabs = 0;
    for (int j = 0; j < LINES; j++)
        if (pick[j / 64] >> (j % 64) & 1) line(B + H + 16 * j, j, 1), tabs++;

    uint8_t ha[16], hb[16];
    brittle2(A, total, ha), brittle2(B, total, hb);
    if (memcmp(ha, hb, 16) || !memcmp(A, B, total)) { fprintf(stderr, "bug: no collision\n"); return 1; }

    if (attack_write_pair(&a, A, total, &b, B, total)) return 1;
    printf("brittle2 = ");
    for (int i = 0; i < 16; i++) printf("%02x", ha[i]);
    printf(" for both (rank %d, %d of %d lines end in a tab in %s)\n", rank, tabs, LINES, argv[2]);
    return 0;
}
