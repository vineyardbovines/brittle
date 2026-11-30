/* verify5 — check a claimed brittle5 challenge solution.
 *
 *   verify5 A B            full brittle5: truncation tiers t64 ... t128, and "full"
 *   verify5 -r ROUNDS A B  brittle5 on ROUNDS-round AES-256 (1..13): tier rROUNDS
 *
 * A truncation tier tN means the two digests agree on their first N bits (the
 * low N bits of the digest read as a little-endian integer, so for N a multiple
 * of 8, the first N/8 bytes). A round tier needs all 256 bits. A and B must
 * differ. Exit status 0 if the pair solves at least one tier.
 */
#include <stdio.h>
#include <stdlib.h>
#include "brittle.h"

static uint8_t *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    size_t cap = 1 << 16;
    uint8_t *b = malloc(cap);
    *n = 0;
    for (size_t r; b && (r = fread(b + *n, 1, cap - *n, f)) > 0;)
        if ((*n += r) == cap) b = realloc(b, cap *= 2);
    if (!b || ferror(f)) { perror(path); exit(2); }
    fclose(f);
    return b;
}

int main(int argc, char **argv) {
    int rounds = BRITTLE5_ROUNDS, i = 1;
    if (argc == 5 && !strcmp(argv[1], "-r")) rounds = atoi(argv[2]), i = 3;
    if (argc - i != 2 || rounds < 1 || rounds > BRITTLE5_ROUNDS) {
        fprintf(stderr, "usage: verify5 [-r ROUNDS] A B\n");
        return 2;
    }
    size_t na, nb;
    uint8_t *a = slurp(argv[i], &na), *b = slurp(argv[i + 1], &nb), da[32], db[32];
    if (na == nb && !memcmp(a, b, na)) { printf("%s and %s are the same message\n", argv[i], argv[i + 1]); return 1; }
    brittle5_rounds(rounds, a, na, da);
    brittle5_rounds(rounds, b, nb, db);

    int bits = 256;
    for (int j = 0; j < 32; j++)
        if (da[j] != db[j]) { bits = 8 * j + __builtin_ctz(da[j] ^ db[j]); break; }
    for (int k = 0; k < 2; k++) {
        printf("  ");
        for (int j = 0; j < 32; j++) printf("%02x", (k ? db : da)[j]);
        printf("  %s\n", argv[i + k]);
    }
    printf("brittle5%s: the digests agree on their first %d bits", rounds == BRITTLE5_ROUNDS ? "" : " (reduced rounds)", bits);

    char solved[128] = "";
    if (rounds < BRITTLE5_ROUNDS) {
        if (bits == 256) snprintf(solved, sizeof solved, " r%d", rounds);
    } else {
        static const int tiers[] = {64, 72, 80, 96, 128};
        for (int t = 0; t < 5; t++)
            if (bits >= tiers[t]) snprintf(solved + strlen(solved), sizeof solved - strlen(solved), " t%d", tiers[t]);
        if (bits == 256) strcat(solved, " full");
    }
    printf(*solved ? "; solves%s\n" : "; no tier\n", solved);
    return *solved ? 0 : 1;
}
