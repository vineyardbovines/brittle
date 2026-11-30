/* rho.h — parallel Pollard rho with distinguished points, for any brittle.
 *
 * The including file defines, before including this:
 *   RHO_TOOL, RHO_HASH      names for messages ("rho5", "brittle5")
 *   RHO_DIGEST_LEN          digest bytes (16 or 32)
 *   rho_fast_init()         one-time setup for the fast path
 *   rho_fast(blk)           first 16 digest bytes (as a LE integer) of the
 *                           15-byte message in blk[0..15); blk[15] is its 0x80 pad
 *   rho_ref(msg, digest)    the same digest computed by brittle.h
 *
 * Walk x -> trunc_BITS(hash(msg(x))) from random starts on every core. A chain
 * ends at a distinguished point (low bits zero); two chains reaching the same
 * one have merged, and re-walking them finds the collision. About
 * 1.25 * 2^(BITS/2) hashes, almost no memory (van Oorschot–Wiener 1999).
 */
#ifndef BRITTLE_RHO_H
#define BRITTLE_RHO_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static int BITS = 64, DBITS, KCH;
static bt_u128 MASK;
static const char ALPHA[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* x -> a 15-byte printable message: a prefix of "msg ", then KCH base64 chars of x */
static void block_of(bt_u128 x, uint8_t b[16]) {
    size_t np = 15 - (size_t)KCH; /* KCH >= 11, so at most "msg " */
    memcpy(b, "msg ", np > 4 ? 4 : np);
    for (int k = 0; k < KCH; k++) b[15 - KCH + k] = (uint8_t)ALPHA[(uint64_t)(x >> (6 * k)) & 63];
    b[15] = 0x80;
}

static inline bt_u128 g(bt_u128 x) {
    uint8_t b[16];
    block_of(x, b);
    return rho_fast(b) & MASK;
}

#define TAB (1 << 18)
static struct { bt_u128 dp, start; uint64_t len; int used; } tab[TAB];
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_int done;
static atomic_ullong evals;
static bt_u128 found_a, found_b;

static int resolve(bt_u128 a, uint64_t la, bt_u128 b, uint64_t lb, bt_u128 *xa, bt_u128 *xb) {
    uint64_t n = 0;
    for (; la > lb; la--, n++) a = g(a);
    for (; lb > la; lb--, n++) b = g(b);
    if (a == b) { atomic_fetch_add(&evals, n); return 0; } /* one start lay on the other chain */
    for (;;) {
        bt_u128 ga = g(a), gb = g(b);
        n += 2;
        if (ga == gb) { atomic_fetch_add(&evals, n); *xa = a, *xb = b; return 1; }
        a = ga, b = gb;
    }
}

static uint64_t splitmix(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void *worker(void *arg) {
    uint64_t rng = (uint64_t)(uintptr_t)arg * 0x9E3779B97F4A7C15ULL ^ (uint64_t)time(NULL) * 0xBF58476D1CE4E5B9ULL;
    bt_u128 dmask = ((bt_u128)1 << DBITS) - 1;
    uint64_t maxlen = 1ULL << (DBITS + 5);
    while (!atomic_load_explicit(&done, memory_order_relaxed)) {
        bt_u128 start = (((bt_u128)splitmix(&rng) << 64) | splitmix(&rng)) & MASK, x = start;
        uint64_t len = 0;
        do {
            x = g(x), len++;
            if ((len & 0xffff) == 0 && atomic_load_explicit(&done, memory_order_relaxed)) return NULL;
        } while ((x & dmask) && len < maxlen);
        atomic_fetch_add_explicit(&evals, len, memory_order_relaxed);
        if (x & dmask) continue; /* stuck in a loop with no distinguished point */
        pthread_mutex_lock(&mu);
        size_t i = (size_t)((uint64_t)(x >> DBITS) * 0x9E3779B97F4A7C15ULL >> 46) % TAB;
        while (tab[i].used && tab[i].dp != x) i = (i + 1) % TAB;
        if (!tab[i].used) {
            tab[i].used = 1, tab[i].dp = x, tab[i].start = start, tab[i].len = len;
            pthread_mutex_unlock(&mu);
            continue;
        }
        bt_u128 s2 = tab[i].start;
        uint64_t l2 = tab[i].len;
        pthread_mutex_unlock(&mu);
        bt_u128 a, b;
        if (s2 != start && resolve(start, len, s2, l2, &a, &b)) {
            pthread_mutex_lock(&mu);
            if (!done) found_a = a, found_b = b, atomic_store(&done, 1);
            pthread_mutex_unlock(&mu);
        }
    }
    return NULL;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static void print_digest(const uint8_t *d) {
    for (int i = 0; i < RHO_DIGEST_LEN; i++) printf("%02x", d[i]);
}

static int write_file(const char *path, const uint8_t *m, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(m, 1, n, f) != n || fclose(f)) { perror(path); return 1; }
    return 0;
}

/* rho [BITS [A B]]: find a collision on the first BITS bits; optionally save the pair */
static int rho_main(int argc, char **argv) {
    if (argc > 1) BITS = atoi(argv[1]);
    if (BITS < 16 || BITS > 96 || argc == 3 || argc > 4) {
        fprintf(stderr, "usage: %s [BITS 16..96 [FILE_A FILE_B]]\n", RHO_TOOL);
        return 2;
    }
    MASK = ((bt_u128)1 << BITS) - 1;
    DBITS = BITS / 2 - 11 > 2 ? BITS / 2 - 11 : 2;
    KCH = (BITS + 5) / 6 > 11 ? (BITS + 5) / 6 : 11;
    rho_fast_init();

    /* the fast path must agree with brittle.h */
    uint64_t seed = 1;
    for (int t = 0; t < 1000; t++) {
        uint8_t b[16], d[32];
        block_of(((bt_u128)splitmix(&seed) << 64) | splitmix(&seed), b);
        rho_ref(b, d);
        if (bt_load128(d) != rho_fast(b)) { fprintf(stderr, "bug: fast %s disagrees with brittle.h\n", RHO_HASH); return 1; }
    }

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) { fprintf(stderr, "cannot determine available processors\n"); return 1; }
    int nt = ncpu > 256 ? 256 : (int)ncpu;
    pthread_t th[256];
    double t = now();
    for (int started = 0; started < nt; started++) {
        int err = pthread_create(&th[started], NULL, worker, (void *)(uintptr_t)(started + 1));
        if (err) {
            fprintf(stderr, "pthread_create: %s\n", strerror(err));
            atomic_store(&done, 1);
            for (int i = 0; i < started; i++) pthread_join(th[i], NULL);
            return 1;
        }
    }
    for (int i = 0; i < nt; i++) {
        int err = pthread_join(th[i], NULL);
        if (err) { fprintf(stderr, "pthread_join: %s\n", strerror(err)); return 1; }
    }
    t = now() - t;

    uint8_t ma[16], mb[16], da[32], db[32];
    block_of(found_a, ma), block_of(found_b, mb);
    rho_ref(ma, da), rho_ref(mb, db);
    if (found_a == found_b || ((bt_load128(da) ^ bt_load128(db)) & MASK)) { fprintf(stderr, "bug: not a collision\n"); return 1; }

    double e = (double)atomic_load(&evals);
    printf("%s truncated to %d bits: collision after %.3g hashes (2^%.1f), %.1f s on %d threads\n", RHO_HASH, BITS, e,
           __builtin_log2(e), t, nt);
    for (int k = 0; k < 2; k++) {
        printf("  \"%.15s\"  ", (const char *)(k ? mb : ma));
        print_digest(k ? db : da);
        printf("\n");
    }
    double rate = e / t;
    printf("%.3g hashes/s", rate);
    if (BITS == 64) {
        int full = 8 * RHO_DIGEST_LEN;
        double years = 1.25 * __builtin_pow(2, full / 2.0) / rate / (365.25 * 86400);
        printf("; all %d bits need about 1.25 * 2^%d hashes: %.2g years on this machine\n", full, full / 2, years);
    } else {
        printf("; run with BITS=64 for a full-size runtime estimate\n");
    }
    if (argc == 4 && (write_file(argv[2], ma, 15) || write_file(argv[3], mb, 15))) return 1;
    return 0;
}

#endif
