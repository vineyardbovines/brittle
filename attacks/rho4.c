/* rho4 — generic birthday collision on brittle4 truncated to BITS bits.
 *
 *   rho4 [BITS]      (default 64, max 64)
 *
 * We have no structural attack on brittle4, so this is the attack that works on
 * every hash: Pollard's rho with distinguished points (van Oorschot–Wiener),
 * on every core. Walk x -> trunc(brittle4(msg(x))) from random starts; a chain
 * ends at a point whose low bits are zero, and two chains ending at the same
 * point have merged, so re-walking them finds a collision. About 1.25 * 2^(BITS/2)
 * hashes and almost no memory.
 *
 * Each BITS+2 costs twice the time. Full 128-bit brittle4 would take 2^32 times
 * as long as BITS=64.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "../brittle.h"

static int BITS = 64, DBITS;
static uint64_t MASK;
static const char ALPHA[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* x (< 2^64) -> the 15-byte message "msg " + 11 base64 chars, plus its 0x80 pad */
static void block_of(uint64_t x, uint8_t b[16]) {
    memcpy(b, "msg ", 4);
    for (int k = 0; k < 11; k++) b[4 + k] = (uint8_t)ALPHA[(x >> (6 * k)) & 63];
    b[15] = 0x80;
}

static uint8_t X0[16]; /* IV ^ ctr_0, the first compression input */

#if defined(__ARM_FEATURE_AES) && !defined(BRITTLE_PORTABLE)
#include <arm_neon.h>
static uint8x16_t KF[11]; /* the finalization key's schedule, computed once */

static inline uint32_t subword(uint32_t w) {
    /* AESE with a zero key on four copies of w: ShiftRows only swaps equal columns */
    return vgetq_lane_u32(vreinterpretq_u32_u8(vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0))), 0);
}
static inline void schedule(const uint8_t key[16], uint8x16_t rk[11]) {
    static const uint8_t rcon[10] = {1, 2, 4, 8, 16, 32, 64, 0x80, 0x1b, 0x36};
    uint32_t w[4];
    memcpy(w, key, 16);
    rk[0] = vld1q_u8(key);
    for (int r = 0; r < 10; r++) {
        uint32_t t = subword(w[3]);
        t = ((t >> 8) | (t << 24)) ^ rcon[r];
        w[0] ^= t, w[1] ^= w[0], w[2] ^= w[1], w[3] ^= w[2];
        rk[r + 1] = vreinterpretq_u8_u32(vld1q_u32(w));
    }
}
static inline uint8x16_t dm(const uint8x16_t rk[11], uint8x16_t x) {
    uint8x16_t s = x;
    for (int r = 0; r < 9; r++) s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
    s = veorq_u8(vaeseq_u8(s, rk[9]), rk[10]);
    return veorq_u8(s, x);
}
static void fast_init(void) { schedule((const uint8_t *)"brittle4 finale!", KF); }
/* brittle4 of the 15-byte message, low 64 bits of the digest */
static inline uint64_t h64(uint64_t x) {
    uint8_t b[16];
    uint8x16_t rk[11];
    block_of(x, b);
    schedule(b, rk);
    uint8x16_t h = dm(rk, vld1q_u8(X0));
    h = veorq_u8(h, vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(15), vcreate_u64(0))));
    return vgetq_lane_u64(vreinterpretq_u64_u8(dm(KF, h)), 0);
}
#else
static bt_key KF;
static void fast_init(void) { bt_expand(&KF, (const uint8_t *)"brittle4 finale!"); }
static inline uint64_t h64(uint64_t x) {
    uint8_t b[16], h[16];
    block_of(x, b);
    bt_dm(b, X0, h);
    h[0] ^= 15;
    bt_dm_k(&KF, h, h);
    uint64_t r;
    memcpy(&r, h, 8);
    return r;
}
#endif

static inline uint64_t g(uint64_t x) { return h64(x) & MASK; }

/* ---- distinguished points, shared by all threads */
#define TAB (1 << 18)
static struct { uint64_t dp, start, len; int used; } tab[TAB];
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_int done;
static atomic_ullong evals;
static uint64_t found_a, found_b;

static int resolve(uint64_t a, uint64_t la, uint64_t b, uint64_t lb, uint64_t *xa, uint64_t *xb) {
    uint64_t n = 0;
    for (; la > lb; la--, n++) a = g(a);
    for (; lb > la; lb--, n++) b = g(b);
    if (a == b) { atomic_fetch_add(&evals, n); return 0; } /* one start lay on the other chain */
    for (;;) {
        uint64_t ga = g(a), gb = g(b);
        n += 2;
        if (ga == gb) { atomic_fetch_add(&evals, n); *xa = a, *xb = b; return 1; }
        a = ga, b = gb;
    }
}

static void *worker(void *arg) {
    uint64_t rng = (uint64_t)(uintptr_t)arg * 0x9E3779B97F4A7C15ULL ^ (uint64_t)time(NULL) * 0xBF58476D1CE4E5B9ULL;
    uint64_t dmask = (1ULL << DBITS) - 1, maxlen = 1ULL << (DBITS + 5);
    while (!atomic_load_explicit(&done, memory_order_relaxed)) {
        rng += 0x9E3779B97F4A7C15ULL;
        uint64_t z = rng;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        uint64_t start = (z ^ (z >> 31)) & MASK, x = start, len = 0;
        do {
            x = g(x), len++;
            if ((len & 0xffff) == 0 && atomic_load_explicit(&done, memory_order_relaxed)) return NULL;
        } while ((x & dmask) && len < maxlen);
        atomic_fetch_add_explicit(&evals, len, memory_order_relaxed);
        if (x & dmask) continue; /* stuck in a loop with no distinguished point */
        pthread_mutex_lock(&mu);
        size_t i = (size_t)((x >> DBITS) * 0x9E3779B97F4A7C15ULL >> 46) % TAB;
        while (tab[i].used && tab[i].dp != x) i = (i + 1) % TAB;
        if (!tab[i].used) {
            tab[i].used = 1, tab[i].dp = x, tab[i].start = start, tab[i].len = len;
            pthread_mutex_unlock(&mu);
            continue;
        }
        uint64_t s2 = tab[i].start, l2 = tab[i].len;
        pthread_mutex_unlock(&mu);
        uint64_t a, b;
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

int main(int argc, char **argv) {
    if (argc > 1) BITS = atoi(argv[1]);
    if (BITS < 16 || BITS > 64) { fprintf(stderr, "usage: rho4 [BITS 16..64]\n"); return 2; }
    MASK = BITS == 64 ? ~0ULL : (1ULL << BITS) - 1;
    DBITS = BITS / 2 - 11 > 2 ? BITS / 2 - 11 : 2;
    bt_init();
    fast_init();
    memcpy(X0, brittle4_iv, 16);
    uint8_t c[16];
    bt_ctr(c, 0, "brittle4");
    for (int i = 0; i < 16; i++) X0[i] ^= c[i];

    /* the fast path must agree with brittle.h */
    for (uint64_t x = 1; x < 1000; x++) {
        uint8_t b[16], d[16];
        block_of(x * 0x9E3779B97F4A7C15ULL, b);
        brittle4(b, 15, d);
        uint64_t want;
        memcpy(&want, d, 8);
        if (want != h64(x * 0x9E3779B97F4A7C15ULL)) { fprintf(stderr, "bug: fast brittle4 disagrees\n"); return 1; }
    }

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) { fprintf(stderr, "cannot determine available processors\n"); return 1; }
    int nt = ncpu > 256 ? 256 : (int)ncpu;
    pthread_t th[256];
    double t = now();
    int started = 0;
    for (; started < nt; started++) {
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

    uint8_t ma[16], mb[16], da[16], db[16];
    block_of(found_a, ma), block_of(found_b, mb);
    brittle4(ma, 15, da), brittle4(mb, 15, db);
    uint64_t ta, tb;
    memcpy(&ta, da, 8), memcpy(&tb, db, 8);
    if (found_a == found_b || ((ta ^ tb) & MASK)) { fprintf(stderr, "bug: not a collision\n"); return 1; }

    double e = (double)atomic_load(&evals);
    printf("brittle4 truncated to %d bits: collision after %.3g hashes (2^%.1f), %.1f s on %d threads\n", BITS, e,
           __builtin_log2(e), t, nt);
    for (int k = 0; k < 2; k++) {
        const uint8_t *m = k ? mb : ma, *d = k ? db : da;
        printf("  \"%.15s\"  ", (const char *)m);
        for (int i = 0; i < 16; i++) printf("%02x", d[i]);
        printf("\n");
    }
    double rate = e / t;
    printf("%.3g hashes/s", rate);
    if (BITS == 64) {
        double years = 1.25 * __builtin_pow(2, 64) / rate / (365.25 * 86400);
        printf("; full 128 bits needs about 1.25 * 2^64 hashes: %.0f years on this machine\n", years);
    } else {
        printf("; run with BITS=64 for a full-size runtime estimate\n");
    }
    return 0;
}
