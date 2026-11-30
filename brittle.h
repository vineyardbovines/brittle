/* brittle — toy cryptographic hashes, built to be broken. NOT SECURE. Use BLAKE3.
 * SPDX-License-Identifier: MIT
 *
 * Every version uses real AES (AES-128, or AES-256 for brittle5) as its
 * primitive, so every break is a break of the construction around it.
 *
 *   brittle1  Merkle–Damgård, Davies–Meyer compression, SHA-2 style padding.
 *             Broken by length extension.
 *   brittle2  Parallel: each block hashed with its position, results XORed,
 *             then a finalization with the length. Broken by Gaussian elimination.
 *   brittle3  Same, but the results are summed mod 2^128. Broken by Wagner's
 *             generalized birthday attack.
 *   brittle4  Sequential Davies–Meyer with a block counter and a one-way
 *             finalization. No break better than generic is known to us, which
 *             does not make it secure.
 *   brittle5  Hirose's double-block-length compression on AES-256: a 256-bit
 *             state and digest, collision resistance provable up to about 2^124
 *             if AES-256 were an ideal cipher. It isn't. See the challenges.
 *
 * brittle1-4 digests are 16 bytes, brittle5's are 32. Little-endian hosts only.
 */
#ifndef BRITTLE_H
#define BRITTLE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef unsigned __int128 bt_u128;

/* ---------------------------------------------------------------- AES-128 */

static const uint8_t bt_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static inline uint8_t bt_xt(uint8_t x) { return (uint8_t)((x << 1) ^ (x & 0x80 ? 0x1B : 0)); }

/* Retained for source compatibility; the constant S-box needs no initialization. */
static inline void bt_init(void) {}

typedef struct { uint8_t rk[176]; } bt_key;

static inline void bt_expand(bt_key *k, const uint8_t key[16]) {
    uint8_t *rk = k->rk, rcon = 1;
    memcpy(rk, key, 16);
    for (int i = 16; i < 176; i += 4) {
        uint8_t t0 = rk[i - 4], t1 = rk[i - 3], t2 = rk[i - 2], t3 = rk[i - 1];
        if (i % 16 == 0) {
            uint8_t u = t0;
            t0 = bt_sbox[t1] ^ rcon;
            t1 = bt_sbox[t2];
            t2 = bt_sbox[t3];
            t3 = bt_sbox[u];
            rcon = bt_xt(rcon);
        }
        rk[i] = rk[i - 16] ^ t0;
        rk[i + 1] = rk[i - 15] ^ t1;
        rk[i + 2] = rk[i - 14] ^ t2;
        rk[i + 3] = rk[i - 13] ^ t3;
    }
}

/* AES encryption with any number of rounds from an expanded key; the last round
   omits MixColumns, the usual convention for reduced-round AES. */
static inline void bt_encrypt_rk(const uint8_t *rk, int rounds, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= rounds; r++) {
        for (int c = 0; c < 4; c++) /* SubBytes + ShiftRows */
            for (int row = 0; row < 4; row++) t[row + 4 * c] = bt_sbox[s[row + 4 * ((c + row) & 3)]];
        if (r < rounds)
            for (int c = 0; c < 4; c++) { /* MixColumns */
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3], e = a0 ^ a1 ^ a2 ^ a3;
                t[4 * c] = a0 ^ e ^ bt_xt(a0 ^ a1);
                t[4 * c + 1] = a1 ^ e ^ bt_xt(a1 ^ a2);
                t[4 * c + 2] = a2 ^ e ^ bt_xt(a2 ^ a3);
                t[4 * c + 3] = a3 ^ e ^ bt_xt(a3 ^ a0);
            }
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ rk[16 * r + i];
    }
    memcpy(out, s, 16);
}

static inline void bt_encrypt(const bt_key *k, const uint8_t in[16], uint8_t out[16]) { bt_encrypt_rk(k->rk, 10, in, out); }

/* AES-256: 14 rounds, 32-byte key */
typedef struct { uint8_t rk[240]; } bt_key256;

static inline void bt_expand256(bt_key256 *k, const uint8_t key[32]) {
    uint8_t *rk = k->rk, rcon = 1;
    memcpy(rk, key, 32);
    for (int i = 32; i < 240; i += 4) {
        uint8_t t0 = rk[i - 4], t1 = rk[i - 3], t2 = rk[i - 2], t3 = rk[i - 1];
        if (i % 32 == 0) {
            uint8_t u = t0;
            t0 = bt_sbox[t1] ^ rcon;
            t1 = bt_sbox[t2];
            t2 = bt_sbox[t3];
            t3 = bt_sbox[u];
            rcon = bt_xt(rcon);
        } else if (i % 32 == 16) {
            t0 = bt_sbox[t0], t1 = bt_sbox[t1], t2 = bt_sbox[t2], t3 = bt_sbox[t3];
        }
        rk[i] = rk[i - 32] ^ t0;
        rk[i + 1] = rk[i - 31] ^ t1;
        rk[i + 2] = rk[i - 30] ^ t2;
        rk[i + 3] = rk[i - 29] ^ t3;
    }
}

/* Davies–Meyer: out = AES_key(x) ^ x. One-way even though AES is a permutation. */
static inline void bt_dm_k(const bt_key *k, const uint8_t x[16], uint8_t out[16]) {
    uint8_t e[16];
    bt_encrypt(k, x, e);
    for (int i = 0; i < 16; i++) out[i] = e[i] ^ x[i];
}
static inline void bt_dm(const uint8_t key[16], const uint8_t x[16], uint8_t out[16]) {
    bt_key k;
    bt_expand(&k, key);
    bt_dm_k(&k, x, out);
}

/* ------------------------------------------------------------- brittle1 */
/* h0 = IV; h = AES_m(h) ^ h for each 16-byte block m; digest = h.
   Padding: 0x80, zeros, then the bit length as 8 bytes big-endian (as SHA-256). */

static const uint8_t *const brittle1_iv = (const uint8_t *)"brittle1 IV v1.0";

static inline void brittle1_compress(uint8_t h[16], const uint8_t m[16]) { bt_dm(m, h, h); }

/* the padding brittle1 appends to a message of `len` bytes; returns its size (9..24) */
static inline size_t brittle1_padding(uint64_t len, uint8_t out[24]) {
    size_t n = 16 - (len % 16);
    if (n < 9) n += 16;
    memset(out, 0, n);
    out[0] = 0x80;
    for (int i = 0; i < 8; i++) out[n - 1 - i] = (uint8_t)((len * 8) >> (8 * i));
    return n;
}

/* continue from chaining value h after `done` bytes (a multiple of 16) */
static inline void brittle1_resume(const uint8_t h0[16], uint64_t done, const void *p, size_t n, uint8_t out[16]) {
    if (!n) p = "";
    const uint8_t *m = p;
    uint8_t h[16], tail[40];
    memcpy(h, h0, 16);
    size_t full = n & ~(size_t)15;
    for (size_t i = 0; i < full; i += 16) brittle1_compress(h, m + i);
    size_t r = n - full;
    memcpy(tail, m + full, r);
    size_t pad = brittle1_padding(done + n, tail + r);
    for (size_t i = 0; i < r + pad; i += 16) brittle1_compress(h, tail + i);
    memcpy(out, h, 16);
}

static inline void brittle1(const void *p, size_t n, uint8_t out[16]) { brittle1_resume(brittle1_iv, 0, p, n, out); }

/* ------------------------------------------------------- brittle2 / brittle3 */
/* Pad with 0x80 then zeros to a multiple of 16. Block i contributes
   F(i, m) = AES_m(ctr_i) ^ ctr_i, ctr_i = (i as 8 bytes LE) || "brittleN".
   brittle2 XORs the F values, brittle3 adds them mod 2^128 (as LE integers).
   digest = DM(K_fin, acc ^ len) with a fixed public key. */

static inline void bt_ctr(uint8_t c[16], uint64_t i, const char tag[8]) {
    memcpy(c, &i, 8);
    memcpy(c + 8, tag, 8);
}

static inline void brittle23_block(int v, uint64_t i, const uint8_t m[16], uint8_t out[16]) {
    uint8_t c[16];
    bt_ctr(c, i, v == 2 ? "brittle2" : "brittle3");
    bt_dm(m, c, out);
}

static inline bt_u128 bt_load128(const uint8_t b[16]) { bt_u128 x; memcpy(&x, b, 16); return x; }
static inline void bt_store128(uint8_t b[16], bt_u128 x) { memcpy(b, &x, 16); }

static inline void brittle23_final(int v, bt_u128 acc, uint64_t len, uint8_t out[16]) {
    uint8_t x[16];
    bt_store128(x, acc ^ (bt_u128)len);
    bt_dm((const uint8_t *)(v == 2 ? "brittle2 finale!" : "brittle3 finale!"), x, out);
}

static inline void brittle23(int v, const void *p, size_t n, uint8_t out[16]) {
    if (!n) p = "";
    const uint8_t *m = p;
    uint8_t blk[16], f[16];
    bt_u128 acc = 0;
    for (size_t i = 0; i <= n / 16; i++) {
        size_t r = n - 16 * i < 16 ? n - 16 * i : 16;
        memset(blk, 0, 16);
        memcpy(blk, m + 16 * i, r);
        if (r < 16) blk[r] = 0x80;
        brittle23_block(v, i, blk, f);
        if (v == 2) acc ^= bt_load128(f);
        else acc += bt_load128(f);
    }
    brittle23_final(v, acc, n, out);
}

static inline void brittle2(const void *p, size_t n, uint8_t out[16]) { brittle23(2, p, n, out); }
static inline void brittle3(const void *p, size_t n, uint8_t out[16]) { brittle23(3, p, n, out); }

/* ------------------------------------------------------------- brittle4 */
/* Pad with 0x80 then zeros to a multiple of 16.
   h0 = IV; x = h ^ ctr_i; h = AES_m(x) ^ x for each block; digest = DM(K_fin, h ^ len). */

static const uint8_t *const brittle4_iv = (const uint8_t *)"brittle4 IV v4.0";

static inline void brittle4(const void *p, size_t n, uint8_t out[16]) {
    if (!n) p = "";
    const uint8_t *m = p;
    uint8_t h[16], blk[16], c[16];
    memcpy(h, brittle4_iv, 16);
    for (size_t i = 0; i <= n / 16; i++) {
        size_t r = n - 16 * i < 16 ? n - 16 * i : 16;
        memset(blk, 0, 16);
        memcpy(blk, m + 16 * i, r);
        if (r < 16) blk[r] = 0x80;
        bt_ctr(c, i, "brittle4");
        for (int j = 0; j < 16; j++) h[j] ^= c[j];
        bt_dm(blk, h, h);
    }
    bt_store128(h, bt_load128(h) ^ (bt_u128)n);
    bt_dm((const uint8_t *)"brittle4 finale!", h, out);
}

/* ------------------------------------------------------------- brittle5 */
/* Hirose (FSE 2006), with a block counter and a domain-separated finalization.
   State (g, h), 16 bytes each. Pad with 0x80 then zeros to a multiple of 16.
   For block i with offset d = ctr_i, and the final block L = len (8 bytes LE)
   || zeros with offset d = "brittle5 finale!":

       x  = g ^ d,  K = h || m              (AES-256 key: chaining half + block)
       g' = E_K(x) ^ x
       h' = E_K(x ^ c) ^ x ^ c              c = "brittle5 hirose!"

   digest = g || h after the final block. brittle5_rounds() is the same with
   reduced-round AES-256, for the challenges. */

#define BRITTLE5_ROUNDS 14
static const uint8_t *const brittle5_iv = (const uint8_t *)"brittle5 IV g v5" "brittle5 IV h v5";
static const uint8_t *const brittle5_c = (const uint8_t *)"brittle5 hirose!";
static const uint8_t *const brittle5_fin = (const uint8_t *)"brittle5 finale!";

static inline void brittle5_compress(int rounds, uint8_t s[32], const uint8_t m[16], const uint8_t d[16]) {
    uint8_t key[32], x[16], y[16], e[16];
    bt_key256 k;
    memcpy(key, s + 16, 16);
    memcpy(key + 16, m, 16);
    bt_expand256(&k, key);
    for (int i = 0; i < 16; i++) x[i] = s[i] ^ d[i], y[i] = x[i] ^ brittle5_c[i];
    bt_encrypt_rk(k.rk, rounds, x, e);
    for (int i = 0; i < 16; i++) s[i] = e[i] ^ x[i];
    bt_encrypt_rk(k.rk, rounds, y, e);
    for (int i = 0; i < 16; i++) s[16 + i] = e[i] ^ y[i];
}

static inline void brittle5_finish(int rounds, uint8_t s[32], uint64_t len, uint8_t out[32]) {
    uint8_t L[16] = {0};
    memcpy(L, &len, 8);
    brittle5_compress(rounds, s, L, brittle5_fin);
    memcpy(out, s, 32);
}

static inline void brittle5_rounds(int rounds, const void *p, size_t n, uint8_t out[32]) {
    if (!n) p = "";
    const uint8_t *m = p;
    uint8_t s[32], blk[16], d[16];
    memcpy(s, brittle5_iv, 32);
    for (size_t i = 0; i <= n / 16; i++) {
        size_t r = n - 16 * i < 16 ? n - 16 * i : 16;
        memset(blk, 0, 16);
        memcpy(blk, m + 16 * i, r);
        if (r < 16) blk[r] = 0x80;
        bt_ctr(d, i, "brittle5");
        brittle5_compress(rounds, s, blk, d);
    }
    brittle5_finish(rounds, s, n, out);
}

static inline void brittle5(const void *p, size_t n, uint8_t out[32]) { brittle5_rounds(BRITTLE5_ROUNDS, p, n, out); }

/* --------------------------------------------------------- incremental API */
/* One context for all five versions, used by bsum to hash in constant memory.
   bt_stream_final writes bt_digest_len(v) bytes: 16, or 32 for brittle5. */
typedef struct {
    int v;
    uint64_t len, blocks;
    bt_u128 acc;
    uint8_t h[16], tail[16], s5[32];
    size_t used;
} bt_stream;

static inline size_t bt_digest_len(int v) { return v == 5 ? 32 : 16; }

static inline void bt_stream_init(bt_stream *s, int v) {
    memset(s, 0, sizeof *s);
    s->v = v;
    if (v == 1) memcpy(s->h, brittle1_iv, 16);
    if (v == 4) memcpy(s->h, brittle4_iv, 16);
    if (v == 5) memcpy(s->s5, brittle5_iv, 32);
}

static inline void bt_stream_block(bt_stream *s, const uint8_t blk[16]) {
    if (s->v == 1) {
        brittle1_compress(s->h, blk);
    } else if (s->v == 2 || s->v == 3) {
        uint8_t f[16];
        brittle23_block(s->v, s->blocks, blk, f);
        if (s->v == 2) s->acc ^= bt_load128(f);
        else s->acc += bt_load128(f);
    } else if (s->v == 4) {
        uint8_t c[16];
        bt_ctr(c, s->blocks, "brittle4");
        for (int j = 0; j < 16; j++) s->h[j] ^= c[j];
        bt_dm(blk, s->h, s->h);
    } else {
        uint8_t d[16];
        bt_ctr(d, s->blocks, "brittle5");
        brittle5_compress(BRITTLE5_ROUNDS, s->s5, blk, d);
    }
    s->blocks++;
}

static inline void bt_stream_update(bt_stream *s, const void *p, size_t n) {
    if (!n) return;
    const uint8_t *m = p;
    while (n) {
        size_t take = 16 - s->used;
        if (take > n) take = n;
        memcpy(s->tail + s->used, m, take);
        s->used += take;
        s->len += take;
        m += take;
        n -= take;
        if (s->used == 16) {
            bt_stream_block(s, s->tail);
            s->used = 0;
        }
    }
}

static inline void bt_stream_final(const bt_stream *s, uint8_t *out) {
    if (s->v == 1) {
        uint8_t h[16], tail[40];
        memcpy(h, s->h, 16);
        memcpy(tail, s->tail, s->used);
        size_t pad = brittle1_padding(s->len, tail + s->used);
        for (size_t i = 0; i < s->used + pad; i += 16) brittle1_compress(h, tail + i);
        memcpy(out, h, 16);
        return;
    }

    uint8_t blk[16];
    memset(blk, 0, 16);
    memcpy(blk, s->tail, s->used);
    blk[s->used] = 0x80;
    if (s->v == 2 || s->v == 3) {
        uint8_t f[16];
        bt_u128 acc = s->acc;
        brittle23_block(s->v, s->blocks, blk, f);
        if (s->v == 2) acc ^= bt_load128(f);
        else acc += bt_load128(f);
        brittle23_final(s->v, acc, s->len, out);
    } else if (s->v == 5) {
        uint8_t st[32], d[16];
        memcpy(st, s->s5, 32);
        bt_ctr(d, s->blocks, "brittle5");
        brittle5_compress(BRITTLE5_ROUNDS, st, blk, d);
        brittle5_finish(BRITTLE5_ROUNDS, st, s->len, out);
    } else {
        uint8_t h[16], c[16];
        memcpy(h, s->h, 16);
        bt_ctr(c, s->blocks, "brittle4");
        for (int j = 0; j < 16; j++) h[j] ^= c[j];
        bt_dm(blk, h, h);
        bt_store128(h, bt_load128(h) ^ (bt_u128)s->len);
        bt_dm((const uint8_t *)"brittle4 finale!", h, out);
    }
}

#endif
