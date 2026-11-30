#include <stdio.h>
#include "brittle.h"

static int hexeqn(const uint8_t *b, int n, const char *hex) {
    char s[65];
    for (int i = 0; i < n; i++) snprintf(s + 2 * i, 3, "%02x", b[i]);
    return !strcmp(s, hex);
}
static int hexeq(const uint8_t *b, const char *hex) { return hexeqn(b, 16, hex); }

int main(void) {
    int bad = 0;

    /* FIPS-197 appendix C.1 */
    uint8_t key[16], pt[16], ct[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)i, pt[i] = (uint8_t)(0x11 * i);
    bt_key k;
    bt_expand(&k, key);
    bt_encrypt(&k, pt, ct);
    if (!hexeq(ct, "69c4e0d86a7b0430d8cdb78070b4c55a")) { printf("FAIL: AES-128 FIPS-197 C.1\n"); bad = 1; }

    /* FIPS-197 appendix A.1 key expansion: last round key */
    const uint8_t k2[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    bt_expand(&k, k2);
    if (!hexeq(k.rk + 160, "d014f9a8c9ee2589e13f0cc8b6630ca6")) { printf("FAIL: AES-128 key expansion\n"); bad = 1; }

    /* resuming brittle1 at any block boundary matches hashing in one go */
    uint8_t msg[200], h[16], want[16], got[32];
    for (int i = 0; i < 200; i++) msg[i] = (uint8_t)(i * 7 + 3);
    for (size_t n = 0; n <= 200; n++) {
        brittle1(msg, n, want);
        for (size_t cut = 0; cut <= n; cut += 16) {
            memcpy(h, brittle1_iv, 16);
            for (size_t i = 0; i < cut; i += 16) brittle1_compress(h, msg + i);
            brittle1_resume(h, cut, msg + cut, n - cut, got);
            if (memcmp(want, got, 16)) { printf("FAIL: brittle1 resume n=%zu cut=%zu\n", n, cut); bad = 1; }
        }
    }

    void (*fs[4])(const void *, size_t, uint8_t *) = {brittle1, brittle2, brittle3, brittle4};
    static uint8_t seen[4][201][16];
    for (int v = 0; v < 4; v++)
        for (size_t n = 0; n <= 200; n++) {
            fs[v](msg, n, seen[v][n]);
            for (size_t j = 0; j < n; j++)
                if (!memcmp(seen[v][n], seen[v][j], 16)) { printf("FAIL: brittle%d prefixes %zu, %zu collide\n", v + 1, j, n); bad = 1; }
        }

    /* Golden vectors lock down padding, counters, byte order, and finalization. */
    static const struct { int v, n; const char *hex; } kat[] = {
        {1,0,"567df76e0cf22bcbdbe9fa4604fd0dad"}, {1,1,"ad7d23433aec90698c59f5391a7ce39a"},
        {1,15,"ff3ab6121a0ebc48122229772e98cde7"}, {1,16,"474ba3316aa0703a8e07f7b4694cb84d"},
        {1,17,"96fa164ff1528b57b0aa93c9255e057a"},
        {2,0,"1dacd98b38d5b70b3da4ef0c4744b579"}, {2,1,"cd09e92cc3c3abe1a2d507a0abf00e7a"},
        {2,15,"603807eaccd9cc02cc38502591ded206"}, {2,16,"26fe9622c9a382fec754eda18ebf3faf"},
        {2,17,"ce6942a4cb56783ef5ae2267f50b9f25"},
        {3,0,"2c3965b686d153c9f853a947aee33e9b"}, {3,1,"0ab347f4bce7d4595c25b3c1db679d0a"},
        {3,15,"3c6dce7f7ada551d55d9518838358179"}, {3,16,"f77b189ae0fb7caadb89e000fa0b92e5"},
        {3,17,"451162372504d39a07e09ba0b0c64dbd"},
        {4,0,"bb69752a58ae55ce36fbeae058bcc39c"}, {4,1,"e84007e440621f1ee0f6a53f5e8fc522"},
        {4,15,"c4aa480caf5a2418bc386e71fcc0d9fc"}, {4,16,"a3772176524a5b4a0574fe5f6c05cee6"},
        {4,17,"85dd67f59f93bf81d5111a77d7a4f0bf"}
    };
    for (size_t i = 0; i < sizeof kat / sizeof *kat; i++)
        if (!hexeq(seen[kat[i].v - 1][kat[i].n], kat[i].hex)) {
            printf("FAIL: brittle%d golden vector n=%d\n", kat[i].v, kat[i].n);
            bad = 1;
        }

    /* NULL is accepted for an empty message, and incremental hashing matches. */
    static const size_t chunks[] = {1, 2, 3, 15, 16, 17, 64, 200};
    for (int v = 0; v < 4; v++) {
        fs[v](NULL, 0, got);
        if (memcmp(got, seen[v][0], 16)) { printf("FAIL: brittle%d NULL empty input\n", v + 1); bad = 1; }
        for (size_t c = 0; c < sizeof chunks / sizeof *chunks; c++)
            for (size_t n = 0; n <= 200; n++) {
                bt_stream s;
                bt_stream_init(&s, v + 1);
                for (size_t off = 0; off < n;) {
                    size_t take = n - off < chunks[c] ? n - off : chunks[c];
                    bt_stream_update(&s, msg + off, take);
                    off += take;
                }
                bt_stream_final(&s, got);
                if (memcmp(got, seen[v][n], 16)) {
                    printf("FAIL: brittle%d stream n=%zu chunk=%zu\n", v + 1, n, chunks[c]);
                    bad = 1;
                }
            }
    }

    /* Flipping each interior byte changes the digest for this fixed message. */
    for (int v = 0; v < 4; v++)
        for (int i = 0; i < 33; i++) {
            msg[i] ^= 0x80;
            fs[v](msg, 33, got);
            msg[i] ^= 0x80;
            if (!memcmp(got, seen[v][33], 16)) { printf("FAIL: brittle%d ignored byte %d\n", v + 1, i); bad = 1; }
        }

    /* ---- AES-256 and brittle5 */
    uint8_t key256[32];
    for (int i = 0; i < 32; i++) key256[i] = (uint8_t)i;
    bt_key256 k256;
    bt_expand256(&k256, key256); /* FIPS-197 appendix C.3 */
    bt_encrypt_rk(k256.rk, 14, pt, ct);
    if (!hexeq(ct, "8ea2b7ca516745bfeafc49904b496089")) { printf("FAIL: AES-256 FIPS-197 C.3\n"); bad = 1; }
    const uint8_t k3[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
                            0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
    bt_expand256(&k256, k3); /* FIPS-197 appendix A.3: last round key */
    if (!hexeq(k256.rk + 224, "fe4890d1e6188d0b046df344706c631e")) { printf("FAIL: AES-256 key expansion\n"); bad = 1; }

    static uint8_t seen5[201][32];
    uint8_t got5[32];
    for (size_t n = 0; n <= 200; n++) {
        brittle5(msg, n, seen5[n]);
        for (size_t j = 0; j < n; j++)
            if (!memcmp(seen5[n], seen5[j], 32)) { printf("FAIL: brittle5 prefixes %zu, %zu collide\n", j, n); bad = 1; }
    }
    static const struct { int n; const char *hex; } kat5[] = {
        {0, "df2fd86b035d9d9535dcfe97ab04ffade4a0dce612a1989a65880f16813b6727"},
        {1, "dae9f2de184965d042481b3544a415b078c37c915ad8684cde4023bbebca85b6"},
        {15, "d5bfce99471d8d38acdc9ef0c49e198d32245706ea173f52772c10de3486282d"},
        {16, "2d55a752c4a70c060fadd6d09b4ec7988117f8946dee19b5c1c2be5a1f4d7582"},
        {17, "a15cac016d1edb07f2828b71f72c11bbd264779ed76e14f9e88f3776b6428676"},
        {33, "ec0e8c2debc92adf74587ea0a8631112eafaf6c5d3f3850f6b8ba9a656fdbf4f"},
    };
    for (size_t i = 0; i < sizeof kat5 / sizeof *kat5; i++)
        if (!hexeqn(seen5[kat5[i].n], 32, kat5[i].hex)) {
            printf("FAIL: brittle5 golden vector n=%d\n", kat5[i].n);
            bad = 1;
        }
    brittle5(NULL, 0, got5);
    if (memcmp(got5, seen5[0], 32)) { printf("FAIL: brittle5 NULL empty input\n"); bad = 1; }
    for (size_t c = 0; c < sizeof chunks / sizeof *chunks; c++)
        for (size_t n = 0; n <= 200; n++) {
            bt_stream s;
            bt_stream_init(&s, 5);
            for (size_t off = 0; off < n;) {
                size_t take = n - off < chunks[c] ? n - off : chunks[c];
                bt_stream_update(&s, msg + off, take);
                off += take;
            }
            bt_stream_final(&s, got5);
            if (memcmp(got5, seen5[n], 32)) { printf("FAIL: brittle5 stream n=%zu chunk=%zu\n", n, chunks[c]); bad = 1; }
        }
    for (int i = 0; i < 33; i++) {
        msg[i] ^= 0x80;
        brittle5(msg, 33, got5);
        msg[i] ^= 0x80;
        if (!memcmp(got5, seen5[33], 32)) { printf("FAIL: brittle5 ignored byte %d\n", i); bad = 1; }
    }

    /* challenge r1, solved: with one AES round, m enters linearly and g ^ h is
       constant, so the state depends only on the XOR of the two blocks */
    const char *iou = "I owe you $10. \nFrom: Tim Ball \n", *uoi = "I owe you $90. \nFrom: Tim Bill \n";
    uint8_t d1[32], d2[32];
    brittle5_rounds(1, iou, 32, d1), brittle5_rounds(1, uoi, 32, d2);
    if (memcmp(d1, d2, 32)) { printf("FAIL: 1-round brittle5 collision\n"); bad = 1; }
    brittle5(iou, 32, d1), brittle5(uoi, 32, d2);
    if (!memcmp(d1, d2, 32)) { printf("FAIL: full brittle5 collides on the 1-round pair\n"); bad = 1; }

    printf("%s: AES-128/256, golden vectors, resume, streaming, prefix and byte sensitivity, r1 collision\n", bad ? "FAIL" : "ok");
    return bad;
}
