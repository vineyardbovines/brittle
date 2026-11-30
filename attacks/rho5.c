/* rho5 — generic birthday collision on brittle5 truncated to BITS bits.
 *
 *   rho5 [BITS [A B]]   (default 64; A, B: save the colliding messages)
 *
 * The truncation challenges: BITS = 64, 80, 96 are tiers t64, t80, t96.
 * Same engine as rho4 (rho.h); only the hash is different. A one-block
 * brittle5 message costs two AES-256 key schedules and three encryptions here
 * (the finalization's second half isn't in the first 16 bytes).
 */
#include "../brittle.h"

#define RHO_TOOL "rho5"
#define RHO_HASH "brittle5"
#define RHO_DIGEST_LEN 32

static uint8_t X0[16], Y0[16]; /* first block's x = IV_g ^ ctr_0, and x ^ c */

static void rho_ref(const uint8_t msg[15], uint8_t *digest) { brittle5(msg, 15, digest); }

static void xy_init(void) {
    uint8_t d[16];
    bt_ctr(d, 0, "brittle5");
    for (int i = 0; i < 16; i++) X0[i] = brittle5_iv[i] ^ d[i], Y0[i] = X0[i] ^ brittle5_c[i];
}

#if defined(__ARM_FEATURE_AES) && !defined(BRITTLE_PORTABLE)
#include "aes_neon.h"
static uint8x16_t FIN, LEN15;

static void rho_fast_init(void) {
    xy_init();
    FIN = vld1q_u8(brittle5_fin);
    LEN15 = vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(15), vcreate_u64(0)));
}
static inline bt_u128 rho_fast(const uint8_t b[16]) {
    uint8_t key[32];
    uint8x16_t rk[15];
    memcpy(key, brittle5_iv + 16, 16); /* K = h_IV || block */
    memcpy(key + 16, b, 16);
    neon_schedule256(key, rk);
    uint8x16_t x = vld1q_u8(X0), y = vld1q_u8(Y0);
    uint8x16_t g = veorq_u8(neon_enc256(rk, x), x), h = veorq_u8(neon_enc256(rk, y), y);
    vst1q_u8(key, h); /* finalization: K = h || L, x = g ^ "brittle5 finale!" */
    vst1q_u8(key + 16, LEN15);
    neon_schedule256(key, rk);
    x = veorq_u8(g, FIN);
    g = veorq_u8(neon_enc256(rk, x), x);
    bt_u128 r;
    vst1q_u8((uint8_t *)&r, g);
    return r;
}
#else
static void rho_fast_init(void) { xy_init(); }
static inline bt_u128 rho_fast(const uint8_t b[16]) {
    uint8_t s[32], d[16];
    memcpy(s, brittle5_iv, 32);
    bt_ctr(d, 0, "brittle5");
    brittle5_compress(BRITTLE5_ROUNDS, s, b, d);
    brittle5_finish(BRITTLE5_ROUNDS, s, 15, s);
    return bt_load128(s);
}
#endif

#include "rho.h"

int main(int argc, char **argv) { return rho_main(argc, argv); }
