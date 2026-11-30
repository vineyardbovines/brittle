/* rho4 — generic birthday collision on brittle4 truncated to BITS bits.
 *
 *   rho4 [BITS [A B]]   (default 64; A, B: save the colliding messages)
 *
 * We have no structural attack on brittle4, so this is the attack that works on
 * every hash: Pollard's rho with distinguished points (van Oorschot–Wiener),
 * on every core. Walk x -> trunc(brittle4(msg(x))) from random starts; a chain
 * ends at a point whose low bits are zero, and two chains ending at the same
 * point have merged, so re-walking them finds a collision. About 1.25 * 2^(BITS/2)
 * hashes and almost no memory.
 *
 * Each BITS+2 costs twice the time. Full 128-bit brittle4 would take 2^32 times
 * as long as BITS=64. The engine is in rho.h.
 */
#include "../brittle.h"

#define RHO_TOOL "rho4"
#define RHO_HASH "brittle4"
#define RHO_DIGEST_LEN 16

static uint8_t X0[16]; /* IV ^ ctr_0, the first compression input */

static void rho_ref(const uint8_t msg[15], uint8_t *digest) { brittle4(msg, 15, digest); }

static void x0_init(void) {
    uint8_t c[16];
    bt_ctr(c, 0, "brittle4");
    for (int i = 0; i < 16; i++) X0[i] = brittle4_iv[i] ^ c[i];
}

#if defined(__ARM_FEATURE_AES) && !defined(BRITTLE_PORTABLE)
#include "aes_neon.h"
static uint8x16_t KF[11]; /* the finalization key's schedule, computed once */

static void rho_fast_init(void) {
    x0_init();
    neon_schedule128((const uint8_t *)"brittle4 finale!", KF);
}
static inline bt_u128 rho_fast(const uint8_t b[16]) {
    uint8x16_t rk[11];
    neon_schedule128(b, rk);
    uint8x16_t x = vld1q_u8(X0), h = veorq_u8(neon_enc128(rk, x), x);
    h = veorq_u8(h, vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(15), vcreate_u64(0))));
    h = veorq_u8(neon_enc128(KF, h), h);
    bt_u128 r;
    vst1q_u8((uint8_t *)&r, h);
    return r;
}
#else
static bt_key KF;
static void rho_fast_init(void) {
    x0_init();
    bt_expand(&KF, (const uint8_t *)"brittle4 finale!");
}
static inline bt_u128 rho_fast(const uint8_t b[16]) {
    uint8_t h[16];
    bt_dm(b, X0, h);
    h[0] ^= 15;
    bt_dm_k(&KF, h, h);
    return bt_load128(h);
}
#endif

#include "rho.h"

int main(int argc, char **argv) { return rho_main(argc, argv); }
