/* AES-128/256 key schedules and encryption with the ARMv8 AES instructions,
   for the rho attacks' fast paths. Checked against brittle.h at startup. */
#ifndef BRITTLE_AES_NEON_H
#define BRITTLE_AES_NEON_H
#include <arm_neon.h>

static const uint8_t neon_rcon[10] = {1, 2, 4, 8, 16, 32, 64, 0x80, 0x1b, 0x36};

/* SubWord: AESE with a zero key on four copies of w; ShiftRows only swaps equal columns */
static inline uint32_t neon_subword(uint32_t w) {
    return vgetq_lane_u32(vreinterpretq_u32_u8(vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0))), 0);
}
static inline uint32_t neon_ror8(uint32_t t) { return (t >> 8) | (t << 24); }

static inline void neon_schedule128(const uint8_t key[16], uint8x16_t rk[11]) {
    uint32_t w[4];
    memcpy(w, key, 16);
    rk[0] = vld1q_u8(key);
    for (int r = 0; r < 10; r++) {
        uint32_t t = neon_ror8(neon_subword(w[3])) ^ neon_rcon[r];
        w[0] ^= t, w[1] ^= w[0], w[2] ^= w[1], w[3] ^= w[2];
        rk[r + 1] = vreinterpretq_u8_u32(vld1q_u32(w));
    }
}

static inline void neon_schedule256(const uint8_t key[32], uint8x16_t rk[15]) {
    uint32_t w[8];
    memcpy(w, key, 32);
    rk[0] = vld1q_u8(key), rk[1] = vld1q_u8(key + 16);
    for (int r = 0; r < 7; r++) {
        uint32_t t = neon_ror8(neon_subword(w[7])) ^ neon_rcon[r];
        w[0] ^= t, w[1] ^= w[0], w[2] ^= w[1], w[3] ^= w[2];
        rk[2 + 2 * r] = vreinterpretq_u8_u32(vld1q_u32(w));
        if (r == 6) break;
        t = neon_subword(w[3]);
        w[4] ^= t, w[5] ^= w[4], w[6] ^= w[5], w[7] ^= w[6];
        rk[3 + 2 * r] = vreinterpretq_u8_u32(vld1q_u32(w + 4));
    }
}

static inline uint8x16_t neon_enc128(const uint8x16_t rk[11], uint8x16_t s) {
    for (int r = 0; r < 9; r++) s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
    return veorq_u8(vaeseq_u8(s, rk[9]), rk[10]);
}
static inline uint8x16_t neon_enc256(const uint8x16_t rk[15], uint8x16_t s) {
    for (int r = 0; r < 13; r++) s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
    return veorq_u8(vaeseq_u8(s, rk[13]), rk[14]);
}
#endif
