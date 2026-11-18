#include "zyc_gcm.h"
#include <string.h>

static void xor_block(uint8_t dst[16], const uint8_t src[16]) {
    for (int i = 0; i < 16; i++) dst[i] ^= src[i];
}

static void galois_mul(const uint8_t X[16],
                       const uint8_t Y[16],
                       uint8_t out[16]) {
    uint8_t Z[16] = {0};
    uint8_t V[16];
    memcpy(V, Y, 16);

    for (int i = 0; i < 128; i++) {
        int bit = (X[i >> 3] >> (7 - (i & 7))) & 1;
        if (bit) xor_block(Z, V);

        int lsb = V[15] & 1;
        for (int j = 15; j > 0; j--) {
            V[j] = (V[j] >> 1) | ((V[j - 1] & 1) << 7);
        }
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xE1;
    }

    memcpy(out, Z, 16);
}

static void ghash_update(uint8_t Y[16],
                         const uint8_t H[16],
                         const uint8_t *data,
                         size_t len) {
    while (len >= 16) {
        xor_block(Y, data);
        galois_mul(Y, H, Y);
        data += 16;
        len -= 16;
    }

    if (len > 0) {
        uint8_t tmp[16] = {0};
        memcpy(tmp, data, len);
        xor_block(Y, tmp);
        galois_mul(Y, H, Y);
    }
}

void zyc_gcm_ghash(const uint8_t H[16],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *cipher, size_t c_len,
                   uint8_t out[16]) {

    uint8_t Y[16] = {0};

    /* AAD */
    ghash_update(Y, H, aad, aad_len);

    /* Ciphertext */
    ghash_update(Y, H, cipher, c_len);

    /* Length block */
    uint8_t L[16] = {0};
    uint64_t aad_bits = (uint64_t)aad_len * 8;
    uint64_t c_bits   = (uint64_t)c_len  * 8;

    /* SP 800-38D encodes len(A) || len(C), both as 64-bit big-endian. */
    L[0]  = (aad_bits >> 56) & 0xFF;
    L[1]  = (aad_bits >> 48) & 0xFF;
    L[2]  = (aad_bits >> 40) & 0xFF;
    L[3]  = (aad_bits >> 32) & 0xFF;
    L[4]  = (aad_bits >> 24) & 0xFF;
    L[5]  = (aad_bits >> 16) & 0xFF;
    L[6]  = (aad_bits >> 8 ) & 0xFF;
    L[7]  = (aad_bits      ) & 0xFF;

    L[8]  = (c_bits >> 56) & 0xFF;
    L[9]  = (c_bits >> 48) & 0xFF;
    L[10] = (c_bits >> 40) & 0xFF;
    L[11] = (c_bits >> 32) & 0xFF;
    L[12] = (c_bits >> 24) & 0xFF;
    L[13] = (c_bits >> 16) & 0xFF;
    L[14] = (c_bits >> 8 ) & 0xFF;
    L[15] = (c_bits      ) & 0xFF;

    xor_block(Y, L);
    galois_mul(Y, H, Y);

    memcpy(out, Y, 16);
}
