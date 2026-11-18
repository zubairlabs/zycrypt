#include "zycrypt_core.h"        /* ZYC_OK, ZYC_ERR_* */
#include "zycrypt_aes_gcm.h"     /* public AEAD API */

#include "internal/zyc_aes_core.h"  /* zyc_aes256_ctx, zyc_aes256_init, zyc_aes256_encrypt_block */
#include "internal/zyc_aes_ctr.h"   /* zyc_aes256_ctr_ctx, zyc_aes256_ctr_init, zyc_aes256_ctr_crypt */
#include "internal/zyc_gcm.h"       /* zyc_gcm_ghash */

#include <string.h>

/* Increment last 32 bits (big-endian) of counter. */
static void inc32(uint8_t counter[16]) {
    uint32_t v =
        ((uint32_t)counter[12] << 24) |
        ((uint32_t)counter[13] << 16) |
        ((uint32_t)counter[14] << 8)  |
        ((uint32_t)counter[15]);

    v++;

    counter[12] = (uint8_t)(v >> 24);
    counter[13] = (uint8_t)(v >> 16);
    counter[14] = (uint8_t)(v >> 8);
    counter[15] = (uint8_t)(v);
}

/* Constant-time tag compare. Returns 1 if equal, 0 otherwise. */
static int ct_eq16(const uint8_t a[16], const uint8_t b[16]) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0);
}

int zyc_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
) {
    if (!key || !nonce || !tag ||
        (!aad && aad_len > 0) ||
        (!plaintext && pt_len > 0) ||
        (!ciphertext && pt_len > 0)) {
        return ZYC_ERR_ARG;
    }

    zyc_aes256_ctx aes;
    if (zyc_aes256_init(&aes, key) != 0) {
        return ZYC_ERR_ARG;
    }

    /* H = AES_K(0^128) */
    uint8_t H[16] = {0};
    zyc_aes256_encrypt_block(&aes, H, H);

    /* Compute J0 */
    uint8_t J0[16];
    if (nonce_len == 12) {
        /* J0 = nonce || 0x00000001 */
        memcpy(J0, nonce, 12);
        J0[12] = 0x00;
        J0[13] = 0x00;
        J0[14] = 0x00;
        J0[15] = 0x01;
    } else {
        /* J0 = GHASH(H, "", nonce) */
        zyc_gcm_ghash(H,
                      NULL, 0,
                      nonce, nonce_len,
                      J0);
    }

    /* Encrypt: CTR mode starting from J0+1 */
    uint8_t ctr[16];
    memcpy(ctr, J0, 16);
    inc32(ctr);

    if (pt_len > 0 && plaintext) {
        zyc_aes256_ctr_ctx ctr_ctx;
        if (zyc_aes256_ctr_init(&ctr_ctx, key, ctr) != 0) {
            return ZYC_ERR_ARG;
        }
        zyc_aes256_ctr_crypt(&ctr_ctx, plaintext, ciphertext, pt_len);
    }

    /* GHASH over AAD and ciphertext */
    uint8_t S[16];
    zyc_gcm_ghash(H, aad, aad_len, ciphertext, pt_len, S);

    /* tag = E(K, J0) xor S */
    uint8_t E_J0[16];
    zyc_aes256_encrypt_block(&aes, J0, E_J0);
    for (int i = 0; i < 16; i++) {
        tag[i] = (uint8_t)(E_J0[i] ^ S[i]);
    }

    zyc_secure_wipe(&aes, sizeof(aes));
    zyc_secure_wipe(H, sizeof(H));
    zyc_secure_wipe(J0, sizeof(J0));
    zyc_secure_wipe(ctr, sizeof(ctr));
    zyc_secure_wipe(S, sizeof(S));
    zyc_secure_wipe(E_J0, sizeof(E_J0));

    return ZYC_OK;
}

int zyc_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[16],
    uint8_t *plaintext
) {
    if (!key || !nonce || !tag ||
        (!aad && aad_len > 0) ||
        (!ciphertext && ct_len > 0) ||
        (!plaintext && ct_len > 0)) {
        return ZYC_ERR_ARG;
    }

    zyc_aes256_ctx aes;
    if (zyc_aes256_init(&aes, key) != 0) {
        return ZYC_ERR_ARG;
    }

    /* H = AES_K(0^128) */
    uint8_t H[16] = {0};
    zyc_aes256_encrypt_block(&aes, H, H);

    /* Compute J0 same as in encrypt */
    uint8_t J0[16];
    if (nonce_len == 12) {
        memcpy(J0, nonce, 12);
        J0[12] = 0x00;
        J0[13] = 0x00;
        J0[14] = 0x00;
        J0[15] = 0x01;
    } else {
        zyc_gcm_ghash(H,
                      NULL, 0,
                      nonce, nonce_len,
                      J0);
    }

    /* Compute GHASH and expected tag first */
    uint8_t S[16];
    zyc_gcm_ghash(H, aad, aad_len, ciphertext, ct_len, S);

    uint8_t E_J0[16];
    zyc_aes256_encrypt_block(&aes, J0, E_J0);

    uint8_t expected_tag[16];
    for (int i = 0; i < 16; i++) {
        expected_tag[i] = (uint8_t)(E_J0[i] ^ S[i]);
    }

    if (!ct_eq16(expected_tag, tag)) {
        /* Authentication failed; do not decrypt into caller buffer */
        zyc_secure_wipe(&aes, sizeof(aes));
        zyc_secure_wipe(H, sizeof(H));
        zyc_secure_wipe(J0, sizeof(J0));
        zyc_secure_wipe(S, sizeof(S));
        zyc_secure_wipe(E_J0, sizeof(E_J0));
        zyc_secure_wipe(expected_tag, sizeof(expected_tag));
        return ZYC_ERR_AUTH;
    }

    /* Tag is valid, proceed to decrypt using CTR starting from J0+1 */
    uint8_t ctr[16];
    memcpy(ctr, J0, 16);
    inc32(ctr);

    if (ct_len > 0) {
        zyc_aes256_ctr_ctx ctr_ctx;
        if (zyc_aes256_ctr_init(&ctr_ctx, key, ctr) != 0) {
            zyc_secure_wipe(&aes, sizeof(aes));
            zyc_secure_wipe(H, sizeof(H));
            zyc_secure_wipe(J0, sizeof(J0));
            zyc_secure_wipe(S, sizeof(S));
            zyc_secure_wipe(E_J0, sizeof(E_J0));
            zyc_secure_wipe(expected_tag, sizeof(expected_tag));
            zyc_secure_wipe(ctr, sizeof(ctr));
            return ZYC_ERR_ARG;
        }
        zyc_aes256_ctr_crypt(&ctr_ctx, ciphertext, plaintext, ct_len);
        zyc_secure_wipe(&ctr_ctx, sizeof(ctr_ctx));
    }

    zyc_secure_wipe(&aes, sizeof(aes));
    zyc_secure_wipe(H, sizeof(H));
    zyc_secure_wipe(J0, sizeof(J0));
    zyc_secure_wipe(S, sizeof(S));
    zyc_secure_wipe(E_J0, sizeof(E_J0));
    zyc_secure_wipe(expected_tag, sizeof(expected_tag));
    zyc_secure_wipe(ctr, sizeof(ctr));

    return ZYC_OK;
}
