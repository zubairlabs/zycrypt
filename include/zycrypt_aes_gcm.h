#ifndef ZYCRYPT_AES_GCM_H
#define ZYCRYPT_AES_GCM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* AES-256-GCM Authenticated Encryption */

/*
 * Encrypt:
 *   key        32 bytes
 *   nonce      variable length (typically 12)
 *   nonce_len  length of nonce
 *   aad        additional authenticated data
 *   aad_len    length of AAD
 *   plaintext  input plaintext
 *   pt_len     plaintext length
 *   ciphertext output buffer (same length as plaintext)
 *   tag        16-byte authentication tag
 *
 * Returns ZYC_OK on success.
 */
int zyc_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
);

/*
 * Decrypt:
 *   key, nonce, nonce_len, aad, ciphertext, ct_len, tag (same as encrypt)
 *   plaintext output buffer
 *
 * Returns:
 *   ZYC_OK        → authentication success, plaintext written
 *   ZYC_ERR_AUTH  → tag mismatch (tampering detected)
 */
int zyc_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[16],
    uint8_t *plaintext
);

#ifdef __cplusplus
}
#endif

#endif /* ZYCRYPT_AES_GCM_H */
