#ifndef ZYCRYPT_GCM_H
#define ZYCRYPT_GCM_H

#include <stdint.h>
#include <stddef.h>

/* Compute GHASH(H, A, C) as defined in NIST SP 800-38D.
 * H  : hash subkey (16 bytes) = AES_K(0^128)
 * aad: additional authenticated data (can be NULL if aad_len == 0)
 * ciphertext: ciphertext data (can be NULL if ct_len == 0)
 * out: 16-byte authentication value
 */
void zyc_gcm_ghash(
    const uint8_t H[16],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    uint8_t out[16]
);

#endif /* ZYCRYPT_GCM_H */
