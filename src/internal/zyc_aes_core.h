#ifndef ZYC_AES_CORE_H
#define ZYC_AES_CORE_H

#include <stdint.h>
#include <stddef.h>

/* AES-256 context: 4 * (Nr+1) = 60 32-bit words */
typedef struct {
    uint32_t round_keys[60];
    int nr;  /* number of rounds, 14 for AES-256 */
} zyc_aes256_ctx;

/* Initialize AES-256 context with a 32-byte key.
 * Returns 0 on success, non-zero on error.
 */
int zyc_aes256_init(zyc_aes256_ctx *ctx, const uint8_t key[32]);

/* Encrypt a single 16-byte block using AES-256. */
void zyc_aes256_encrypt_block(
    const zyc_aes256_ctx *ctx,
    const uint8_t in[16],
    uint8_t out[16]
);

#endif /* ZYC_AES_CORE_H */
