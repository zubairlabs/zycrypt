#ifndef ZYCRYPT_AES_CTR_H
#define ZYCRYPT_AES_CTR_H

#include <stdint.h>
#include <stddef.h>
#include "zyc_aes_core.h"

typedef struct {
    zyc_aes256_ctx aes;
    uint8_t counter[16];
} zyc_aes256_ctr_ctx;

int zyc_aes256_ctr_init(
    zyc_aes256_ctr_ctx *ctx,
    const uint8_t key[32],
    const uint8_t counter[16]
);

void zyc_aes256_ctr_crypt(
    zyc_aes256_ctr_ctx *ctx,
    const uint8_t *in,
    uint8_t *out,
    size_t len
);

#endif
