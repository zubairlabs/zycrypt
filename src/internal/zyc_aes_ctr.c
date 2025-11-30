#include "zyc_aes_ctr.h"
#include "zyc_aes_core.h"
#include <string.h>

static void inc32_be(uint8_t ctr[16]) {
    uint32_t v =
        ((uint32_t)ctr[12] << 24) |
        ((uint32_t)ctr[13] << 16) |
        ((uint32_t)ctr[14] << 8 ) |
        ((uint32_t)ctr[15]);

    v++;

    ctr[12] = (uint8_t)(v >> 24);
    ctr[13] = (uint8_t)(v >> 16);
    ctr[14] = (uint8_t)(v >> 8);
    ctr[15] = (uint8_t)(v);
}

int zyc_aes256_ctr_init(zyc_aes256_ctr_ctx *ctx,
                        const uint8_t key[32],
                        const uint8_t counter[16]) {
    if (!ctx || !key || !counter) return -1;
    if (zyc_aes256_init(&ctx->aes, key) != 0) return -1;
    memcpy(ctx->counter, counter, 16);
    return 0;
}

void zyc_aes256_ctr_crypt(zyc_aes256_ctr_ctx *ctx,
                          const uint8_t *in,
                          uint8_t *out,
                          size_t len) {
    uint8_t keystream[16];
    size_t offset = 0;

    while (offset < len) {
        zyc_aes256_encrypt_block(&ctx->aes, ctx->counter, keystream);
        inc32_be(ctx->counter);

        size_t n = (len - offset < 16) ? (len - offset) : 16;

        for (size_t i = 0; i < n; i++) {
            out[offset + i] = in[offset + i] ^ keystream[i];
        }

        offset += n;
    }
}
