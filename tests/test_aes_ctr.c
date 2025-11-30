#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../src/internal/zyc_aes_core.h"
#include "../src/internal/zyc_aes_ctr.h"

/*
 * Simple sanity test for AES-256-CTR:
 *  - We encrypt, then decrypt, and check we get the original back.
 *  - This isn't a NIST vector yet, but enough to verify basic correctness.
 */

int main(void) {
    uint8_t key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };

    /* 16-byte initial counter (for now just 0..0F) */
    uint8_t ctr0[16] = {
        0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x01
    };

    const char *msg = "Hello from ZyCrypt AES-CTR!";
    size_t msg_len = strlen(msg);

    uint8_t plaintext[128];
    uint8_t ciphertext[128];
    uint8_t decrypted[128];

    memcpy(plaintext, msg, msg_len);

    /* Encrypt */
    zyc_aes256_ctr_ctx enc_ctx;
    if (zyc_aes256_ctr_init(&enc_ctx, key, ctr0) != 0) {
        printf("zyc_aes256_ctr_init (encrypt) failed\n");
        return 1;
    }

    zyc_aes256_ctr_crypt(&enc_ctx, plaintext, ciphertext, msg_len);

    /* Decrypt (same function, new ctx with same key+ctr) */
    zyc_aes256_ctr_ctx dec_ctx;
    if (zyc_aes256_ctr_init(&dec_ctx, key, ctr0) != 0) {
        printf("zyc_aes256_ctr_init (decrypt) failed\n");
        return 1;
    }

    zyc_aes256_ctr_crypt(&dec_ctx, ciphertext, decrypted, msg_len);

    if (memcmp(plaintext, decrypted, msg_len) != 0) {
        printf("AES-256-CTR test FAILED.\n");
        printf("Plain:  %s\n", msg);
        decrypted[msg_len] = '\0';
        printf("Dec:    %s\n", decrypted);
        return 1;
    }

    decrypted[msg_len] = '\0';
    printf("AES-256-CTR test PASSED.\n");
    printf("Plain:  %s\n", decrypted);
    return 0;
}
