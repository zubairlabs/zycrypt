#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../src/internal/zyc_aes_core.h"

/*
 * NIST AES-256 test vector (FIPS-197, C.3 AES-256):
 *
 * Key:
 *  000102030405060708090A0B0C0D0E0F
 *  101112131415161718191A1B1C1D1E1F
 *
 * Plaintext:
 *  00112233445566778899AABBCCDDEEFF
 *
 * Ciphertext:
 *  8EA2B7CA516745BFEAFC49904B496089
 */

int main(void) {
    uint8_t key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };

    uint8_t plaintext[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF
    };

    uint8_t expected[16] = {
        0x8E,0xA2,0xB7,0xCA,0x51,0x67,0x45,0xBF,
        0xEA,0xFC,0x49,0x90,0x4B,0x49,0x60,0x89
    };

    uint8_t out[16];

    zyc_aes256_ctx ctx;
    if (zyc_aes256_init(&ctx, key) != 0) {
        printf("zyc_aes256_init failed\n");
        return 1;
    }

    zyc_aes256_encrypt_block(&ctx, plaintext, out);

    if (memcmp(out, expected, 16) != 0) {
        printf("AES-256 block test FAILED.\n");
        printf("Got:     ");
        for (int i = 0; i < 16; i++) printf("%02X", out[i]);
        printf("\nExpect:  ");
        for (int i = 0; i < 16; i++) printf("%02X", expected[i]);
        printf("\n");
        return 1;
    }

    printf("AES-256 block test PASSED.\n");
    return 0;
}
