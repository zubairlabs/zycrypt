#include <stdio.h>
#include <string.h>

#include "zycrypt.h"
#include "zycrypt_aes_gcm.h"

#include "../src/internal/zyc_gcm.h"
#include "../include/zycrypt_core.h"

int main(void) {
    /* Simple fixed key and nonce for testing */
    uint8_t key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };

    uint8_t nonce[12] = {
        0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
        0xa8,0xa9,0xaa,0xab
    };

    const char *msg = "Hello from ZyCrypt AES-GCM";
    size_t msg_len = strlen(msg);

    const char *aad_str = "ZyCrypt-AAD";
    const uint8_t *aad = (const uint8_t *)aad_str;
    size_t aad_len = strlen(aad_str);

    uint8_t ciphertext[256];
    uint8_t decrypted[256];
    uint8_t tag[16];

    int rc = zyc_aes256_gcm_encrypt(
        key,
        nonce, sizeof(nonce),
        aad, aad_len,
        (const uint8_t *)msg, msg_len,
        ciphertext,
        tag
    );

    if (rc != ZYC_OK) {
        printf("Encryption failed: rc=%d\n", rc);
        return 1;
    }

    rc = zyc_aes256_gcm_decrypt(
        key,
        nonce, sizeof(nonce),
        aad, aad_len,
        ciphertext, msg_len,
        tag,
        decrypted
    );

    if (rc != ZYC_OK) {
        printf("Decryption failed: rc=%d\n", rc);
        return 1;
    }

    if (memcmp(decrypted, msg, msg_len) != 0) {
        printf("Plaintext mismatch!\n");
        return 1;
    }

    /* Null-terminate for printing */
    decrypted[msg_len] = '\0';

    printf("AES-256-GCM self-test PASSED.\n");
    printf("Original : %s\n", msg);
    printf("Decrypted: %s\n", (char *)decrypted);

    /* Tamper with tag and ensure decryption fails */
    uint8_t bad_tag[16];
    memcpy(bad_tag, tag, 16);
    bad_tag[0] ^= 0x01;

    rc = zyc_aes256_gcm_decrypt(
        key,
        nonce, sizeof(nonce),
        aad, aad_len,
        ciphertext, msg_len,
        bad_tag,
        decrypted
    );

    if (rc != ZYC_ERR_AUTH) {
        printf("Tag tampering test FAILED (rc=%d)\n", rc);
        return 1;
    }

    printf("Tag tampering test PASSED.\n");
    return 0;
}
