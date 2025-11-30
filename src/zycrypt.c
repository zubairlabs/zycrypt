#include "zycrypt.h"

void zycrypt_encrypt(const uint8_t *key, const uint8_t *plaintext, uint8_t *ciphertext, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ciphertext[i] = plaintext[i] ^ key[i % 32];  // simple XOR for v1 prototype
    }
}

void zycrypt_decrypt(const uint8_t *key, const uint8_t *ciphertext, uint8_t *plaintext, size_t len) {
    for (size_t i = 0; i < len; i++) {
        plaintext[i] = ciphertext[i] ^ key[i % 32];
    }
}
