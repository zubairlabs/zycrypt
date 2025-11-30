#include <stdio.h>
#include <stdint.h>
#include "../include/zycrypt.h"

int main() {
    uint8_t key[32] = {1,2,3};
    uint8_t plaintext[] = "HELLO WORLD";
    uint8_t encrypted[32];
    uint8_t decrypted[32];

    zycrypt_encrypt(key, plaintext, encrypted, 11);
    zycrypt_decrypt(key, encrypted, decrypted, 11);

    printf("Original:  %s\n", plaintext);
    printf("Decrypted: %s\n", decrypted);

    return 0;
}
