#ifndef ZYCRYPT_CORE_H
#define ZYCRYPT_CORE_H

#include <stdint.h>
#include <stddef.h>

#define ZYC_OK              0
#define ZYC_ERR_GENERIC    -1
#define ZYC_ERR_ARG        -2
#define ZYC_ERR_RANDOM     -3
#define ZYC_ERR_CRYPTO     -4
#define ZYC_ERR_AUTH       -5

#ifdef __cplusplus
extern "C" {
#endif

/* OS-secure random bytes */
int  zyc_random_bytes(uint8_t *out, size_t len);

/* Secure memory wipe */
void zyc_secure_wipe(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ZYCRYPT_CORE_H */
