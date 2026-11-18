#include "zycrypt_core.h"

#include <stdint.h>

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
#else
#include <errno.h>
#include <fcntl.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#include <unistd.h>
#endif

int zyc_random_bytes(uint8_t *out, size_t len) {
    if (!out && len > 0) return ZYC_ERR_ARG;
    if (len == 0) return ZYC_OK;

#if defined(_WIN32)
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0
        ? ZYC_OK
        : ZYC_ERR_RANDOM;
#else
#if defined(__linux__)
    size_t total = 0;
    while (total < len) {
        ssize_t n = getrandom(out + total, len - total, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        total += (size_t)n;
    }

    if (total == len) {
        return ZYC_OK;
    }
#endif

    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return ZYC_ERR_RANDOM;

    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, out + total, len - total);
        if (n <= 0) {
            if (errno == EINTR) continue;
            close(fd);
            return ZYC_ERR_RANDOM;
        }
        total += (size_t)n;
    }

    close(fd);
    return ZYC_OK;
#endif
}
