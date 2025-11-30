#include "zycrypt_core.h"  // <-- This defines ZYC_ERR_*, ZYC_OK
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int zyc_random_bytes(uint8_t *out, size_t len) {
    if (!out || len == 0) return ZYC_ERR_ARG;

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
}
