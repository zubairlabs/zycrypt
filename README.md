# ZyCrypt  
### A Minimal, Fast, Modern AES-256-GCM Cryptography Library in C

ZyCrypt is a lightweight, dependency-free cryptography library written in C, providing a clean and secure implementation of:

- **AES-256 Block Cipher (ECB — internal only)**
- **AES-256-CTR Mode**
- **AES-256-GCM (AEAD)** — authenticated encryption with additional data
- **Secure Wipe & OS-Random Utilities**

The goal of ZyCrypt is to offer a **small, auditable, high-performance crypto core** suitable for embedded devices, security tools, and high-performance applications.

---

## Features

- **AES-256 Block Cipher**  
  Full key schedule + 14-round encryption.

- **AES-256-CTR Stream Encryption**  
  Fast, parallelizable stream cipher mode.

- **AES-256-GCM (AEAD)**  
  Authenticated encryption ensuring both confidentiality and integrity.

- **Secure Memory Wipe**  
  Constant-time memory clearing.

- **Cryptographically Secure Random Bytes**  
  Uses OS entropy sources (`/dev/urandom`, `getrandom()`, or Windows CryptoAPI).

- **Zero Dependencies**  
  Pure ANSI C11.

- **Self-Tests Included**  
  KATs (Known Answer Tests) for AES-256 and AES-GCM.

---

## Directory Structure

```bash
include/
zycrypt.h # Unified public API header
zycrypt_core.h # Errors, wipe, random
zycrypt_aes_gcm.h # Public AES-GCM AEAD API
zycrypt_version.h # Version info

src/
core/
zyc_random.c
zyc_wipe.c
zyc_util.c

internal/              # Internal (private) crypto primitives
    zyc_aes_core.c / .h
    zyc_aes_ctr.c  / .h
    zyc_gcm.c      / .h

aead/
    zyc_aes256_gcm.c  # High-level AES-GCM implementation

zycrypt.c             # Version, initialization (future)


tests/
test_aes_core.c
test_aes_ctr.c
test_aes_gcm.c
test_basic.c
```

---

## Building ZyCrypt

ZyCrypt uses CMake.

```bash
mkdir build && cd build
cmake ..
make -j4


Running tests:

./test_aes_core
./test_aes_gcm


Expected output:

AES-256 block test PASSED.
AES-256-GCM self-test PASSED.
Tag tampering test PASSED.
```

Usage Example (AES-256-GCM)

```bash
#include "zycrypt.h"

uint8_t key[32] = {0};
uint8_t nonce[12] = {0};

const char *msg = "Hello from ZyCrypt!";
size_t msg_len = strlen(msg);

uint8_t ciphertext[256];
uint8_t decrypted[256];
uint8_t tag[16];

/* Encrypt */
zyc_aes256_gcm_encrypt(
    key,
    nonce, sizeof(nonce),
    NULL, 0,               // no AAD
    (uint8_t*)msg, msg_len,
    ciphertext,
    tag
);

/* Decrypt */
int rc = zyc_aes256_gcm_decrypt(
    key,
    nonce, sizeof(nonce),
    NULL, 0,
    ciphertext, msg_len,
    tag,
    decrypted
);

if (rc == ZYC_OK) {
    printf("Decrypted: %s\n", decrypted);
}
```

Public API Summary
AES-256-GCM

```bash
int zyc_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad,   size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
);

int zyc_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad,   size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[16],
    uint8_t *plaintext
);

Core
int  zyc_random_bytes(uint8_t *out, size_t len);
void zyc_secure_wipe(void *ptr, size_t len);
```

Security Notes

ZyCrypt is built for real-world encryption use, but not yet formally audited.
Recommendations:

Always use random 96-bit nonces for AES-GCM.
Never reuse the same key+nonce combination.
For long-term secure storage, pair with:
Key derivation (PBKDF2, Argon2, scrypt)
HMAC-based key splitting if needed.

License

ZyCrypt is released under the Apache License 2.0, suitable for commercial and open-source projects.

Roadmap

 AES-128/192 support
 XChaCha20-Poly1305 module
 SHA-256 / SHA-512
 HKDF + PBKDF2
 Ed25519 signatures
 WASM build
 Hardware acceleration backend (AES-NI)

Author

Zubair Labs / ZyroByte
High-performance security software and AI systems.
GitHub: https://github.com/zubairlabs