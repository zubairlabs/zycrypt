# ZyCrypt

Minimal AES-256-GCM cryptography library in C.

ZyCrypt is a lightweight, dependency-free cryptography library written in C, providing a focused, auditable implementation of:

- **AES-256 block cipher** for internal primitive use
- **AES-256-CTR mode**
- **AES-256-GCM (AEAD)**
- **Secure wipe and OS-backed random utilities**

The goal is to provide a small, reusable crypto core for applications that need modern symmetric encryption without a large dependency stack.

## Features

- **AES-256-GCM AEAD**
  Authenticated encryption with associated data for confidentiality and integrity.
- **AES-256-CTR**
  Stream-style encryption built on the same AES-256 core.
- **Secure random bytes**
  Uses platform entropy sources such as `getrandom()`, `/dev/urandom`, or Windows CNG.
- **Secure memory wipe**
  Best-effort clearing of sensitive buffers.
- **No external dependencies**
  Pure C11 with a small CMake build.
- **Self-tests**
  Includes AES core, CTR, and GCM tests, including a NIST GCM known-answer vector.

## Project Layout

```text
include/
  zycrypt.h
  zycrypt_aes_gcm.h
  zycrypt_core.h
  zycrypt_version.h

src/
  aead/
    zyc_aes256_gcm.c
  core/
    zyc_random.c
    zyc_util.c
    zyc_wipe.c
  internal/
    zyc_aes_core.c
    zyc_aes_core.h
    zyc_aes_ctr.c
    zyc_aes_ctr.h
    zyc_gcm.c
    zyc_gcm.h

tests/
  test_aes_core.c
  test_aes_ctr.c
  test_aes_gcm.c
```

## Build

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

On multi-config generators such as Visual Studio:

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Usage

```c
#include "zycrypt.h"

uint8_t key[32] = {0};
uint8_t nonce[12] = {0};
const uint8_t msg[] = "Hello from ZyCrypt!";
size_t msg_len = sizeof(msg) - 1;

uint8_t ciphertext[256];
uint8_t plaintext[256];
uint8_t tag[16];

int rc = zyc_aes256_gcm_encrypt(
    key,
    nonce, sizeof(nonce),
    NULL, 0,
    msg, msg_len,
    ciphertext,
    tag
);

if (rc == ZYC_OK) {
    rc = zyc_aes256_gcm_decrypt(
        key,
        nonce, sizeof(nonce),
        NULL, 0,
        ciphertext, msg_len,
        tag,
        plaintext
    );
}
```

## Public API

```c
int zyc_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
);

int zyc_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[16],
    uint8_t *plaintext
);

int  zyc_random_bytes(uint8_t *out, size_t len);
void zyc_secure_wipe(void *ptr, size_t len);
```

## Security Notes

ZyCrypt is intended for real-world use, but it has not been formally audited.

- Use a unique nonce for every AES-GCM encryption under the same key.
- Prefer 96-bit nonces for AES-GCM.
- Treat `ZYC_ERR_AUTH` as an integrity failure and discard the message.
- For password-based encryption, derive keys first with Argon2, scrypt, or PBKDF2.

## Packaging

The CMake build installs the static library and public headers. Before publishing the repository, add a top-level `LICENSE` file that matches the intended Apache-2.0 release.

## Roadmap

- AES-128/192 support
- XChaCha20-Poly1305
- HKDF and PBKDF2
- SHA-256 / SHA-512
- Hardware acceleration backends such as AES-NI
- WASM build support
