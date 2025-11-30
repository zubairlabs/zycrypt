#ifndef ZYCRYPT_H
#define ZYCRYPT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------
   Public ZyCrypt API

   This header only exposes safe, stable, high-level interfaces.
   Internal block cipher headers (AES core, CTR, GHASH, etc.)
   are intentionally NOT exposed.
   ------------------------------------------------------------------*/

/* Core utilities: random, wipe, error codes */
#include "zycrypt_core.h"

/* High-level AEAD: AES-256-GCM */
#include "zycrypt_aes_gcm.h"

/* Optional: version macros */
#include "zycrypt_version.h"

#ifdef __cplusplus
}
#endif

#endif /* ZYCRYPT_H */
