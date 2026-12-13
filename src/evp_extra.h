/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * OpenSSL 3.5 implementations of the 0.6.0 primitives (src/evp_extra.c), shared by the default build
 * (src/backend_native_evp.c: a private default-provider library context, no property query) and the
 * FIPS build (src/backend_ossl.c: the module's library context, "provider=fips"). Each returns 0 or
 * -1 and stores the operation's approved-service indicator in *ind (1, 0, or -1 when it cannot be
 * read, which is always the case with the default provider). On -1 the error queue is cleared.
 */
#ifndef KCORE_EVP_EXTRA_H
#define KCORE_EVP_EXTRA_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

/* name: "SHA2-256" (out 32 bytes) or "SHA2-384" (out 48 bytes). */
int ke_sha(OSSL_LIB_CTX *ctx, const char *propq, const char *name, const uint8_t *in, size_t inlen, uint8_t *out,
           int *ind);
int ke_hmac_sha384(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *key, size_t keylen, const uint8_t *msg,
                   size_t msglen, uint8_t out[48], int *ind);
int ke_hkdf_sha384(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *salt, size_t saltlen, const uint8_t *ikm,
                   size_t ikmlen, const uint8_t *info, size_t infolen, uint8_t *out, size_t outlen, int *ind);
int ke_pbkdf2_hmac_sha256(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *password, size_t passlen,
                          const uint8_t *salt, size_t saltlen, uint32_t iterations, uint8_t *out, size_t outlen,
                          int *ind);
int ke_p384_generate(OSSL_LIB_CTX *ctx, const char *propq, uint8_t pk[97], uint8_t sk[48], int *ind);
int ke_p384_check_pk(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t pk[97], int *ind);
int ke_p384_ecdh(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t sk[48], const uint8_t peer_pk[97],
                 uint8_t ss[48], int *ind);

#endif /* KCORE_EVP_EXTRA_H */
