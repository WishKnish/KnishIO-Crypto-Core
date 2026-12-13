/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * The 0.6.0 primitives of the default build on native targets (KCORE_AES_BACKEND=openssl): SHA-256,
 * SHA-384, HMAC-SHA-384, HKDF-SHA-384 and P-384 from OpenSSL 3.5 libcrypto through src/evp_extra.c,
 * on a private OSSL_LIB_CTX that loads only the default provider (like src/aes_gcm_openssl.c), so
 * a host process's own OpenSSL and its configuration are never involved. The default build reports
 * no indicator, so the one each operation returns is discarded.
 *
 * kcore_p384_generate draws its key from that context's DRBG (the default provider's, seeded from
 * the operating system); every other call here uses no randomness.
 */
#include "evp_extra.h"
#include "kcore_backend.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>

static CRYPTO_ONCE g_once = CRYPTO_ONCE_STATIC_INIT;
static OSSL_LIB_CTX *g_ctx;

static void init(void) {
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT | OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return;
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (ctx == NULL) return;
    if (OSSL_PROVIDER_load(ctx, "default") == NULL) {
        OSSL_LIB_CTX_free(ctx);
        ERR_clear_error();
        return;
    }
    g_ctx = ctx;
}

static int ready(void) { return CRYPTO_THREAD_run_once(&g_once, init) == 1 && g_ctx != NULL; }

int kb_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    int ind = -1;
    return ready() ? ke_sha(g_ctx, NULL, "SHA2-256", in, inlen, out, &ind) : -1;
}

int kb_sha384(const uint8_t *in, size_t inlen, uint8_t out[48]) {
    int ind = -1;
    return ready() ? ke_sha(g_ctx, NULL, "SHA2-384", in, inlen, out, &ind) : -1;
}

int kb_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[48]) {
    int ind = -1;
    return ready() ? ke_hmac_sha384(g_ctx, NULL, key, keylen, msg, msglen, out, &ind) : -1;
}

int kb_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info,
                   size_t infolen, uint8_t *out, size_t outlen) {
    int ind = -1;
    return ready() ? ke_hkdf_sha384(g_ctx, NULL, salt, saltlen, ikm, ikmlen, info, infolen, out, outlen, &ind) : -1;
}

int kb_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen,
                          uint32_t iterations, uint8_t *out, size_t outlen) {
    int ind = -1;
    return ready()
               ? ke_pbkdf2_hmac_sha256(g_ctx, NULL, password, passlen, salt, saltlen, iterations, out, outlen, &ind)
               : -1;
}

int kb_p384_generate(uint8_t pk[97], uint8_t sk[48]) {
    int ind = -1;
    return ready() ? ke_p384_generate(g_ctx, NULL, pk, sk, &ind) : -1;
}

int kb_p384_check_pk(const uint8_t pk[97]) {
    int ind = -1;
    return ready() ? ke_p384_check_pk(g_ctx, NULL, pk, &ind) : -1;
}

int kb_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48]) {
    int ind = -1;
    return ready() ? ke_p384_ecdh(g_ctx, NULL, sk, peer_pk, ss, &ind) : -1;
}

void kb_note_unapproved(void) {}
