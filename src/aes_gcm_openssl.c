/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * AES-256-GCM for the default build on native targets (KCORE_AES_BACKEND=openssl): OpenSSL 3.5
 * libcrypto, linked in statically with its symbols kept out of libkcore's exports
 * (cmake/KcoreOpenSSL.cmake). The cipher "AES-256-GCM" is fetched once from a private
 * OSSL_LIB_CTX that loads only the default provider, so a host process's own OpenSSL and its
 * configuration are never involved, and the provider's AES-NI / ARMv8 AES / vpaes code is used.
 *
 * The IV is always explicit: kcore_random's (or a test hook's) 12 bytes. libcrypto's own DRBG is
 * linked but never asked for anything, so kcore keeps one audited random source.
 *
 * open decrypts into a scratch buffer it allocates and copies to pt only after
 * EVP_DecryptFinal_ex verified the tag; the scratch is wiped and freed either way. seal writes into
 * out and zero-fills it if libcrypto fails part-way (allocation failure; never with valid input).
 */
#include "kcore_backend.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <stdlib.h>

static CRYPTO_ONCE g_once = CRYPTO_ONCE_STATIC_INIT;
static OSSL_LIB_CTX *g_ctx;
static EVP_CIPHER *g_gcm;

static void init(void) {
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT | OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return;
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (ctx == NULL) return;
    if (OSSL_PROVIDER_load(ctx, "default") == NULL) {
        OSSL_LIB_CTX_free(ctx);
        ERR_clear_error();
        return;
    }
    g_gcm = EVP_CIPHER_fetch(ctx, "AES-256-GCM", NULL);
    if (g_gcm == NULL) {
        OSSL_LIB_CTX_free(ctx);
        ERR_clear_error();
        return;
    }
    g_ctx = ctx;
}

static int ready(void) { return CRYPTO_THREAD_run_once(&g_once, init) == 1 && g_gcm != NULL; }

int kb_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                      const uint8_t iv[12], uint8_t *out) {
    uint8_t niv[12];
    int n = 0;
    int rc = -1;
    /* include/kcore.h caps both at 1 GiB; the EVP interface counts in int. */
    if (aadlen > INT_MAX || ptlen > INT_MAX || !ready()) return -1;
    if (iv == NULL) {
        if (kb_random(niv, sizeof niv) != 0) return -1;
        iv = niv;
    }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c == NULL || EVP_EncryptInit_ex2(c, g_gcm, key, iv, NULL) != 1) goto done;
    if (aadlen != 0 && EVP_EncryptUpdate(c, NULL, &n, aad, (int)aadlen) != 1) goto done;
    if (ptlen != 0 && (EVP_EncryptUpdate(c, out + 12, &n, pt, (int)ptlen) != 1 || (size_t)n != ptlen)) goto fail;
    if (EVP_EncryptFinal_ex(c, out + 12 + ptlen, &n) != 1 || n != 0) goto fail;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out + 12 + ptlen) != 1) goto fail;
    memcpy(out, iv, 12);
    rc = 0;
    goto done;
fail:
    memset(out, 0, ptlen + 28);
done:
    EVP_CIPHER_CTX_free(c);
    if (rc != 0) ERR_clear_error();
    return rc;
}

int kb_aes256gcm_open(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                      uint8_t *pt) {
    size_t ctlen = inlen - 28;
    uint8_t tag[16];
    int n = 0;
    int rc = -1;
    if (aadlen > INT_MAX || ctlen > INT_MAX || !ready()) return -1;
    /* One spare byte so an empty ciphertext still gets a valid pointer. */
    uint8_t *buf = malloc(ctlen + 1);
    if (buf == NULL) return -1;
    memcpy(tag, in + 12 + ctlen, sizeof tag);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c != NULL && EVP_DecryptInit_ex2(c, g_gcm, key, in, NULL) == 1 &&
        (aadlen == 0 || EVP_DecryptUpdate(c, NULL, &n, aad, (int)aadlen) == 1) &&
        (ctlen == 0 || (EVP_DecryptUpdate(c, buf, &n, in + 12, (int)ctlen) == 1 && (size_t)n == ctlen)) &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, sizeof tag, tag) == 1 &&
        EVP_DecryptFinal_ex(c, buf + ctlen, &n) == 1 && n == 0) {
        memcpy(pt, buf, ctlen);
        rc = 0;
    }
    EVP_CIPHER_CTX_free(c);
    kcore_wipe(buf, ctlen + 1);
    free(buf);
    if (rc != 0) ERR_clear_error();
    return rc;
}
