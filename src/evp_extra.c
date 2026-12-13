/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * SHA-256, SHA-384, HMAC-SHA-384, HKDF-SHA-384 and P-384 key generation, public-key validation and
 * ECDH on OpenSSL 3.5 EVP, for any library context and property query (src/evp_extra.h). The
 * default build calls these with a private default-provider context (src/backend_native_evp.c), the
 * FIPS build with the module's context and "provider=fips" (src/backend_ossl.c).
 *
 * P-384 keys: pk is the uncompressed point 0x04 || X || Y (OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY), sk
 * the private scalar as 48 big-endian bytes. A peer key is imported and then validated with
 * EVP_PKEY_public_check (NIST SP 800-56A Rev. 3 section 5.6.2.3.3: coordinates in range, on the
 * curve, not the point at infinity, order n). The shared secret is the x-coordinate of the shared
 * point, 48 bytes. Key generation draws from the context's DRBG (the module's in the FIPS build).
 *
 * Every function reads OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR from its operation context into *ind
 * (-1 when it cannot be read, as with the default provider). On failure it clears the error queue.
 */
#include "evp_extra.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <string.h>

#define P384_GROUP "P-384"

/* The indicator if the provider wrote a 0 or 1, else -1 (same rule as backend_ossl.c read_ind). */
static int read_ind(const OSSL_PARAM *p, int got, const int *v) {
    if (got != 1 || OSSL_PARAM_modified(p) == 0 || (*v != 0 && *v != 1)) return -1;
    return *v;
}

static int pkey_ind(EVP_PKEY_CTX *c) {
    int v = -1;
    OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
    return read_ind(p, EVP_PKEY_CTX_get_params(c, p), &v);
}

static int done(int rc) {
    if (rc != 0) ERR_clear_error();
    return rc;
}

int ke_sha(OSSL_LIB_CTX *ctx, const char *propq, const char *name, const uint8_t *in, size_t inlen, uint8_t *out,
           int *ind) {
    int v = -1;
    unsigned int n = 0;
    int rc = -1;
    EVP_MD *md = EVP_MD_fetch(ctx, name, propq);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (md != NULL && c != NULL && EVP_DigestInit_ex2(c, md, NULL) == 1 && EVP_DigestUpdate(c, in, inlen) == 1 &&
        EVP_DigestFinal_ex(c, out, &n) == 1 && (int)n == EVP_MD_get_size(md)) {
        OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
        *ind = read_ind(p, EVP_MD_CTX_get_params(c, p), &v);
        rc = 0;
    }
    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return done(rc);
}

int ke_hmac_sha384(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *key, size_t keylen, const uint8_t *msg,
                   size_t msglen, uint8_t out[48], int *ind) {
    int v = -1;
    size_t n = 0;
    int rc = -1;
    OSSL_PARAM params[3];
    size_t i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)"SHA2-384", 0);
    if (propq != NULL) params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_PROPERTIES, (char *)propq, 0);
    params[i] = OSSL_PARAM_construct_end();
    EVP_MAC *mac = EVP_MAC_fetch(ctx, "HMAC", propq);
    EVP_MAC_CTX *c = mac != NULL ? EVP_MAC_CTX_new(mac) : NULL;
    if (c != NULL && EVP_MAC_init(c, key, keylen, params) == 1 && EVP_MAC_update(c, msg, msglen) == 1 &&
        EVP_MAC_final(c, out, &n, 48) == 1 && n == 48) {
        OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
        *ind = read_ind(p, EVP_MAC_CTX_get_params(c, p), &v);
        rc = 0;
    }
    EVP_MAC_CTX_free(c);
    EVP_MAC_free(mac);
    return done(rc);
}

int ke_hkdf_sha384(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *salt, size_t saltlen, const uint8_t *ikm,
                   size_t ikmlen, const uint8_t *info, size_t infolen, uint8_t *out, size_t outlen, int *ind) {
    int v = -1;
    int rc = -1;
    OSSL_PARAM params[6];
    size_t i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA2-384", 0);
    if (propq != NULL) params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES, (char *)propq, 0);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, infolen);
    params[i] = OSSL_PARAM_construct_end();
    EVP_KDF *kdf = EVP_KDF_fetch(ctx, "HKDF", propq);
    EVP_KDF_CTX *c = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
    if (c != NULL && EVP_KDF_derive(c, out, outlen, params) == 1) {
        OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
        *ind = read_ind(p, EVP_KDF_CTX_get_params(c, p), &v);
        rc = 0;
    }
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(kdf);
    return done(rc);
}

int ke_pbkdf2_hmac_sha256(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *password, size_t passlen,
                          const uint8_t *salt, size_t saltlen, uint32_t iterations, uint8_t *out, size_t outlen,
                          int *ind) {
    int v = -1;
    int rc = -1;
    uint64_t iter = iterations;
    OSSL_PARAM params[6];
    size_t i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA2-256", 0);
    if (propq != NULL) params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES, (char *)propq, 0);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)password, passlen);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    params[i++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER, &iter);
    params[i] = OSSL_PARAM_construct_end();
    EVP_KDF *kdf = EVP_KDF_fetch(ctx, "PBKDF2", propq);
    EVP_KDF_CTX *c = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
    if (c != NULL && EVP_KDF_derive(c, out, outlen, params) == 1) {
        OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
        *ind = read_ind(p, EVP_KDF_CTX_get_params(c, p), &v);
        rc = 0;
    }
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(kdf);
    return done(rc);
}

int ke_p384_generate(OSSL_LIB_CTX *ctx, const char *propq, uint8_t pk[97], uint8_t sk[48], int *ind) {
    EVP_PKEY *key = NULL;
    BIGNUM *d = NULL;
    size_t n = 0;
    int rc = -1;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)P384_GROUP, 0),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, "EC", propq);
    if (c != NULL && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_params(c, params) == 1 &&
        EVP_PKEY_generate(c, &key) == 1 &&
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pk, 97, &n) == 1 && n == 97 &&
        pk[0] == 0x04 && EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1 &&
        BN_bn2binpad(d, sk, 48) == 48) {
        *ind = pkey_ind(c);
        rc = 0;
    }
    BN_clear_free(d);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(c);
    return done(rc);
}

/* An EC key on P-384 from the uncompressed point pk and/or the big-endian scalar sk. */
static EVP_PKEY *p384_import(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t *pk, const uint8_t *sk) {
    EVP_PKEY *key = NULL;
    BIGNUM *d = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, "EC", propq);
    int ok = b != NULL && c != NULL && OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, P384_GROUP, 0) == 1;
    if (ok && pk != NULL) ok = OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pk, 97) == 1;
    if (ok && sk != NULL) {
        d = BN_secure_new();
        ok = d != NULL && BN_bin2bn(sk, 48, d) != NULL && OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, d) == 1;
    }
    if (ok) params = OSSL_PARAM_BLD_to_param(b);
    if (params == NULL || EVP_PKEY_fromdata_init(c) != 1 ||
        EVP_PKEY_fromdata(c, &key, sk != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    OSSL_PARAM_free(params); /* the private scalar sits in its secure block, cleared on free */
    OSSL_PARAM_BLD_free(b);
    BN_clear_free(d);
    EVP_PKEY_CTX_free(c);
    return key;
}

/* Full public-key validation of an imported point; *ind from the check's context. */
static EVP_PKEY *p384_peer(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t pk[97], int *ind) {
    EVP_PKEY *key = p384_import(ctx, propq, pk, NULL);
    EVP_PKEY_CTX *c = key != NULL ? EVP_PKEY_CTX_new_from_pkey(ctx, key, propq) : NULL;
    if (c == NULL || EVP_PKEY_public_check(c) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    } else {
        *ind = pkey_ind(c);
    }
    EVP_PKEY_CTX_free(c);
    return key;
}

int ke_p384_check_pk(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t pk[97], int *ind) {
    if (pk[0] != 0x04) return -1;
    EVP_PKEY *key = p384_peer(ctx, propq, pk, ind);
    int rc = key != NULL ? 0 : -1;
    EVP_PKEY_free(key);
    return done(rc);
}

int ke_p384_ecdh(OSSL_LIB_CTX *ctx, const char *propq, const uint8_t sk[48], const uint8_t peer_pk[97],
                 uint8_t ss[48], int *ind) {
    int check_ind = -1;
    size_t n = 48;
    int rc = -1;
    EVP_PKEY_CTX *c = NULL;
    if (peer_pk[0] != 0x04) return -1;
    EVP_PKEY *peer = p384_peer(ctx, propq, peer_pk, &check_ind);
    EVP_PKEY *key = peer != NULL ? p384_import(ctx, propq, NULL, sk) : NULL;
    if (key != NULL && (c = EVP_PKEY_CTX_new_from_pkey(ctx, key, propq)) != NULL && EVP_PKEY_derive_init(c) == 1 &&
        EVP_PKEY_derive_set_peer(c, peer) == 1 && EVP_PKEY_derive(c, ss, &n) == 1 && n == 48) {
        *ind = pkey_ind(c);
        rc = 0;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    EVP_PKEY_free(peer);
    return done(rc);
}
