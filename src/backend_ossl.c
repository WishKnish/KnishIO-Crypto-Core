/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore backend on the OpenSSL FIPS Provider (KCORE_BACKEND=openssl-fips, Linux). The seam is
 * src/kcore_backend.h.
 *
 * Every operation runs in a private OSSL_LIB_CTX that loads only the "fips" provider, from the
 * configuration KCORE_FIPS_CONF and the module directory KCORE_FIPS_MODULE_DIR (environment
 * variables, else the paths compiled in from the CMake cache variables of the same names, both
 * written by scripts/build-openssl-fips.sh), and every algorithm is fetched with "provider=fips" on
 * top of the configuration's fips=yes. libcrypto itself is linked in statically with its symbols
 * hidden, so a host process with its own OpenSSL (Python's ssl module, Node) neither sees nor
 * replaces it.
 *
 * The provider is loaded once, on the first call. It must be the OpenSSL FIPS Provider of the
 * version pinned in fips/openssl.pin (KCORE_FIPS_MODULE_VERSION, compiled in: the version CMVP
 * certificate #5586 validates), report status 1 (self-tests passed) and the approved-mode settings
 * security-checks, drbg-no-trunc-md and tls1-prf-ems-check = 1 (#5586 security policy section 2.4;
 * `openssl fipsinstall -pedantic` writes them). Otherwise kcore_fips_mode() is -1 and every
 * operation returns -1: this library contains no other implementation to fall back to.
 *
 * Randomness: ML-KEM encapsulation ignores the caller's coins (the module draws from its own DRBG),
 * and ML-DSA signing honours rnd only when it is 32 zero bytes (the FIPS 204 deterministic
 * variant); any other rnd gives a hedged signature from the module's DRBG. Built with
 * KCORE_FIPS_TEST_HOOKS=1, coins and a non-zero rnd reach the module through the "ikme" and
 * "test-entropy" parameters instead: outputs then equal kcore's byte for byte, the module reports
 * those operations as not approved (fips-indicator 0), and kcore_fips_mode() is 2.
 *
 * Since 0.5.0 a NULL seed, coins, rnd or IV (the kcore_*_generate, *_seal and sign_hedged calls)
 * lets the module generate it: EVP_PKEY_keygen without a seed, encapsulation without "ikme",
 * hedged signing, and AES-256-GCM encryption initialised without an IV, which the module generates
 * and reports as approved (measured indicators: docs/API-SPEC.md section 9). kb_random is RAND_bytes_ex on the
 * module's library context. AES-256-GCM open decrypts into a scratch buffer that reaches pt only
 * after EVP_DecryptFinal_ex verified the tag.
 *
 * kcore_last_indicator() is the AND of the fips-indicator of every module operation in the calling
 * thread's last kcore call, or -1 if one could not be read.
 *
 * Since 0.6.0 SHA-256/384, HMAC-SHA-384, HKDF-SHA-384 and P-384 run through src/evp_extra.c on the
 * module's context with "provider=fips" and report the operation's indicator. The ML-KEM key checks
 * are a key import (the module runs the FIPS 203 input checks on import), which has no operation
 * indicator: they report -1. kcore_lms_verify reports 0: the LMS logic (src/lms_verify.c) runs
 * outside the module, which performs only its SHA-256 calls. Measured values: docs/API-SPEC.md
 * section 10.
 */
#define _GNU_SOURCE /* secure_getenv */
#include "kcore.h"
#include "kcore_backend.h"
#include "evp_extra.h"

#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#if !defined(KCORE_FIPS_DEFAULT_CONF) || !defined(KCORE_FIPS_DEFAULT_MODULE_DIR) || !defined(KCORE_FIPS_MODULE_VERSION)
#error "the build defines KCORE_FIPS_DEFAULT_CONF, KCORE_FIPS_DEFAULT_MODULE_DIR and KCORE_FIPS_MODULE_VERSION"
#endif
#if !defined(KCORE_FIPS_TEST_HOOKS)
#define KCORE_FIPS_TEST_HOOKS 0
#endif

#define KCORE_PROPQ "provider=fips"

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static OSSL_LIB_CTX *g_ctx;
static OSSL_PROVIDER *g_fips;
static EVP_MD *g_shake;
static EVP_SIGNATURE *g_mldsa;
static EVP_CIPHER *g_gcm;
static int g_mode = -1;
static char g_info[KCORE_MODULE_INFO_MAX] = "kcore openssl-fips: provider not loaded";

/* The calling thread's indicator; 2 = no module operation yet in the current kcore call. */
static _Thread_local int t_ind = -1;

static const char *env_or(const char *name, const char *fallback) {
    const char *v = secure_getenv(name);
    return v != NULL && v[0] != '\0' ? v : fallback;
}

/* Loads and checks the provider into g_ctx / g_fips / g_shake / g_mldsa and describes it in
 * g_info. Returns NULL on success, else what failed, with *path the file or directory involved. */
static const char *load_provider(const char *conf, const char *dir, const char **path) {
    const char *name = NULL, *version = NULL, *build = NULL;
    int status = 0, checks = 0, drbg = 0, ems = 0;

    /* No atexit handler: libcrypto lives inside a library a host may dlclose (and -z nodelete
     * keeps the code mapped). */
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, NULL) != 1) return "libcrypto init";
    g_ctx = OSSL_LIB_CTX_new();
    if (g_ctx == NULL) return "OSSL_LIB_CTX_new";
    *path = dir;
    if (OSSL_PROVIDER_set_default_search_path(g_ctx, dir) != 1) return "module directory";
    *path = conf;
    if (OSSL_LIB_CTX_load_config(g_ctx, conf) != 1) return "configuration (or the provider's self-tests)";
    *path = dir;
    g_fips = OSSL_PROVIDER_load(g_ctx, "fips");
    if (g_fips == NULL || OSSL_PROVIDER_available(g_ctx, "fips") != 1) return "fips provider";
    *path = NULL;
    OSSL_PARAM p[] = {OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, &name, 0),
                      OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, &version, 0),
                      OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, &build, 0),
                      OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, &status),
                      OSSL_PARAM_int(OSSL_PROV_PARAM_SECURITY_CHECKS, &checks),
                      OSSL_PARAM_int(OSSL_PROV_PARAM_DRBG_TRUNC_DIGEST, &drbg),
                      OSSL_PARAM_int(OSSL_PROV_PARAM_TLS1_PRF_EMS_CHECK, &ems),
                      OSSL_PARAM_END};
    if (OSSL_PROVIDER_get_params(g_fips, p) != 1 || name == NULL || version == NULL || build == NULL) {
        return "provider parameters";
    }
    if (status != 1) return "provider status is not 1 (self-tests)";
    *path = version;
    if (strcmp(name, "OpenSSL FIPS Provider") != 0) return "not the OpenSSL FIPS Provider";
    if (strcmp(version, KCORE_FIPS_MODULE_VERSION) != 0 || strcmp(build, KCORE_FIPS_MODULE_VERSION) != 0) {
        return "provider version is not the pinned " KCORE_FIPS_MODULE_VERSION;
    }
    *path = NULL;
    if (checks != 1 || drbg != 1 || ems != 1) {
        *path = conf;
        return "approved-mode settings are not 1 (run openssl fipsinstall -pedantic)";
    }
    g_shake = EVP_MD_fetch(g_ctx, "SHAKE256", KCORE_PROPQ);
    g_mldsa = EVP_SIGNATURE_fetch(g_ctx, "ML-DSA-87", KCORE_PROPQ);
    g_gcm = EVP_CIPHER_fetch(g_ctx, "AES-256-GCM", KCORE_PROPQ);
    if (g_shake == NULL || g_mldsa == NULL || g_gcm == NULL) return "SHAKE256, ML-DSA-87 or AES-256-GCM fetch";
    (void)snprintf(g_info, sizeof g_info, "%s %s (build %s) from %s, called through %s%s", name, version, build, dir,
                   OpenSSL_version(OPENSSL_VERSION),
                   KCORE_FIPS_TEST_HOOKS ? "; TEST HOOKS BUILD, not for production" : "");
    return NULL;
}

static void init(void) {
    const char *path = NULL;
    const char *why = load_provider(env_or("KCORE_FIPS_CONF", KCORE_FIPS_DEFAULT_CONF),
                                    env_or("KCORE_FIPS_MODULE_DIR", KCORE_FIPS_DEFAULT_MODULE_DIR), &path);
    if (why == NULL) {
        g_mode = KCORE_FIPS_TEST_HOOKS ? 2 : 1;
        return;
    }
    (void)snprintf(g_info, sizeof g_info, "kcore openssl-fips: provider not loaded: %s%s%s", why,
                   path != NULL ? ": " : "", path != NULL ? path : "");
    EVP_CIPHER_free(g_gcm);
    g_gcm = NULL;
    EVP_SIGNATURE_free(g_mldsa);
    g_mldsa = NULL;
    EVP_MD_free(g_shake);
    g_shake = NULL;
    if (g_fips != NULL) (void)OSSL_PROVIDER_unload(g_fips);
    g_fips = NULL;
    OSSL_LIB_CTX_free(g_ctx);
    g_ctx = NULL;
    ERR_clear_error();
}

static int ready(void) { return pthread_once(&g_once, init) == 0 && g_mode > 0; }

/* AND of the indicators of one kcore call; -1 (unreadable) is sticky. */
static void note(int v) {
    if (t_ind == 2 || v == -1) {
        t_ind = v;
    } else if (t_ind == 1) {
        t_ind = v;
    }
}

static int read_ind(OSSL_PARAM *p, int got, const int *v) {
    if (got != 1 || OSSL_PARAM_modified(p) == 0 || (*v != 0 && *v != 1)) return -1;
    return *v;
}

static int pkey_ind(EVP_PKEY_CTX *c) {
    int v = -1;
    OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
    return read_ind(p, EVP_PKEY_CTX_get_params(c, p), &v);
}

static int md_ind(EVP_MD_CTX *c) {
    int v = -1;
    OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
    return read_ind(p, EVP_MD_CTX_get_params(c, p), &v);
}

void kb_op_begin(void) { t_ind = 2; }

int kb_fips_mode(void) {
    (void)ready();
    return g_mode;
}

int kb_last_indicator(void) { return t_ind == 2 ? -1 : t_ind; }

const char *kb_module_info(void) {
    (void)ready();
    return g_info;
}

int kb_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    int rc = -1;
    if (!ready()) return -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (c != NULL && EVP_DigestInit_ex2(c, g_shake, NULL) == 1 && EVP_DigestUpdate(c, in, inlen) == 1 &&
        EVP_DigestFinalXOF(c, out, outlen) == 1) {
        note(md_ind(c));
        rc = 0;
    }
    EVP_MD_CTX_free(c);
    if (rc != 0) ERR_clear_error();
    return rc;
}

/* One digest per chain step; ways is a native-backend hint and is ignored. The chains advance in a
 * copy, so a module error leaves the caller's chunks untouched. */
int kb_chains_hex(char *chunks, const int *counts, size_t n, int ways) {
    char work[64 * KCORE_CHUNK];
    uint8_t out[64];
    int rc = 0;
    (void)ways;
    if (!ready()) return -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (c == NULL) return -1;
    memcpy(work, chunks, n * KCORE_CHUNK);
    for (size_t i = 0; i < n && rc == 0; i++) {
        char *chunk = work + i * KCORE_CHUNK;
        for (int s = 0; s < counts[i] && rc == 0; s++) {
            if (EVP_DigestInit_ex2(c, g_shake, NULL) != 1 || EVP_DigestUpdate(c, chunk, KCORE_CHUNK) != 1 ||
                EVP_DigestFinalXOF(c, out, sizeof out) != 1) {
                rc = -1;
            } else {
                note(md_ind(c));
                kcore_hex_encode(out, sizeof out, chunk);
            }
        }
    }
    if (rc == 0) {
        memcpy(chunks, work, n * KCORE_CHUNK);
    } else {
        ERR_clear_error();
    }
    kcore_wipe(work, sizeof work);
    kcore_wipe(out, sizeof out);
    EVP_MD_CTX_free(c);
    return rc;
}

/* A key from its encoding (FIPS 203 ek / dk, FIPS 204 pk / sk). The module checks the encoding on
 * import and refuses keys that fail the FIPS 203 input checks or whose ML-DSA tr does not match. */
static EVP_PKEY *import_key(const char *alg, int selection, const char *param, const uint8_t *v, size_t n) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(g_ctx, alg, KCORE_PROPQ);
    OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(param, (void *)v, n), OSSL_PARAM_construct_end()};
    if (c == NULL || EVP_PKEY_fromdata_init(c) != 1 || EVP_PKEY_fromdata(c, &k, selection, p) != 1) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

/* Key generation from a seed (ML-KEM d || z, ML-DSA xi), or with seed NULL inside the module; pk and
 * sk receive exactly pkn / skn bytes. */
static int keygen(const char *alg, const uint8_t *seed, size_t seedlen, uint8_t *pk, size_t pkn, uint8_t *sk,
                  size_t skn) {
    EVP_PKEY *k = NULL;
    size_t n1 = 0, n2 = 0;
    int rc = -1;
    if (!ready()) return -1;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(g_ctx, alg, KCORE_PROPQ);
    /* OSSL_PKEY_PARAM_ML_KEM_SEED and OSSL_PKEY_PARAM_ML_DSA_SEED are both "seed". */
    OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, (void *)seed, seedlen),
                      OSSL_PARAM_construct_end()};
    if (c != NULL && EVP_PKEY_keygen_init(c) == 1 && (seed == NULL || EVP_PKEY_CTX_set_params(c, p) == 1) &&
        EVP_PKEY_generate(c, &k) == 1 &&
        EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pk, pkn, &n1) == 1 && n1 == pkn &&
        EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PRIV_KEY, sk, skn, &n2) == 1 && n2 == skn) {
        note(pkey_ind(c));
        rc = 0;
    }
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    if (rc != 0) ERR_clear_error();
    return rc;
}

static const char *mlkem_name(int k) { return k == KB_MLKEM1024 ? "ML-KEM-1024" : "ML-KEM-768"; }
static size_t mlkem_pk(int k) { return k == KB_MLKEM1024 ? KCORE_MLKEM1024_PK : KCORE_MLKEM768_PK; }
static size_t mlkem_sk(int k) { return k == KB_MLKEM1024 ? KCORE_MLKEM1024_SK : KCORE_MLKEM768_SK; }
static size_t mlkem_ct(int k) { return k == KB_MLKEM1024 ? KCORE_MLKEM1024_CT : KCORE_MLKEM768_CT; }

int kb_mlkem_keypair(int k, const uint8_t seed[64], uint8_t *pk, uint8_t *sk) {
    return keygen(mlkem_name(k), seed, KCORE_MLKEM_SEED, pk, mlkem_pk(k), sk, mlkem_sk(k));
}

int kb_mlkem_encaps(int k, const uint8_t *pk, const uint8_t coins[32], uint8_t *ct, uint8_t ss[32]) {
    EVP_PKEY_CTX *c = NULL;
    size_t ctn = mlkem_ct(k), n1 = ctn, n2 = KCORE_MLKEM_SS;
    int rc = -1;
    if (!ready()) return -1;
#if KCORE_FIPS_TEST_HOOKS
    OSSL_PARAM hooks[] = {OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)coins, KCORE_MLKEM_COINS),
                          OSSL_PARAM_construct_end()};
    const OSSL_PARAM *params = coins != NULL ? hooks : NULL;
#else
    const OSSL_PARAM *params = NULL;
    (void)coins;
#endif
    EVP_PKEY *key = import_key(mlkem_name(k), EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pk, mlkem_pk(k));
    if (key != NULL && (c = EVP_PKEY_CTX_new_from_pkey(g_ctx, key, KCORE_PROPQ)) != NULL &&
        EVP_PKEY_encapsulate_init(c, params) == 1 && EVP_PKEY_encapsulate(c, ct, &n1, ss, &n2) == 1 && n1 == ctn &&
        n2 == KCORE_MLKEM_SS) {
        note(pkey_ind(c));
        rc = 0;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    if (rc != 0) ERR_clear_error();
    return rc;
}

int kb_mlkem_decaps(int k, const uint8_t *ct, const uint8_t *sk, uint8_t ss[32]) {
    EVP_PKEY_CTX *c = NULL;
    size_t n = KCORE_MLKEM_SS;
    int rc = -1;
    if (!ready()) return -1;
    EVP_PKEY *key = import_key(mlkem_name(k), EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, sk, mlkem_sk(k));
    if (key != NULL && (c = EVP_PKEY_CTX_new_from_pkey(g_ctx, key, KCORE_PROPQ)) != NULL &&
        EVP_PKEY_decapsulate_init(c, NULL) == 1 && EVP_PKEY_decapsulate(c, ss, &n, ct, mlkem_ct(k)) == 1 &&
        n == KCORE_MLKEM_SS) {
        note(pkey_ind(c));
        rc = 0;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    if (rc != 0) ERR_clear_error();
    return rc;
}

int kb_mldsa87_keypair(const uint8_t seed[32], uint8_t *pk, uint8_t *sk) {
    return keygen("ML-DSA-87", seed, KCORE_MLDSA_SEED, pk, KCORE_MLDSA87_PK, sk, KCORE_MLDSA87_SK);
}

int kb_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                    const uint8_t rnd[32], uint8_t *sig) {
    static const uint8_t zero[KCORE_MLDSA_RND] = {0};
    EVP_PKEY_CTX *c = NULL;
    OSSL_PARAM p[4];
    size_t i = 0, n = KCORE_MLDSA87_SIG;
    /* rnd NULL (sign_hedged): hedged with the module's DRBG. */
    int deterministic = rnd != NULL && memcmp(rnd, zero, sizeof zero) == 0;
    int rc = -1;
    if (!ready()) return -1;
    p[i++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
    if (ctxlen != 0) p[i++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctxlen);
#if KCORE_FIPS_TEST_HOOKS
    if (!deterministic && rnd != NULL) {
        p[i++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, (void *)rnd, KCORE_MLDSA_RND);
    }
#endif
    p[i] = OSSL_PARAM_construct_end();
    EVP_PKEY *key = import_key("ML-DSA-87", EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, sk, KCORE_MLDSA87_SK);
    if (key != NULL && (c = EVP_PKEY_CTX_new_from_pkey(g_ctx, key, KCORE_PROPQ)) != NULL &&
        EVP_PKEY_sign_message_init(c, g_mldsa, p) == 1 && EVP_PKEY_sign(c, sig, &n, msg, msglen) == 1 &&
        n == KCORE_MLDSA87_SIG) {
        note(pkey_ind(c));
        rc = 0;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    if (rc != 0) ERR_clear_error();
    return rc;
}

int kb_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *sig) {
    EVP_PKEY_CTX *c = NULL;
    OSSL_PARAM p[2];
    int rc = -1;
    if (!ready()) return -1;
    p[0] = ctxlen != 0 ? OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctxlen)
                       : OSSL_PARAM_construct_end();
    p[1] = OSSL_PARAM_construct_end();
    EVP_PKEY *key = import_key("ML-DSA-87", EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pk, KCORE_MLDSA87_PK);
    if (key != NULL && (c = EVP_PKEY_CTX_new_from_pkey(g_ctx, key, KCORE_PROPQ)) != NULL &&
        EVP_PKEY_verify_message_init(c, g_mldsa, p) == 1) {
        int ok = EVP_PKEY_verify(c, sig, KCORE_MLDSA87_SIG, msg, msglen);
        note(pkey_ind(c));
        rc = ok == 1 ? 0 : -1;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return rc;
}

int kb_random(uint8_t *out, size_t len) {
    int v = -1;
    if (!ready()) return -1;
    if (RAND_bytes_ex(g_ctx, out, len, 0) != 1) {
        ERR_clear_error();
        return -1;
    }
    /* RAND_bytes_ex has no context of its own: the indicator is the public DRBG's (API-SPEC section 9). */
    OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
    EVP_RAND_CTX *drbg = RAND_get0_public(g_ctx);
    note(drbg != NULL ? read_ind(p, EVP_RAND_CTX_get_params(drbg, p), &v) : -1);
    return 0;
}

static int cipher_ind(EVP_CIPHER_CTX *c) {
    int v = -1;
    OSSL_PARAM p[] = {OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &v), OSSL_PARAM_END};
    return read_ind(p, EVP_CIPHER_CTX_get_params(c, p), &v);
}

/* iv NULL: the module generates the IV (approved); a test-hooks IV is passed in (not approved). out
 * is zero-filled if the module fails part-way. */
int kb_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                      const uint8_t iv[12], uint8_t *out) {
    int n = 0;
    int rc = -1;
    if (aadlen > INT_MAX || ptlen > INT_MAX || !ready()) return -1;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c == NULL || EVP_EncryptInit_ex2(c, g_gcm, key, iv, NULL) != 1) goto done;
    if (aadlen != 0 && EVP_EncryptUpdate(c, NULL, &n, aad, (int)aadlen) != 1) goto done;
    if (ptlen != 0 && (EVP_EncryptUpdate(c, out + 12, &n, pt, (int)ptlen) != 1 || (size_t)n != ptlen)) goto fail;
    if (EVP_EncryptFinal_ex(c, out + 12 + ptlen, &n) != 1 || n != 0) goto fail;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out + 12 + ptlen) != 1) goto fail;
    if (EVP_CIPHER_CTX_get_updated_iv(c, out, 12) != 1) goto fail;
    note(cipher_ind(c));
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
    uint8_t *buf = malloc(ctlen + 1);
    if (buf == NULL) return -1;
    memcpy(tag, in + 12 + ctlen, sizeof tag);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c != NULL && EVP_DecryptInit_ex2(c, g_gcm, key, in, NULL) == 1 &&
        (aadlen == 0 || EVP_DecryptUpdate(c, NULL, &n, aad, (int)aadlen) == 1) &&
        (ctlen == 0 || (EVP_DecryptUpdate(c, buf, &n, in + 12, (int)ctlen) == 1 && (size_t)n == ctlen)) &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, sizeof tag, tag) == 1) {
        int ok = EVP_DecryptFinal_ex(c, buf + ctlen, &n);
        /* A tag failure is still an approved service (measured, API-SPEC section 9); the indicator is recorded. */
        note(cipher_ind(c));
        if (ok == 1 && n == 0) {
            memcpy(pt, buf, ctlen);
            rc = 0;
        }
    }
    EVP_CIPHER_CTX_free(c);
    kcore_wipe(buf, ctlen + 1);
    free(buf);
    if (rc != 0) ERR_clear_error();
    return rc;
}

/* --- 0.6.0 ------------------------------------------------------------------------------------- */

int kb_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    int ind = -1;
    if (!ready() || ke_sha(g_ctx, KCORE_PROPQ, "SHA2-256", in, inlen, out, &ind) != 0) return -1;
    note(ind);
    return 0;
}

int kb_sha384(const uint8_t *in, size_t inlen, uint8_t out[48]) {
    int ind = -1;
    if (!ready() || ke_sha(g_ctx, KCORE_PROPQ, "SHA2-384", in, inlen, out, &ind) != 0) return -1;
    note(ind);
    return 0;
}

int kb_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[48]) {
    int ind = -1;
    if (!ready() || ke_hmac_sha384(g_ctx, KCORE_PROPQ, key, keylen, msg, msglen, out, &ind) != 0) return -1;
    note(ind);
    return 0;
}

int kb_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info,
                   size_t infolen, uint8_t *out, size_t outlen) {
    int ind = -1;
    if (!ready() ||
        ke_hkdf_sha384(g_ctx, KCORE_PROPQ, salt, saltlen, ikm, ikmlen, info, infolen, out, outlen, &ind) != 0) {
        return -1;
    }
    note(ind);
    return 0;
}

int kb_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen,
                          uint32_t iterations, uint8_t *out, size_t outlen) {
    int ind = -1;
    if (!ready() ||
        ke_pbkdf2_hmac_sha256(g_ctx, KCORE_PROPQ, password, passlen, salt, saltlen, iterations, out, outlen, &ind) != 0) {
        return -1;
    }
    note(ind);
    return 0;
}

int kb_p384_generate(uint8_t pk[97], uint8_t sk[48]) {
    int ind = -1;
    if (!ready() || ke_p384_generate(g_ctx, KCORE_PROPQ, pk, sk, &ind) != 0) return -1;
    note(ind);
    return 0;
}

int kb_p384_check_pk(const uint8_t pk[97]) {
    int ind = -1;
    if (!ready() || ke_p384_check_pk(g_ctx, KCORE_PROPQ, pk, &ind) != 0) return -1;
    note(ind);
    return 0;
}

int kb_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48]) {
    int ind = -1;
    if (!ready() || ke_p384_ecdh(g_ctx, KCORE_PROPQ, sk, peer_pk, ss, &ind) != 0) return -1;
    note(ind);
    return 0;
}

/* A bare import: the module checks the key (FIPS 203 sections 7.2 and 7.3) but reports no
 * operation indicator. */
static int mlkem_check(int k, int selection, const char *param, const uint8_t *v, size_t n) {
    if (!ready()) return -1;
    EVP_PKEY *key = import_key(mlkem_name(k), selection, param, v, n);
    int rc = key != NULL ? 0 : -1;
    EVP_PKEY_free(key);
    if (rc != 0) ERR_clear_error();
    note(-1);
    return rc;
}

int kb_mlkem_check_pk(int k, const uint8_t *pk) {
    return mlkem_check(k, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pk, mlkem_pk(k));
}

int kb_mlkem_check_sk(int k, const uint8_t *sk) {
    return mlkem_check(k, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, sk, mlkem_sk(k));
}

void kb_note_unapproved(void) { note(0); }
