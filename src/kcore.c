/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore: the public API layer for SHAKE256, WOTS+ chains, WOTS+ address (16 and 64 chains),
 * ML-KEM-1024/768 and ML-DSA-87, since 0.5.0 random bytes, AES-256-GCM and ML-KEM sealed
 * messages (docs/API-SPEC.md section 4: KEM ciphertext || IV || AES-256-GCM ciphertext || tag), and
 * since 0.6.0 SHA-256/384, HMAC-SHA-384, HKDF-SHA-384, P-384 ECDH, the ML-KEM key checks and LMS
 * verification (src/lms_verify.c, docs/API-SPEC.md section 10).
 *
 * This file checks arguments, runs each operation into temporary buffers and copies the result out
 * only on success (so no output is touched on -1), wipes secret scratch, and builds the WOTS+
 * address. The cryptography is performed by the backend behind src/kcore_backend.h:
 * src/backend_native.c (mlkem-native v1.2.0, mldsa-native v2.1.0) in the default build, or
 * src/backend_ossl.c (the OpenSSL FIPS Provider) in libkcore-fips.
 */
#include "kcore.h"
#include "kcore_backend.h"

#include <string.h>

#define KCORE_MAX_OUT 1048576u
#define KCORE_MAX_CHAINS 64u
#define KCORE_MAX_COUNT 64

int kcore_abi_version(void) { return KCORE_ABI_VERSION; }

int kcore_fips_mode(void) { return kb_fips_mode(); }

int kcore_last_indicator(void) { return kb_last_indicator(); }

int kcore_module_info(char *out, size_t cap) {
    const char *info = kb_module_info();
    if (out == NULL || info == NULL) return -1;
    size_t n = strlen(info);
    if (n + 1 > cap) return -1;
    memcpy(out, info, n + 1);
    return 0;
}

/* Every function below starts with kb_op_begin(), so kcore_last_indicator() always describes the
 * thread's last call: -1 when it was refused before reaching the module or performed no module
 * operation (a chain count of 0). */
int kcore_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    kb_op_begin();
    if (out == NULL || (in == NULL && inlen != 0) || outlen < 1 || outlen > KCORE_MAX_OUT) {
        return -1;
    }
    static const uint8_t empty = 0;
    return kb_shake256(in != NULL ? in : &empty, inlen, out, outlen);
}

int kcore_chains_hex(char *chunks, const int *counts, size_t n, int ways) {
    kb_op_begin();
    if (chunks == NULL || counts == NULL || n < 1 || n > KCORE_MAX_CHAINS || (ways != 1 && ways != 4)) {
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (counts[i] < 0 || counts[i] > KCORE_MAX_COUNT) return -1;
    }
    if (memchr(chunks, '\0', n * KCORE_CHUNK) != NULL) return -1;
    return kb_chains_hex(chunks, counts, n, ways);
}

/* hex(SHAKE256(hex(SHAKE256(pk_0 ‖ … ‖ pk_{n-1}, 1024 bytes)), 32 bytes)) with pk_i = H^16(sk_i). */
static int wots_address(const char *key_hex, size_t chains, char *work, char *address_hex64) {
    int counts[KCORE_MAX_CHAINS];
    uint8_t digest[1024];
    char digest_hex[2048];
    uint8_t address[32];
    size_t key_len = chains * KCORE_CHUNK;
    int rc = -1;

    if (key_hex == NULL || address_hex64 == NULL) return -1;
    if (memchr(key_hex, '\0', key_len) != NULL) return -1;
    memcpy(work, key_hex, key_len);
    for (size_t i = 0; i < chains; i++) counts[i] = 16;
    if (kb_chains_hex(work, counts, chains, 4) == 0 &&
        kb_shake256((const uint8_t *)work, key_len, digest, sizeof digest) == 0) {
        kcore_hex_encode(digest, sizeof digest, digest_hex);
        if (kb_shake256((const uint8_t *)digest_hex, sizeof digest_hex, address, sizeof address) == 0) {
            kcore_hex_encode(address, sizeof address, address_hex64);
            rc = 0;
        }
    }
    return rc;
}

int kcore_wots_address(const char *key_hex2048, char *address_hex64) {
    char work[16 * KCORE_CHUNK];
    kb_op_begin();
    int rc = wots_address(key_hex2048, 16, work, address_hex64);
    kcore_wipe(work, sizeof work);
    return rc;
}

int kcore_wots_address_v2(const char *key_hex8192, char *address_hex64) {
    char work[64 * KCORE_CHUNK];
    kb_op_begin();
    int rc = wots_address(key_hex8192, 64, work, address_hex64);
    kcore_wipe(work, sizeof work);
    return rc;
}

/* ML-KEM, both parameter sets: the backend writes into buffers sized for ML-KEM-1024 and the
 * caller's outputs receive pkn/skn/ctn bytes only on success. seed NULL (kcore_*_generate): the
 * backend draws it. */
static int mlkem_keypair(int k, size_t pkn, size_t skn, const uint8_t *seed, uint8_t *pk, uint8_t *sk) {
    uint8_t tpk[KCORE_MLKEM1024_PK];
    uint8_t tsk[KCORE_MLKEM1024_SK];
    int rc = -1;
    if (pk == NULL || sk == NULL) return -1;
    if (kb_mlkem_keypair(k, seed, tpk, tsk) == 0) {
        memcpy(pk, tpk, pkn);
        memcpy(sk, tsk, skn);
        rc = 0;
    }
    kcore_wipe(tsk, sizeof tsk);
    return rc;
}

static int mlkem_encaps(int k, size_t ctn, const uint8_t *pk, const uint8_t *coins, uint8_t *ct, uint8_t *ss) {
    uint8_t tct[KCORE_MLKEM1024_CT];
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    kb_op_begin();
    if (pk == NULL || coins == NULL || ct == NULL || ss == NULL) return -1;
    if (kb_mlkem_encaps(k, pk, coins, tct, tss) == 0) {
        memcpy(ct, tct, ctn);
        memcpy(ss, tss, sizeof tss);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

static int mlkem_decaps(int k, const uint8_t *ct, const uint8_t *sk, uint8_t *ss) {
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    kb_op_begin();
    if (ct == NULL || sk == NULL || ss == NULL) return -1;
    if (kb_mlkem_decaps(k, ct, sk, tss) == 0) {
        memcpy(ss, tss, sizeof tss);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

int kcore_mlkem1024_keypair(const uint8_t seed[64], uint8_t pk[1568], uint8_t sk[3168]) {
    kb_op_begin();
    if (seed == NULL) return -1;
    return mlkem_keypair(KB_MLKEM1024, KCORE_MLKEM1024_PK, KCORE_MLKEM1024_SK, seed, pk, sk);
}

int kcore_mlkem1024_encaps(const uint8_t pk[1568], const uint8_t coins[32], uint8_t ct[1568], uint8_t ss[32]) {
    return mlkem_encaps(KB_MLKEM1024, KCORE_MLKEM1024_CT, pk, coins, ct, ss);
}

int kcore_mlkem1024_decaps(const uint8_t ct[1568], const uint8_t sk[3168], uint8_t ss[32]) {
    return mlkem_decaps(KB_MLKEM1024, ct, sk, ss);
}

int kcore_mlkem768_keypair(const uint8_t seed[64], uint8_t pk[1184], uint8_t sk[2400]) {
    kb_op_begin();
    if (seed == NULL) return -1;
    return mlkem_keypair(KB_MLKEM768, KCORE_MLKEM768_PK, KCORE_MLKEM768_SK, seed, pk, sk);
}

int kcore_mlkem768_encaps(const uint8_t pk[1184], const uint8_t coins[32], uint8_t ct[1088], uint8_t ss[32]) {
    return mlkem_encaps(KB_MLKEM768, KCORE_MLKEM768_CT, pk, coins, ct, ss);
}

int kcore_mlkem768_decaps(const uint8_t ct[1088], const uint8_t sk[2400], uint8_t ss[32]) {
    return mlkem_decaps(KB_MLKEM768, ct, sk, ss);
}

static int mldsa87_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk) {
    uint8_t tpk[KCORE_MLDSA87_PK];
    uint8_t tsk[KCORE_MLDSA87_SK];
    int rc = -1;
    if (pk == NULL || sk == NULL) return -1;
    if (kb_mldsa87_keypair(seed, tpk, tsk) == 0) {
        memcpy(pk, tpk, sizeof tpk);
        memcpy(sk, tsk, sizeof tsk);
        rc = 0;
    }
    kcore_wipe(tsk, sizeof tsk);
    return rc;
}

int kcore_mldsa87_keypair(const uint8_t seed[32], uint8_t pk[2592], uint8_t sk[4896]) {
    kb_op_begin();
    if (seed == NULL) return -1;
    return mldsa87_keypair(seed, pk, sk);
}

/* rnd NULL (kcore_mldsa87_sign_hedged): the backend draws it. */
static int mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                        const uint8_t *rnd, uint8_t *sig) {
    uint8_t tsig[KCORE_MLDSA87_SIG];
    static const uint8_t empty[1] = {0};
    int rc = -1;
    if (sk == NULL || sig == NULL) return -1;
    if ((msg == NULL && msglen != 0) || (ctx == NULL && ctxlen != 0) || ctxlen > KCORE_MLDSA_CTX_MAX) return -1;
    if (kb_mldsa87_sign(sk, msg != NULL ? msg : empty, msglen, ctx != NULL ? ctx : empty, ctxlen, rnd, tsig) == 0) {
        memcpy(sig, tsig, sizeof tsig);
        rc = 0;
    }
    kcore_wipe(tsig, sizeof tsig);
    return rc;
}

int kcore_mldsa87_sign(const uint8_t sk[4896], const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                       const uint8_t rnd[32], uint8_t sig[4627]) {
    kb_op_begin();
    if (rnd == NULL) return -1;
    return mldsa87_sign(sk, msg, msglen, ctx, ctxlen, rnd, sig);
}

int kcore_mldsa87_verify(const uint8_t pk[2592], const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                         const uint8_t sig[4627]) {
    static const uint8_t empty[1] = {0};
    kb_op_begin();
    if (pk == NULL || sig == NULL) return -1;
    if ((msg == NULL && msglen != 0) || (ctx == NULL && ctxlen != 0) || ctxlen > KCORE_MLDSA_CTX_MAX) return -1;
    return kb_mldsa87_verify(pk, msg != NULL ? msg : empty, msglen, ctx != NULL ? ctx : empty, ctxlen, sig);
}

/* --- 0.5.0: randomness from inside kcore (ELF node KCORE_1.4) ---------------------------------- */

#if defined(KCORE_TEST_HOOKS) && KCORE_TEST_HOOKS
/* Test-hooks builds only (never installed or packaged): fixed bytes for the calls below, consumed in
 * order; see src/kcore_backend.h. Not thread-safe, like the tests that use it. */
static uint8_t g_inject[256];
static size_t g_inject_len;
static size_t g_inject_pos;

/* KCORE_API: the prelinked test-hooks archive keeps this one extra symbol global. */
KCORE_API void kcore_test_inject(const uint8_t *bytes, size_t n) {
    if (n > sizeof g_inject) n = sizeof g_inject;
    if (n != 0) memcpy(g_inject, bytes, n);
    g_inject_len = n;
    g_inject_pos = 0;
}

static const uint8_t *injected(size_t n) {
    if (g_inject_len - g_inject_pos < n) return NULL;
    const uint8_t *p = g_inject + g_inject_pos;
    g_inject_pos += n;
    return p;
}
#else
#define injected(n) ((const uint8_t *)NULL)
#endif

static const uint8_t g_empty[1] = {0};

/* The first (up to) 256 bytes are drawn into a temporary, so a source that does not work at all
 * (FIPS provider not loaded, no OS generator) leaves out untouched. Should the source fail after
 * that, out is zeroed: none of a partial draw is released. */
int kcore_random(uint8_t *out, size_t len) {
    uint8_t first[256];
    kb_op_begin();
    if (out == NULL || len < 1 || len > KCORE_RANDOM_MAX) return -1;
    size_t n = len < sizeof first ? len : sizeof first;
    if (kb_random(first, n) != 0) return -1;
    memcpy(out, first, n);
    kcore_wipe(first, n);
    if (len == n || kb_random(out + n, len - n) == 0) return 0;
    kcore_wipe(out, len);
    return -1;
}

/* Arguments shared by every AEAD call: a pointer may be NULL only when its length is 0, lengths up to
 * KCORE_AEAD_MAX. */
static int aead_args_ok(const uint8_t *aad, size_t aadlen, const uint8_t *data, size_t datalen) {
    return !((aad == NULL && aadlen != 0) || (data == NULL && datalen != 0) || aadlen > KCORE_AEAD_MAX ||
             datalen > KCORE_AEAD_MAX);
}

int kcore_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                         uint8_t *out) {
    kb_op_begin();
    if (key == NULL || out == NULL || !aead_args_ok(aad, aadlen, pt, ptlen)) return -1;
    if (out == key || out == aad || out == pt) return -1;
    return kb_aes256gcm_seal(key, aad != NULL ? aad : g_empty, aadlen, pt != NULL ? pt : g_empty, ptlen,
                             injected(KCORE_GCM_IV), out);
}

int kcore_aes256gcm_open(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                         uint8_t *pt) {
    uint8_t none[1];
    kb_op_begin();
    if (key == NULL || in == NULL || inlen < KCORE_GCM_IV + KCORE_GCM_TAG) return -1;
    size_t ptlen = inlen - KCORE_GCM_IV - KCORE_GCM_TAG;
    if (!aead_args_ok(aad, aadlen, pt, ptlen)) return -1;
    if (pt != NULL && (pt == in || pt == key || pt == aad)) return -1;
    return kb_aes256gcm_open(key, aad != NULL ? aad : g_empty, aadlen, in, inlen, pt != NULL ? pt : none);
}

int kcore_mlkem1024_generate(uint8_t pk[1568], uint8_t sk[3168]) {
    kb_op_begin();
    return mlkem_keypair(KB_MLKEM1024, KCORE_MLKEM1024_PK, KCORE_MLKEM1024_SK, injected(KCORE_MLKEM_SEED), pk, sk);
}

int kcore_mlkem768_generate(uint8_t pk[1184], uint8_t sk[2400]) {
    kb_op_begin();
    return mlkem_keypair(KB_MLKEM768, KCORE_MLKEM768_PK, KCORE_MLKEM768_SK, injected(KCORE_MLKEM_SEED), pk, sk);
}

int kcore_mldsa87_generate(uint8_t pk[2592], uint8_t sk[4896]) {
    kb_op_begin();
    return mldsa87_keypair(injected(KCORE_MLDSA_SEED), pk, sk);
}

int kcore_mldsa87_sign_hedged(const uint8_t sk[4896], const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                              size_t ctxlen, uint8_t sig[4627]) {
    kb_op_begin();
    return mldsa87_sign(sk, msg, msglen, ctx, ctxlen, injected(KCORE_MLDSA_RND), sig);
}

/* Sealed message (docs/API-SPEC.md section 4): encapsulate to pk, then AES-256-GCM under the shared
 * secret, with the KEM ciphertext in front. The ciphertext reaches out only after both steps
 * succeeded; the shared secret is wiped either way. */
static int mlkem_seal(int k, size_t ctn, const uint8_t *pk, const uint8_t *aad, size_t aadlen, const uint8_t *pt,
                      size_t ptlen, uint8_t *out) {
    uint8_t tct[KCORE_MLKEM1024_CT];
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    kb_op_begin();
    if (pk == NULL || out == NULL || !aead_args_ok(aad, aadlen, pt, ptlen)) return -1;
    if (out == pk || out == aad || out == pt) return -1;
    const uint8_t *coins = injected(KCORE_MLKEM_COINS);
    const uint8_t *iv = injected(KCORE_GCM_IV);
    if (kb_mlkem_encaps(k, pk, coins, tct, tss) == 0 &&
        kb_aes256gcm_seal(tss, aad != NULL ? aad : g_empty, aadlen, pt != NULL ? pt : g_empty, ptlen, iv,
                          out + ctn) == 0) {
        memcpy(out, tct, ctn);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

/* Lengths first, then decapsulation (implicit rejection: a tampered KEM ciphertext gives another
 * key), then the GCM open, which releases plaintext only when the tag verified. */
static int mlkem_open(int k, size_t ctn, const uint8_t *sk, const uint8_t *aad, size_t aadlen, const uint8_t *in,
                      size_t inlen, uint8_t *pt) {
    uint8_t tss[KCORE_MLKEM_SS];
    uint8_t none[1];
    size_t overhead = ctn + KCORE_GCM_IV + KCORE_GCM_TAG;
    int rc = -1;
    kb_op_begin();
    if (sk == NULL || in == NULL || inlen < overhead) return -1;
    size_t ptlen = inlen - overhead;
    if (!aead_args_ok(aad, aadlen, pt, ptlen)) return -1;
    if (pt != NULL && (pt == in || pt == sk || pt == aad)) return -1;
    if (kb_mlkem_decaps(k, in, sk, tss) == 0 &&
        kb_aes256gcm_open(tss, aad != NULL ? aad : g_empty, aadlen, in + ctn, inlen - ctn, pt != NULL ? pt : none) ==
            0) {
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

int kcore_mlkem1024_seal(const uint8_t pk[1568], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                         uint8_t *out) {
    return mlkem_seal(KB_MLKEM1024, KCORE_MLKEM1024_CT, pk, aad, aadlen, pt, ptlen, out);
}

int kcore_mlkem1024_open(const uint8_t sk[3168], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                         uint8_t *pt) {
    return mlkem_open(KB_MLKEM1024, KCORE_MLKEM1024_CT, sk, aad, aadlen, in, inlen, pt);
}

int kcore_mlkem768_seal(const uint8_t pk[1184], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                        uint8_t *out) {
    return mlkem_seal(KB_MLKEM768, KCORE_MLKEM768_CT, pk, aad, aadlen, pt, ptlen, out);
}

int kcore_mlkem768_open(const uint8_t sk[2400], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                        uint8_t *pt) {
    return mlkem_open(KB_MLKEM768, KCORE_MLKEM768_CT, sk, aad, aadlen, in, inlen, pt);
}

/* --- 0.6.0: SHA-2, HMAC/HKDF-SHA-384, P-384, ML-KEM key checks, LMS (ELF node KCORE_1.5) -------- */

/* A pointer may be NULL only when its length is 0; lengths up to KCORE_AEAD_MAX. */
static int buf_ok(const uint8_t *p, size_t n) { return !(p == NULL && n != 0) && n <= KCORE_AEAD_MAX; }

static const uint8_t *or_empty(const uint8_t *p) { return p != NULL ? p : g_empty; }

int kcore_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    uint8_t t[KCORE_SHA256_LEN];
    kb_op_begin();
    if (out == NULL || !buf_ok(in, inlen) || out == in) return -1;
    if (kb_sha256(or_empty(in), inlen, t) != 0) return -1;
    memcpy(out, t, sizeof t);
    return 0;
}

int kcore_sha384(const uint8_t *in, size_t inlen, uint8_t out[48]) {
    uint8_t t[KCORE_SHA384_LEN];
    kb_op_begin();
    if (out == NULL || !buf_ok(in, inlen) || out == in) return -1;
    if (kb_sha384(or_empty(in), inlen, t) != 0) return -1;
    memcpy(out, t, sizeof t);
    return 0;
}

int kcore_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[48]) {
    uint8_t t[KCORE_SHA384_LEN];
    int rc = -1;
    kb_op_begin();
    if (out == NULL || !buf_ok(key, keylen) || !buf_ok(msg, msglen) || out == key || out == msg) return -1;
    if (kb_hmac_sha384(or_empty(key), keylen, or_empty(msg), msglen, t) == 0) {
        memcpy(out, t, sizeof t);
        rc = 0;
    }
    kcore_wipe(t, sizeof t);
    return rc;
}

/* saltlen 0: the RFC 5869 default salt, HashLen zero bytes. The output is derived into a temporary
 * and reaches out only on success. */
int kcore_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info,
                      size_t infolen, uint8_t *out, size_t outlen) {
    static const uint8_t zero_salt[KCORE_SHA384_LEN] = {0};
    uint8_t t[KCORE_HKDF_SHA384_MAX];
    int rc = -1;
    kb_op_begin();
    if (out == NULL || outlen < 1 || outlen > KCORE_HKDF_SHA384_MAX) return -1;
    if (!buf_ok(salt, saltlen) || !buf_ok(ikm, ikmlen) || !buf_ok(info, infolen)) return -1;
    if (infolen > KCORE_HKDF_SHA384_INFO_MAX) return -1;
    if (out == salt || out == ikm || out == info) return -1;
    if (saltlen == 0) {
        salt = zero_salt;
        saltlen = sizeof zero_salt;
    }
    if (kb_hkdf_sha384(salt, saltlen, or_empty(ikm), ikmlen, or_empty(info), infolen, t, outlen) == 0) {
        memcpy(out, t, outlen);
        rc = 0;
    }
    kcore_wipe(t, outlen);
    return rc;
}

int kcore_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen,
                             uint32_t iterations, uint8_t *out, size_t outlen) {
    uint8_t t[KCORE_PBKDF2_MAX_OUT];
    int rc = -1;
    kb_op_begin();
    if (out == NULL || outlen < 1 || outlen > KCORE_PBKDF2_MAX_OUT) return -1;
    if (iterations < 1 || iterations > KCORE_PBKDF2_MAX_ITER) return -1;
    if (!buf_ok(password, passlen) || !buf_ok(salt, saltlen)) return -1;
    if (out == password || out == salt) return -1;
    if (kb_pbkdf2_hmac_sha256(or_empty(password), passlen, or_empty(salt), saltlen, iterations, t, outlen) == 0) {
        memcpy(out, t, outlen);
        rc = 0;
    }
    kcore_wipe(t, outlen);
    return rc;
}

int kcore_p384_generate(uint8_t pk[97], uint8_t sk[48]) {
    uint8_t tpk[KCORE_P384_PK];
    uint8_t tsk[KCORE_P384_SK];
    int rc = -1;
    kb_op_begin();
    if (pk == NULL || sk == NULL || (void *)pk == (void *)sk) return -1;
    if (kb_p384_generate(tpk, tsk) == 0) {
        memcpy(pk, tpk, sizeof tpk);
        memcpy(sk, tsk, sizeof tsk);
        rc = 0;
    }
    kcore_wipe(tsk, sizeof tsk);
    return rc;
}

int kcore_p384_check_pk(const uint8_t pk[97]) {
    kb_op_begin();
    if (pk == NULL || pk[0] != 0x04) return -1;
    return kb_p384_check_pk(pk);
}

/* 1 when the big-endian scalar k is in 1..n-1 (n the P-384 group order): the borrow out of k - n is
 * 1 exactly when k < n. No branch on the secret bytes. */
static int p384_scalar_ok(const uint8_t k[48]) {
    static const uint8_t n[KCORE_P384_SK] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
        0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};
    unsigned borrow = 0, acc = 0;
    for (size_t i = KCORE_P384_SK; i-- > 0;) {
        unsigned d = (unsigned)k[i] - (unsigned)n[i] - borrow;
        borrow = (d >> 8u) & 1u;
        acc |= k[i];
    }
    return (int)(borrow & (unsigned)(acc != 0));
}

int kcore_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48]) {
    uint8_t t[KCORE_P384_SS];
    int rc = -1;
    kb_op_begin();
    if (sk == NULL || peer_pk == NULL || ss == NULL || ss == sk || ss == peer_pk) return -1;
    if (peer_pk[0] != 0x04 || !p384_scalar_ok(sk)) return -1;
    if (kb_p384_ecdh(sk, peer_pk, t) == 0) {
        memcpy(ss, t, sizeof t);
        rc = 0;
    }
    kcore_wipe(t, sizeof t);
    return rc;
}

int kcore_mlkem1024_check_pk(const uint8_t pk[1568]) {
    kb_op_begin();
    if (pk == NULL) return -1;
    return kb_mlkem_check_pk(KB_MLKEM1024, pk);
}

int kcore_mlkem1024_check_sk(const uint8_t sk[3168]) {
    kb_op_begin();
    if (sk == NULL) return -1;
    return kb_mlkem_check_sk(KB_MLKEM1024, sk);
}

int kcore_mlkem768_check_pk(const uint8_t pk[1184]) {
    kb_op_begin();
    if (pk == NULL) return -1;
    return kb_mlkem_check_pk(KB_MLKEM768, pk);
}

int kcore_mlkem768_check_sk(const uint8_t sk[2400]) {
    kb_op_begin();
    if (sk == NULL) return -1;
    return kb_mlkem_check_sk(KB_MLKEM768, sk);
}

/* The LMS logic (src/lms_verify.c) runs outside the FIPS module, which performs only its SHA-256
 * calls: a verified signature therefore reports indicator 0 in libkcore-fips. */
int kcore_lms_verify(const uint8_t *pk, size_t pklen, const uint8_t *msg, size_t msglen, const uint8_t *sig,
                     size_t siglen) {
    kb_op_begin();
    if (!buf_ok(pk, pklen) || !buf_ok(msg, msglen) || !buf_ok(sig, siglen) || pk == NULL || sig == NULL) return -1;
    if (kl_lms_verify(pk, pklen, or_empty(msg), msglen, sig, siglen) != 0) return -1;
    kb_note_unapproved();
    return 0;
}
