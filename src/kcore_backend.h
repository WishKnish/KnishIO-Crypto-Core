/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * The private seam between kcore's API layer and the library that performs the cryptography.
 *
 * src/kcore.c (the API layer) checks every argument, writes results into its own temporary buffers
 * and copies them out only on success (so no output is touched on -1), wipes secrets, hex-encodes,
 * and builds the WOTS+ address and the sealed-message format from the primitives below. The
 * backend only computes: src/backend_native.c on mlkem-native and mldsa-native (the default build)
 * with src/kcore_random.c for randomness and src/aes_gcm_openssl.c (OpenSSL libcrypto, native
 * targets) or src/aes_gcm_bearssl.c (BearSSL, WebAssembly) for AES-256-GCM, or src/backend_ossl.c
 * on the OpenSSL FIPS Provider (KCORE_BACKEND=openssl-fips, libkcore-fips). Since 0.6.0 SHA-2,
 * HMAC, HKDF and P-384 come from src/backend_native_evp.c (OpenSSL libcrypto) or
 * src/backend_native_bearssl_extra.c (BearSSL; no P-384) in the default build, through
 * src/evp_extra.c in both OpenSSL builds; src/lms_verify.c is built in every variant.
 *
 * Every kb_* function except the introspection functions at the end returns 0 on success and
 * -1 on failure, and is only called with arguments the API layer has already checked: non-NULL
 * pointers (an empty message or context points at a zero byte), lengths inside the limits of
 * include/kcore.h, and output buffers of the full size of the parameter set.
 *
 * Randomness (since 0.5.0): a NULL seed, coins, rnd or IV asks the backend to generate it itself:
 * the native backend from kb_random, the FIPS backend inside the module (so the module can report
 * the operation as approved). A non-NULL value is only passed by the existing seeded calls and by
 * the test-hooks builds (KCORE_TEST_HOOKS), which inject fixed values for known-answer tests.
 */
#ifndef KCORE_BACKEND_H
#define KCORE_BACKEND_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#endif

/* One WOTS+ chain element: 128 hex characters. */
#define KCORE_CHUNK 128u

/* ML-KEM parameter set (the module rank k). */
#define KB_MLKEM768 3
#define KB_MLKEM1024 4

/* SHAKE256(in) -> outlen bytes (1..1048576). */
int kb_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);

/* Advances n (1..64) chains of KCORE_CHUNK hex characters in place, chain i counts[i] (0..64)
 * times: chunk = hex(SHAKE256(chunk, 64 bytes)). ways is 1 or 4, a hint the backend may ignore. */
int kb_chains_hex(char *chunks, const int *counts, size_t n, int ways);

/* seed NULL: the backend generates the key pair from its own randomness. */
int kb_mlkem_keypair(int k, const uint8_t seed[64], uint8_t *pk, uint8_t *sk);
/* coins NULL: the backend draws the encapsulation randomness itself. */
int kb_mlkem_encaps(int k, const uint8_t *pk, const uint8_t coins[32], uint8_t *ct, uint8_t ss[32]);
int kb_mlkem_decaps(int k, const uint8_t *ct, const uint8_t *sk, uint8_t ss[32]);

/* seed NULL: the backend generates the key pair from its own randomness. */
int kb_mldsa87_keypair(const uint8_t seed[32], uint8_t *pk, uint8_t *sk);
/* Pure ML-DSA-87 (FIPS 204 Algorithm 2) with context ctx (ctxlen 0..255). rnd NULL: hedged signing
 * with rnd from the backend's own randomness. */
int kb_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                    const uint8_t rnd[32], uint8_t *sig);
int kb_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *sig);

/* len (1..KCORE_RANDOM_MAX) random bytes: the operating system's generator (src/kcore_random.c)
 * or the module's DRBG. Never a weaker fallback; -1 if the source fails. */
int kb_random(uint8_t *out, size_t len);

/* AES-256-GCM with a 96-bit IV and a 128-bit tag. seal writes IV || ciphertext || tag (ptlen + 28
 * bytes) to out; iv NULL: the backend generates the IV (native: kb_random, FIPS: the module). out
 * is written only once the key, the IV and the cipher are ready; an internal library failure after
 * that zero-fills out (with OpenSSL only; it does not happen with valid arguments). open reads
 * IV || ciphertext || tag (inlen >= 28) and writes inlen - 28 bytes to pt only after the tag
 * verified; on -1 pt is untouched. pt and aad may be empty (pointing at a zero byte). */
int kb_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                      const uint8_t iv[12], uint8_t *out);
int kb_aes256gcm_open(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                      uint8_t *pt);
/* The AES-256-GCM implementation of the default build is named in kb_module_info through the
 * compile definition KCORE_AES_INFO (set by CMake and scripts/build-dist.sh). */

/* Since 0.6.0. SHA-256 / SHA-384 of in. */
int kb_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]);
int kb_sha384(const uint8_t *in, size_t inlen, uint8_t out[48]);
/* HMAC-SHA-384 (key and msg may be empty, pointing at a zero byte). */
int kb_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[48]);
/* RFC 5869 HKDF-SHA-384; salt is never empty here (the API layer passes 48 zero bytes for none);
 * outlen 1..12240. */
int kb_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info,
                   size_t infolen, uint8_t *out, size_t outlen);
/* RFC 2898 / SP 800-132 PBKDF2-HMAC-SHA-256; iterations 1..KCORE_PBKDF2_MAX_ITER, outlen
 * 1..KCORE_PBKDF2_MAX_OUT. */
int kb_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen,
                          uint32_t iterations, uint8_t *out, size_t outlen);
/* P-384: pk is 0x04 || X || Y (97 bytes), sk the 48-byte big-endian scalar, ss the x-coordinate. */
int kb_p384_generate(uint8_t pk[97], uint8_t sk[48]);
int kb_p384_check_pk(const uint8_t pk[97]);
int kb_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48]);
/* FIPS 203 section 7.2 (pk) and 7.3 (sk) input checks for parameter set k. */
int kb_mlkem_check_pk(int k, const uint8_t *pk);
int kb_mlkem_check_sk(int k, const uint8_t *sk);
/* Marks the current kcore call as not approved (indicator 0) in the FIPS build; a no-op otherwise.
 * kcore_lms_verify calls it: the LMS logic runs outside the module. */
void kb_note_unapproved(void);

/* src/lms_verify.c (portable, every build): 0 when sig is a valid single-tree RFC 8554 LMS signature
 * of msg under pk (lengths exact for the parameter sets in docs/API-SPEC.md section 10), else -1.
 * Hashes only through kb_sha256. msg is never NULL (an empty one points at a zero byte). */
int kl_lms_verify(const uint8_t *pk, size_t pklen, const uint8_t *msg, size_t msglen, const uint8_t *sig,
                  size_t siglen);

/* kcore_fips_mode and kcore_last_indicator (include/kcore.h), and the NUL-terminated module
 * description kcore_module_info copies out (shorter than KCORE_MODULE_INFO_MAX). Every kcore call
 * that can perform cryptography starts with kb_op_begin: kcore_last_indicator then reports the AND
 * of the indicators of the backend operations made until the next kb_op_begin on the same thread
 * (-1 if there were none). */
int kb_fips_mode(void);
int kb_last_indicator(void);
const char *kb_module_info(void);
void kb_op_begin(void);

#if defined(KCORE_TEST_HOOKS) && KCORE_TEST_HOOKS
/* Test-hooks builds only (never shipped): the next n bytes (at most 256) are consumed, in order,
 * by the calls that would otherwise let the backend generate randomness: a sealed message takes
 * coins (32) then IV (12); kcore_aes256gcm_seal an IV (12); *_generate a seed (64 or 32);
 * kcore_mldsa87_sign_hedged rnd (32). A call finding fewer bytes than it needs uses none. */
void kcore_test_inject(const uint8_t *bytes, size_t n);
#endif

/* Zeroes secret scratch (keys, shared secrets, WOTS+ chain preimages) before a stack frame is
 * released, in a way the optimiser cannot drop as a dead store; same technique as mlkem-native's
 * mlk_zeroize (verify.h). */
static inline void kcore_wipe(void *p, size_t n) {
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#else
    memset(p, 0, n);
    __asm__ volatile("" : : "r"(p) : "memory");
#endif
}

/* Lowercase hex of len bytes into out (2 * len characters, no NUL). */
static inline void kcore_hex_encode(const uint8_t *data, size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[(unsigned)data[i] >> 4u];
        out[2 * i + 1] = digits[(unsigned)data[i] & 0x0fu];
    }
}

#endif /* KCORE_BACKEND_H */
