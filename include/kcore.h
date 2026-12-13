/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore: the KnishIO shared crypto core (SHAKE256, WOTS+ chains, WOTS+ address (16 and 64 chains),
 * ML-KEM-1024/768, ML-DSA-87, and since 0.5.0 random bytes, AES-256-GCM, ML-KEM sealed messages and
 * key generation from kcore's own randomness; since 0.6.0 SHA-256, SHA-384, HMAC-SHA-384,
 * HKDF-SHA-384, PBKDF2-HMAC-SHA-256, P-384 ECDH, the ML-KEM key checks and LMS verification).
 * Every function except kcore_abi_version, kcore_fips_mode and kcore_last_indicator returns 0 on
 * success and -1 on invalid arguments or failure; on -1 no output is touched.
 *
 * Stack: the ML-DSA-87 calls use about 73 KiB (keypair), 110 KiB (sign) and 68 KiB (verify) of
 * stack (MLD_TOTAL_ALLOC_87_* in mldsa-native plus the wrappers' own buffers); call them on a
 * thread with at least 256 KiB.
 */
#ifndef KCORE_H
#define KCORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KCORE_VERSION_MAJOR 0
#define KCORE_VERSION_MINOR 6
#define KCORE_VERSION_PATCH 0
#define KCORE_VERSION_STRING "0.6.0"
#define KCORE_ABI_VERSION 1

#if defined(_WIN32)
#if defined(KCORE_BUILDING)
#define KCORE_API __declspec(dllexport)
#elif defined(KCORE_STATIC)
#define KCORE_API
#else
#define KCORE_API __declspec(dllimport)
#endif
#else
#define KCORE_API __attribute__((visibility("default")))
#endif

#define KCORE_MLKEM1024_PK 1568
#define KCORE_MLKEM1024_SK 3168
#define KCORE_MLKEM1024_CT 1568
#define KCORE_MLKEM768_PK 1184
#define KCORE_MLKEM768_SK 2400
#define KCORE_MLKEM768_CT 1088
#define KCORE_MLKEM_SS 32
#define KCORE_MLKEM_SEED 64
#define KCORE_MLKEM_COINS 32

#define KCORE_MLDSA87_PK 2592
#define KCORE_MLDSA87_SK 4896
#define KCORE_MLDSA87_SIG 4627
#define KCORE_MLDSA_SEED 32
#define KCORE_MLDSA_RND 32
#define KCORE_MLDSA_CTX_MAX 255

/* AES-256-GCM and sealed messages (since 0.5.0). */
#define KCORE_AES256_KEY 32
#define KCORE_GCM_IV 12
#define KCORE_GCM_TAG 16
/* Plaintext, ciphertext and associated-data limit, each (1 GiB). */
#define KCORE_AEAD_MAX 1073741824u
/* Most bytes one kcore_random call writes (1 MiB). */
#define KCORE_RANDOM_MAX 1048576u
/* Bytes a sealed message adds to its plaintext: KEM ciphertext, IV and tag. */
#define KCORE_MLKEM1024_SEAL_OVERHEAD (1568 + 12 + 16) /* 1596 */
#define KCORE_MLKEM768_SEAL_OVERHEAD (1088 + 12 + 16)  /* 1116 */

/* kcore_module_info never needs more than this many bytes, terminating NUL included. */
#define KCORE_MODULE_INFO_MAX 256

/* Returns KCORE_ABI_VERSION; bindings refuse a library whose value differs from the one they were
 * written for. */
KCORE_API int kcore_abi_version(void);

/* SHAKE256(in) -> outlen bytes; outlen 1..1048576. */
KCORE_API int kcore_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);

/* Advances n WOTS+ chains in place. chunks holds n*128 hex characters (no NULs); chunk i becomes
 * hex(SHAKE256(chunk, 64 bytes)) applied counts[i] times. counts 0..64; n 1..64; ways 1 or 4. */
KCORE_API int kcore_chains_hex(char *chunks, const int *counts, size_t n, int ways);

/* WOTS+ address of a 2048-hex key; writes 64 hex characters, no NUL. */
KCORE_API int kcore_wots_address(const char *key_hex2048, char *address_hex64);

/* WOTS+ address of an 8192-hex (64-chain) key; writes 64 hex characters, no NUL. */
KCORE_API int kcore_wots_address_v2(const char *key_hex8192, char *address_hex64);

KCORE_API int kcore_mlkem1024_keypair(const uint8_t seed[64], uint8_t pk[1568], uint8_t sk[3168]);
KCORE_API int kcore_mlkem1024_encaps(const uint8_t pk[1568], const uint8_t coins[32], uint8_t ct[1568],
                                     uint8_t ss[32]);
KCORE_API int kcore_mlkem1024_decaps(const uint8_t ct[1568], const uint8_t sk[3168], uint8_t ss[32]);

/* ML-KEM-768 (FIPS 203), the opt-in step-back parameter set. Same seed/coins contract as 1024. */
KCORE_API int kcore_mlkem768_keypair(const uint8_t seed[64], uint8_t pk[1184], uint8_t sk[2400]);
KCORE_API int kcore_mlkem768_encaps(const uint8_t pk[1184], const uint8_t coins[32], uint8_t ct[1088],
                                    uint8_t ss[32]);
KCORE_API int kcore_mlkem768_decaps(const uint8_t ct[1088], const uint8_t sk[2400], uint8_t ss[32]);

/* ML-DSA-87 (FIPS 204), pure variant. seed is the 32-byte key-generation seed (xi). */
KCORE_API int kcore_mldsa87_keypair(const uint8_t seed[32], uint8_t pk[2592], uint8_t sk[4896]);
/* Signs msg with context ctx (ctxlen 0..255; ctx may be NULL when ctxlen is 0; msg may be NULL when
 * msglen is 0). rnd must be 32 fresh random bytes (hedged signing) or 32 zero bytes (the FIPS 204
 * deterministic variant). */
KCORE_API int kcore_mldsa87_sign(const uint8_t sk[4896], const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                                 size_t ctxlen, const uint8_t rnd[32], uint8_t sig[4627]);
/* Returns 0 when sig is a valid signature of msg under pk and ctx; -1 otherwise or on invalid
 * arguments. */
KCORE_API int kcore_mldsa87_verify(const uint8_t pk[2592], const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                                   size_t ctxlen, const uint8_t sig[4627]);

/* Which library performs the cryptography (since 0.4.0).
 * kcore_fips_mode: 0 in the default build (kcore's own mlkem-native and mldsa-native code); 1 in the
 * FIPS build, where every operation is performed by the OpenSSL FIPS provider loaded at run time;
 * 2 in the FIPS build's test-hooks variant (never shipped); -1 when the FIPS build could not load
 * its provider, in which case every other call returns -1. */
KCORE_API int kcore_fips_mode(void);
/* The approved-service indicator ("fips-indicator") of the calling thread's last kcore call, ANDed
 * over every module operation that call made: 1 approved, 0 not approved, -1 when the call made no
 * module operation (refused arguments, chain counts of 0) and always in the default build. */
KCORE_API int kcore_last_indicator(void);
/* Writes a NUL-terminated description of the library that performs the cryptography (name,
 * version, build) to out. cap must hold the description and its NUL; KCORE_MODULE_INFO_MAX always
 * does. */
KCORE_API int kcore_module_info(char *out, size_t cap);

/*
 * Since 0.5.0 (ELF version node KCORE_1.4): calls whose randomness comes from inside kcore. The
 * default build reads the operating system's generator (getrandom on Linux and Android, getentropy
 * on macOS and WebAssembly, ProcessPrng on Windows) and never falls back to a weaker source; the
 * FIPS build lets the module generate it. Pointer rules as above: a pointer may be NULL only when
 * its length is 0. Output buffers must not overlap inputs; identical pointers are refused.
 */

/* Writes len (1..KCORE_RANDOM_MAX) random bytes to out. */
KCORE_API int kcore_random(uint8_t *out, size_t len);

/* AES-256-GCM with a random 96-bit IV generated inside kcore. Writes IV || ciphertext || tag
 * (ptlen + 28 bytes) to out; ptlen and aadlen 0..KCORE_AEAD_MAX. Because the IV is random, NIST
 * SP 800-38D section 8.3 limits one key to 2^32 seal calls; kcore keeps no count, the caller must. */
KCORE_API int kcore_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt,
                                   size_t ptlen, uint8_t *out);
/* Opens IV || ciphertext || tag (inlen 28..KCORE_AEAD_MAX + 28) into pt (inlen - 28 bytes). The tag
 * is checked before any plaintext reaches pt; on -1 pt is untouched. May allocate up to inlen bytes
 * of scratch (allocation failure returns -1). */
KCORE_API int kcore_aes256gcm_open(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *in,
                                   size_t inlen, uint8_t *pt);

/* Key pairs from fresh randomness; the seed never leaves kcore. */
KCORE_API int kcore_mlkem1024_generate(uint8_t pk[1568], uint8_t sk[3168]);
KCORE_API int kcore_mlkem768_generate(uint8_t pk[1184], uint8_t sk[2400]);
KCORE_API int kcore_mldsa87_generate(uint8_t pk[2592], uint8_t sk[4896]);

/* Sealed message to an ML-KEM public key: KEM ciphertext || IV || AES-256-GCM ciphertext || tag,
 * ptlen + KCORE_MLKEM1024_SEAL_OVERHEAD (or ..._768_...) bytes. The 32-byte shared secret is the
 * AES-256 key; aad (0..KCORE_AEAD_MAX bytes) is authenticated, not encrypted. With empty aad the
 * format equals the KnishIO SDK wallet envelope (cipherText, then encryptedMessage). */
KCORE_API int kcore_mlkem1024_seal(const uint8_t pk[1568], const uint8_t *aad, size_t aadlen, const uint8_t *pt,
                                   size_t ptlen, uint8_t *out);
/* Opens a sealed message (inlen >= overhead) into pt (inlen - overhead bytes); -1 with pt untouched
 * when the key, the aad or any byte of the message does not match. */
KCORE_API int kcore_mlkem1024_open(const uint8_t sk[3168], const uint8_t *aad, size_t aadlen, const uint8_t *in,
                                   size_t inlen, uint8_t *pt);
KCORE_API int kcore_mlkem768_seal(const uint8_t pk[1184], const uint8_t *aad, size_t aadlen, const uint8_t *pt,
                                  size_t ptlen, uint8_t *out);
KCORE_API int kcore_mlkem768_open(const uint8_t sk[2400], const uint8_t *aad, size_t aadlen, const uint8_t *in,
                                  size_t inlen, uint8_t *pt);

/* Hedged ML-DSA-87 signing (FIPS 204) with rnd generated inside kcore; same arguments as
 * kcore_mldsa87_sign without rnd. */
KCORE_API int kcore_mldsa87_sign_hedged(const uint8_t sk[4896], const uint8_t *msg, size_t msglen,
                                        const uint8_t *ctx, size_t ctxlen, uint8_t sig[4627]);

/*
 * Since 0.6.0 (ELF version node KCORE_1.5): SHA-2, HMAC and HKDF over SHA-384, PBKDF2-HMAC-SHA-256,
 * P-384 ECDH, the FIPS 203 key checks and RFC 8554 LMS verification. Same rules as the 0.5.0 calls:
 * every input length is at most KCORE_AEAD_MAX, a pointer may be NULL only when its length is 0, and
 * output buffers must not overlap inputs (identical pointers are refused). P-384 is not available in
 * the WebAssembly and BearSSL builds: the three kcore_p384_* calls return -1 there.
 */
#define KCORE_SHA256_LEN 32
#define KCORE_SHA384_LEN 48
#define KCORE_HKDF_SHA384_MAX (255u * 48u) /* 12240 */
#define KCORE_HKDF_SHA384_INFO_MAX 32768u  /* OpenSSL's HKDF info limit, applied in every build */
#define KCORE_PBKDF2_MAX_OUT 1024u
#define KCORE_PBKDF2_MAX_ITER 10000000u
#define KCORE_P384_PK 97                   /* 0x04 || X || Y */
#define KCORE_P384_SK 48                   /* big-endian scalar */
#define KCORE_P384_SS 48                   /* x-coordinate of the shared point */

KCORE_API int kcore_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]);
KCORE_API int kcore_sha384(const uint8_t *in, size_t inlen, uint8_t out[48]);
KCORE_API int kcore_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen,
                                uint8_t out[48]);
/* RFC 5869 with SHA-384; saltlen 0 means the default salt of 48 zero bytes; infolen at most
 * KCORE_HKDF_SHA384_INFO_MAX; outlen 1..KCORE_HKDF_SHA384_MAX. */
KCORE_API int kcore_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen,
                                const uint8_t *info, size_t infolen, uint8_t *out, size_t outlen);
/* PBKDF2-HMAC-SHA-256 (RFC 2898 / NIST SP 800-132): outlen 1..KCORE_PBKDF2_MAX_OUT, iterations
 * 1..KCORE_PBKDF2_MAX_ITER. In libkcore-fips, the OpenSSL FIPS provider enforces SP 800-132 floors
 * (iterations >= 1000, saltlen >= 16, outlen >= 14, passlen >= 1) and returns -1 for weaker inputs. */
KCORE_API int kcore_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen,
                                       uint32_t iterations, uint8_t *out, size_t outlen);
/* P-384 key pair from fresh randomness: pk uncompressed (0x04 || X || Y), sk the big-endian scalar. */
KCORE_API int kcore_p384_generate(uint8_t pk[97], uint8_t sk[48]);
/* 0 when pk is an uncompressed point that passes full public-key validation (NIST SP 800-56A Rev. 3
 * section 5.6.2.3.3: coordinates in range, on the curve, not the point at infinity). */
KCORE_API int kcore_p384_check_pk(const uint8_t pk[97]);
/* ECDH: ss = x-coordinate of sk * peer_pk (48 bytes, big-endian). sk must be 1..n-1 and peer_pk must
 * pass kcore_p384_check_pk. */
KCORE_API int kcore_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48]);
/* FIPS 203 input checks: 0 when the key passes (section 7.2 modulus check for an encapsulation
 * key, section 7.3 hash check for a decapsulation key), -1 otherwise. */
KCORE_API int kcore_mlkem1024_check_pk(const uint8_t pk[1568]);
KCORE_API int kcore_mlkem1024_check_sk(const uint8_t sk[3168]);
KCORE_API int kcore_mlkem768_check_pk(const uint8_t pk[1184]);
KCORE_API int kcore_mlkem768_check_sk(const uint8_t sk[2400]);
/* 0 only when sig is a valid single-tree LMS signature (RFC 8554; SHA-256 and SHA-256/192 parameter
 * sets, no HSS) of msg under pk; -1 otherwise or on invalid arguments. Verification only. */
KCORE_API int kcore_lms_verify(const uint8_t *pk, size_t pklen, const uint8_t *msg, size_t msglen,
                               const uint8_t *sig, size_t siglen);

#ifdef __cplusplus
}
#endif

#endif /* KCORE_H */
