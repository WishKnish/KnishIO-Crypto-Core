/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore: the KnishIO shared crypto core (SHAKE256, WOTS+ chains, WOTS+ address (16 and 64 chains),
 * ML-KEM-1024/768, ML-DSA-87).
 * Every function except kcore_abi_version, kcore_fips_mode and kcore_last_indicator returns 0 on
 * success and -1 on invalid arguments; on -1 no output is touched.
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
#define KCORE_VERSION_MINOR 4
#define KCORE_VERSION_PATCH 0
#define KCORE_VERSION_STRING "0.4.0"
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

#ifdef __cplusplus
}
#endif

#endif /* KCORE_H */
