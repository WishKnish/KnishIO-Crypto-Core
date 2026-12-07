/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * The private seam between kcore's API layer and the library that performs the cryptography.
 *
 * src/kcore.c (the API layer) checks every argument, writes results into its own temporary buffers
 * and copies them out only on success (so no output is touched on -1), wipes secrets, hex-encodes,
 * and builds the WOTS+ address from the two primitives below. The backend only computes:
 * src/backend_native.c on mlkem-native and mldsa-native (the default build), or src/backend_ossl.c
 * on the OpenSSL FIPS Provider (KCORE_BACKEND=openssl-fips, libkcore-fips).
 *
 * Every kb_* function except the introspection functions at the end returns 0 on success and
 * -1 on failure, and is only called with arguments the API layer has already checked: non-NULL
 * pointers (an empty message or context points at a zero byte), lengths inside the limits of
 * include/kcore.h, and output buffers of the full size of the parameter set.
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

int kb_mlkem_keypair(int k, const uint8_t seed[64], uint8_t *pk, uint8_t *sk);
int kb_mlkem_encaps(int k, const uint8_t *pk, const uint8_t coins[32], uint8_t *ct, uint8_t ss[32]);
int kb_mlkem_decaps(int k, const uint8_t *ct, const uint8_t *sk, uint8_t ss[32]);

int kb_mldsa87_keypair(const uint8_t seed[32], uint8_t *pk, uint8_t *sk);
/* Pure ML-DSA-87 (FIPS 204 Algorithm 2) with context ctx (ctxlen 0..255). */
int kb_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                    const uint8_t rnd[32], uint8_t *sig);
int kb_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *sig);

/* kcore_fips_mode and kcore_last_indicator (include/kcore.h), and the NUL-terminated module
 * description kcore_module_info copies out (shorter than KCORE_MODULE_INFO_MAX). Every kcore call
 * that can perform cryptography starts with kb_op_begin: kcore_last_indicator then reports the AND
 * of the indicators of the backend operations made until the next kb_op_begin on the same thread
 * (-1 if there were none). */
int kb_fips_mode(void);
int kb_last_indicator(void);
const char *kb_module_info(void);
void kb_op_begin(void);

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
