/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore backend on mlkem-native v1.2.0 (ML-KEM-1024/768, and its FIPS 202 code for SHAKE256 and the
 * WOTS+ chains) and mldsa-native v2.1.0 (ML-DSA-87). The seam is src/kcore_backend.h.
 *
 * Every kcmlk* symbol below is compiled by mlkem_multilevel.c under the `kcmlk` namespace; with
 * MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202 the permutations use mlkem-native's native backend (on a
 * Cortex-A72 build: x1_scalar and x4_v8a_scalar), otherwise portable C. Every kcmld* symbol is
 * compiled by mldsa_native_unit.c under the `kcmld` namespace.
 */
#include "kcore.h"
#include "kcore_backend.h"

/* keccakf1600.h:20-96 under MLK_NAMESPACE(x) == kcmlk_##x. The x4 state layout is
 * implementation-defined: it is only ever touched through the x4 xor/extract helpers. */
void kcmlk_keccakf1600_extract_bytes(uint64_t *state, unsigned char *data, unsigned offset, unsigned length);
void kcmlk_keccakf1600_xor_bytes(uint64_t *state, const unsigned char *data, unsigned offset, unsigned length);
void kcmlk_keccakf1600x4_extract_bytes(uint64_t *state, unsigned char *data0, unsigned char *data1,
                                       unsigned char *data2, unsigned char *data3, unsigned offset,
                                       unsigned length);
void kcmlk_keccakf1600x4_xor_bytes(uint64_t *state, const unsigned char *data0, const unsigned char *data1,
                                   const unsigned char *data2, const unsigned char *data3, unsigned offset,
                                   unsigned length);
void kcmlk_keccakf1600x4_permute(uint64_t *state);
void kcmlk_keccakf1600_permute(uint64_t *state);

/* fips202.h:86-87 */
void kcmlk_shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);

/* mlkem_native.h:216-219, 282-286, 350-353 with the kcmlk1024 / kcmlk768 API namespaces. */
int kcmlk1024_keypair_derand(uint8_t pk[1568], uint8_t sk[3168], const uint8_t coins[64]);
int kcmlk1024_enc_derand(uint8_t ct[1568], uint8_t ss[32], const uint8_t pk[1568], const uint8_t coins[32]);
int kcmlk1024_dec(uint8_t ss[32], const uint8_t ct[1568], const uint8_t sk[3168]);
int kcmlk768_keypair_derand(uint8_t pk[1184], uint8_t sk[2400], const uint8_t coins[64]);
int kcmlk768_enc_derand(uint8_t ct[1088], uint8_t ss[32], const uint8_t pk[1184], const uint8_t coins[32]);
int kcmlk768_dec(uint8_t ss[32], const uint8_t ct[1088], const uint8_t sk[2400]);
/* mlkem_native.h:380-385, 407-412: the FIPS 203 section 7.2 modulus check and 7.3 hash check. */
int kcmlk1024_check_pk(const uint8_t pk[1568]);
int kcmlk1024_check_sk(const uint8_t sk[3168]);
int kcmlk768_check_pk(const uint8_t pk[1184]);
int kcmlk768_check_sk(const uint8_t sk[2400]);

/* mldsa_native.h (v2.1.0) API with the kcmld namespace, ML-DSA-87, no context parameter. */
int kcmld_keypair_internal(uint8_t pk[2592], uint8_t sk[4896], const uint8_t seed[32]);
int kcmld_signature_internal(uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *pre, size_t prelen,
                             const uint8_t rnd[32], const uint8_t sk[4896], int externalmu);
int kcmld_verify(const uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                 const uint8_t pk[2592]);

#define KCORE_RATE 136u
#define KCORE_STEP_OUT 64u

/* SHAKE256 padding of a 128-byte message at rate 136: 0x1F, zeros, 0x80 in the last byte. */
static void load_block(unsigned char block[KCORE_RATE], const char *chunk) {
    memcpy(block, chunk, KCORE_CHUNK);
    memset(block + KCORE_CHUNK, 0, KCORE_RATE - KCORE_CHUNK);
    block[KCORE_CHUNK] = 0x1F;
    block[KCORE_RATE - 1] = 0x80;
}

static void step_x1(char *chunk) {
    uint64_t state[25];
    unsigned char block[KCORE_RATE];
    unsigned char out[KCORE_STEP_OUT];
    memset(state, 0, sizeof state);
    load_block(block, chunk);
    kcmlk_keccakf1600_xor_bytes(state, block, 0, KCORE_RATE);
    kcmlk_keccakf1600_permute(state);
    kcmlk_keccakf1600_extract_bytes(state, out, 0, KCORE_STEP_OUT);
    kcore_hex_encode(out, KCORE_STEP_OUT, chunk);
    kcore_wipe(state, sizeof state);
    kcore_wipe(block, sizeof block);
    kcore_wipe(out, sizeof out);
}

int kb_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    kcmlk_shake256(out, outlen, in, inlen);
    return 0;
}

static void chains_x1(char *chunks, const int *counts, size_t n) {
    for (size_t i = 0; i < n; i++) {
        for (int s = 0; s < counts[i]; s++) {
            step_x1(chunks + i * KCORE_CHUNK);
        }
    }
}

/* Four lanes, each holding a chain index or -1, refilled in index order with the next chain whose
 * count is > 0. >= 2 active lanes: one x4 step (idle lanes xor and extract their own scratch
 * buffers); exactly 1 active lane: one x1 step. */
static void chains_x4(char *chunks, const int *counts, size_t n) {
    long lane[4];
    int remaining[4];
    size_t next = 0;
    unsigned char block[4][KCORE_RATE];
    unsigned char out[4][KCORE_STEP_OUT];
    uint64_t state[100];

    memset(block, 0, sizeof block);
    for (int l = 0; l < 4; l++) {
        lane[l] = -1;
        remaining[l] = 0;
        while (next < n && counts[next] == 0) next++;
        if (next < n) {
            lane[l] = (long)next;
            remaining[l] = counts[next];
            next++;
        }
    }

    for (;;) {
        int active = 0;
        int last = -1;
        for (int l = 0; l < 4; l++) {
            if (lane[l] >= 0) {
                active++;
                last = l;
            }
        }
        if (active == 0) break;

        if (active == 1) {
            step_x1(chunks + (size_t)lane[last] * KCORE_CHUNK);
        } else {
            for (int l = 0; l < 4; l++) {
                if (lane[l] >= 0) load_block(block[l], chunks + (size_t)lane[l] * KCORE_CHUNK);
            }
            memset(state, 0, sizeof state);
            kcmlk_keccakf1600x4_xor_bytes(state, block[0], block[1], block[2], block[3], 0, KCORE_RATE);
            kcmlk_keccakf1600x4_permute(state);
            kcmlk_keccakf1600x4_extract_bytes(state, out[0], out[1], out[2], out[3], 0, KCORE_STEP_OUT);
            for (int l = 0; l < 4; l++) {
                if (lane[l] >= 0) kcore_hex_encode(out[l], KCORE_STEP_OUT, chunks + (size_t)lane[l] * KCORE_CHUNK);
            }
        }

        for (int l = 0; l < 4; l++) {
            if (lane[l] < 0) continue;
            if (--remaining[l] > 0) continue;
            lane[l] = -1;
            while (next < n && counts[next] == 0) next++;
            if (next < n) {
                lane[l] = (long)next;
                remaining[l] = counts[next];
                next++;
            }
        }
    }
    kcore_wipe(state, sizeof state);
    kcore_wipe(block, sizeof block);
    kcore_wipe(out, sizeof out);
}

int kb_chains_hex(char *chunks, const int *counts, size_t n, int ways) {
    if (ways == 1) {
        chains_x1(chunks, counts, n);
    } else {
        chains_x4(chunks, counts, n);
    }
    return 0;
}

/* A NULL seed, coins or rnd (the 0.5.0 calls) is drawn here from kb_random and wiped after use. */
int kb_mlkem_keypair(int k, const uint8_t seed[64], uint8_t *pk, uint8_t *sk) {
    uint8_t fresh[KCORE_MLKEM_SEED];
    int rc = -1;
    if (seed == NULL) {
        if (kb_random(fresh, sizeof fresh) != 0) return -1;
        seed = fresh;
    }
    rc = k == KB_MLKEM1024 ? kcmlk1024_keypair_derand(pk, sk, seed) : kcmlk768_keypair_derand(pk, sk, seed);
    kcore_wipe(fresh, sizeof fresh);
    return rc == 0 ? 0 : -1;
}

int kb_mlkem_encaps(int k, const uint8_t *pk, const uint8_t coins[32], uint8_t *ct, uint8_t ss[32]) {
    uint8_t fresh[KCORE_MLKEM_COINS];
    int rc = -1;
    if (coins == NULL) {
        if (kb_random(fresh, sizeof fresh) != 0) return -1;
        coins = fresh;
    }
    rc = k == KB_MLKEM1024 ? kcmlk1024_enc_derand(ct, ss, pk, coins) : kcmlk768_enc_derand(ct, ss, pk, coins);
    kcore_wipe(fresh, sizeof fresh);
    return rc == 0 ? 0 : -1;
}

int kb_mlkem_decaps(int k, const uint8_t *ct, const uint8_t *sk, uint8_t ss[32]) {
    int rc = k == KB_MLKEM1024 ? kcmlk1024_dec(ss, ct, sk) : kcmlk768_dec(ss, ct, sk);
    return rc == 0 ? 0 : -1;
}

int kb_mlkem_check_pk(int k, const uint8_t *pk) {
    int rc = k == KB_MLKEM1024 ? kcmlk1024_check_pk(pk) : kcmlk768_check_pk(pk);
    return rc == 0 ? 0 : -1;
}

int kb_mlkem_check_sk(int k, const uint8_t *sk) {
    int rc = k == KB_MLKEM1024 ? kcmlk1024_check_sk(sk) : kcmlk768_check_sk(sk);
    return rc == 0 ? 0 : -1;
}

int kb_mldsa87_keypair(const uint8_t seed[32], uint8_t *pk, uint8_t *sk) {
    uint8_t fresh[KCORE_MLDSA_SEED];
    if (seed == NULL) {
        if (kb_random(fresh, sizeof fresh) != 0) return -1;
        seed = fresh;
    }
    int rc = kcmld_keypair_internal(pk, sk, seed);
    kcore_wipe(fresh, sizeof fresh);
    return rc == 0 ? 0 : -1;
}

/* FIPS 204 Algorithm 2: M' = 0x00 || len(ctx) || ctx || M, with the prefix passed separately. */
int kb_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                    const uint8_t rnd[32], uint8_t *sig) {
    uint8_t pre[2 + 255];
    uint8_t fresh[KCORE_MLDSA_RND];
    if (rnd == NULL) {
        if (kb_random(fresh, sizeof fresh) != 0) return -1;
        rnd = fresh;
    }
    pre[0] = 0;
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen != 0) memcpy(pre + 2, ctx, ctxlen);
    int rc = kcmld_signature_internal(sig, msg, msglen, pre, 2 + ctxlen, rnd, sk, 0);
    kcore_wipe(pre, sizeof pre);
    kcore_wipe(fresh, sizeof fresh);
    return rc == 0 ? 0 : -1;
}

int kb_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *sig) {
    return kcmld_verify(sig, msg, msglen, ctx, ctxlen, pk) == 0 ? 0 : -1;
}

int kb_fips_mode(void) { return 0; }

int kb_last_indicator(void) { return -1; }

void kb_op_begin(void) {}

#if !defined(KCORE_AES_INFO)
#error "the build defines KCORE_AES_INFO (the AES-256-GCM implementation, for kcore_module_info)"
#endif

/* The build named by kcore_module_info, from the definitions that select the vendored code: with none
 * of the four MLK_/MLD_ native-backend definitions both libraries compile their portable C, and
 * WebAssembly has no assembly backend (scripts/build-dist.sh wasm32 defines none, nor KCORE_PORTABLE).
 * MLK_CONFIG_NO_ASM and MLD_CONFIG_NO_ASM override them, as in the libraries' common.h. */
#if defined(MLK_CONFIG_USE_NATIVE_BACKEND_ARITH) && defined(MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202) && \
    !defined(MLK_CONFIG_NO_ASM)
#define KB_MLKEM_NATIVE 1
#elif (!defined(MLK_CONFIG_USE_NATIVE_BACKEND_ARITH) && !defined(MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202)) || \
    defined(MLK_CONFIG_NO_ASM)
#define KB_MLKEM_NATIVE 0
#else
#error "define both or neither of MLK_CONFIG_USE_NATIVE_BACKEND_ARITH and MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202"
#endif
#if defined(MLD_CONFIG_USE_NATIVE_BACKEND_ARITH) && defined(MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202) && \
    !defined(MLD_CONFIG_NO_ASM)
#define KB_MLDSA_NATIVE 1
#elif (!defined(MLD_CONFIG_USE_NATIVE_BACKEND_ARITH) && !defined(MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202)) || \
    defined(MLD_CONFIG_NO_ASM)
#define KB_MLDSA_NATIVE 0
#else
#error "define both or neither of MLD_CONFIG_USE_NATIVE_BACKEND_ARITH and MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202"
#endif
#if KB_MLKEM_NATIVE != KB_MLDSA_NATIVE
#error "mlkem-native and mldsa-native must both use assembly or both use portable C"
#endif

#if KB_MLKEM_NATIVE
#define KB_BUILD "native"
#elif defined(__wasm__)
#define KB_BUILD "wasm"
#else
#define KB_BUILD "portable"
#endif

const char *kb_module_info(void) {
    return "kcore " KB_BUILD ": mlkem-native 1.2.0 (0ba906cb), mldsa-native 2.1.0 (c9999d77), AES-256-GCM " KCORE_AES_INFO;
}
