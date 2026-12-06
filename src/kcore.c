/*
 * kcore: SHAKE256, WOTS+ chains, WOTS+ address (16 and 64 chains) and ML-KEM-1024/768 on
 * mlkem-native v1.2.0; ML-DSA-87 on mldsa-native v2.1.0.
 *
 * Every kcmlk* symbol below is compiled by mlkem_multilevel.c under the `kcmlk` namespace; with
 * MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202 the permutations use mlkem-native's native backend (on a
 * Cortex-A72 build: x1_scalar and x4_v8a_scalar), otherwise portable C. Every kcmld* symbol is
 * compiled by mldsa_native_unit.c under the `kcmld` namespace.
 */
#include "kcore.h"

#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#endif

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

/* mldsa_native.h (v2.1.0) API with the kcmld namespace, ML-DSA-87, no context parameter. */
int kcmld_keypair_internal(uint8_t pk[2592], uint8_t sk[4896], const uint8_t seed[32]);
int kcmld_signature_internal(uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *pre, size_t prelen,
                             const uint8_t rnd[32], const uint8_t sk[4896], int externalmu);
int kcmld_verify(const uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                 const uint8_t pk[2592]);

#define KCORE_RATE 136u
#define KCORE_CHUNK 128u
#define KCORE_STEP_OUT 64u
#define KCORE_MAX_OUT 1048576u
#define KCORE_MAX_CHAINS 64u
#define KCORE_MAX_COUNT 64

int kcore_abi_version(void) { return KCORE_ABI_VERSION; }

static const char kcore_digits[] = "0123456789abcdef";

static void hex_encode(const uint8_t *data, size_t len, char *out) {
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = kcore_digits[(unsigned)data[i] >> 4u];
        out[2 * i + 1] = kcore_digits[(unsigned)data[i] & 0x0fu];
    }
}

/* Zeroes secret scratch (ML-KEM keys, shared secrets, WOTS+ chain preimages) before a stack frame is
 * released, in a way the optimiser cannot drop as a dead store; same technique as mlkem-native's
 * mlk_zeroize (verify.h). */
static void kcore_wipe(void *p, size_t n) {
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#else
    memset(p, 0, n);
    __asm__ volatile("" : : "r"(p) : "memory");
#endif
}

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
    hex_encode(out, KCORE_STEP_OUT, chunk);
    kcore_wipe(state, sizeof state);
    kcore_wipe(block, sizeof block);
    kcore_wipe(out, sizeof out);
}

int kcore_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    if (out == NULL || (in == NULL && inlen != 0) || outlen < 1 || outlen > KCORE_MAX_OUT) {
        return -1;
    }
    static const uint8_t empty = 0;
    kcmlk_shake256(out, outlen, in != NULL ? in : &empty, inlen);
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
                if (lane[l] >= 0) hex_encode(out[l], KCORE_STEP_OUT, chunks + (size_t)lane[l] * KCORE_CHUNK);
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

int kcore_chains_hex(char *chunks, const int *counts, size_t n, int ways) {
    if (chunks == NULL || counts == NULL || n < 1 || n > KCORE_MAX_CHAINS || (ways != 1 && ways != 4)) {
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (counts[i] < 0 || counts[i] > KCORE_MAX_COUNT) return -1;
    }
    if (memchr(chunks, '\0', n * KCORE_CHUNK) != NULL) return -1;

    if (ways == 1) {
        chains_x1(chunks, counts, n);
    } else {
        chains_x4(chunks, counts, n);
    }
    return 0;
}

/* hex(SHAKE256(hex(SHAKE256(pk_0 ‖ … ‖ pk_{n-1}, 1024 bytes)), 32 bytes)) with pk_i = H^16(sk_i). */
static int wots_address(const char *key_hex, size_t chains, char *work, char *address_hex64) {
    int counts[KCORE_MAX_CHAINS];
    uint8_t digest[1024];
    char digest_hex[2048];
    uint8_t address[32];
    size_t key_len = chains * KCORE_CHUNK;

    if (key_hex == NULL || address_hex64 == NULL) return -1;
    if (memchr(key_hex, '\0', key_len) != NULL) return -1;
    memcpy(work, key_hex, key_len);
    for (size_t i = 0; i < chains; i++) counts[i] = 16;
    if (kcore_chains_hex(work, counts, chains, 4) != 0) return -1;
    kcmlk_shake256(digest, sizeof digest, (const uint8_t *)work, key_len);
    hex_encode(digest, sizeof digest, digest_hex);
    kcmlk_shake256(address, sizeof address, (const uint8_t *)digest_hex, sizeof digest_hex);
    hex_encode(address, sizeof address, address_hex64);
    return 0;
}

int kcore_wots_address(const char *key_hex2048, char *address_hex64) {
    char work[16 * KCORE_CHUNK];
    int rc = wots_address(key_hex2048, 16, work, address_hex64);
    kcore_wipe(work, sizeof work);
    return rc;
}

int kcore_wots_address_v2(const char *key_hex8192, char *address_hex64) {
    char work[64 * KCORE_CHUNK];
    int rc = wots_address(key_hex8192, 64, work, address_hex64);
    kcore_wipe(work, sizeof work);
    return rc;
}

int kcore_mlkem1024_keypair(const uint8_t seed[64], uint8_t pk[1568], uint8_t sk[3168]) {
    uint8_t tpk[KCORE_MLKEM1024_PK];
    uint8_t tsk[KCORE_MLKEM1024_SK];
    int rc = -1;
    if (seed == NULL || pk == NULL || sk == NULL) return -1;
    if (kcmlk1024_keypair_derand(tpk, tsk, seed) == 0) {
        memcpy(pk, tpk, sizeof tpk);
        memcpy(sk, tsk, sizeof tsk);
        rc = 0;
    }
    kcore_wipe(tsk, sizeof tsk);
    return rc;
}

int kcore_mlkem1024_encaps(const uint8_t pk[1568], const uint8_t coins[32], uint8_t ct[1568], uint8_t ss[32]) {
    uint8_t tct[KCORE_MLKEM1024_CT];
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    if (pk == NULL || coins == NULL || ct == NULL || ss == NULL) return -1;
    if (kcmlk1024_enc_derand(tct, tss, pk, coins) == 0) {
        memcpy(ct, tct, sizeof tct);
        memcpy(ss, tss, sizeof tss);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

int kcore_mlkem1024_decaps(const uint8_t ct[1568], const uint8_t sk[3168], uint8_t ss[32]) {
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    if (ct == NULL || sk == NULL || ss == NULL) return -1;
    if (kcmlk1024_dec(tss, ct, sk) == 0) {
        memcpy(ss, tss, sizeof tss);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

int kcore_mlkem768_keypair(const uint8_t seed[64], uint8_t pk[1184], uint8_t sk[2400]) {
    uint8_t tpk[KCORE_MLKEM768_PK];
    uint8_t tsk[KCORE_MLKEM768_SK];
    int rc = -1;
    if (seed == NULL || pk == NULL || sk == NULL) return -1;
    if (kcmlk768_keypair_derand(tpk, tsk, seed) == 0) {
        memcpy(pk, tpk, sizeof tpk);
        memcpy(sk, tsk, sizeof tsk);
        rc = 0;
    }
    kcore_wipe(tsk, sizeof tsk);
    return rc;
}

int kcore_mlkem768_encaps(const uint8_t pk[1184], const uint8_t coins[32], uint8_t ct[1088], uint8_t ss[32]) {
    uint8_t tct[KCORE_MLKEM768_CT];
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    if (pk == NULL || coins == NULL || ct == NULL || ss == NULL) return -1;
    if (kcmlk768_enc_derand(tct, tss, pk, coins) == 0) {
        memcpy(ct, tct, sizeof tct);
        memcpy(ss, tss, sizeof tss);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

int kcore_mlkem768_decaps(const uint8_t ct[1088], const uint8_t sk[2400], uint8_t ss[32]) {
    uint8_t tss[KCORE_MLKEM_SS];
    int rc = -1;
    if (ct == NULL || sk == NULL || ss == NULL) return -1;
    if (kcmlk768_dec(tss, ct, sk) == 0) {
        memcpy(ss, tss, sizeof tss);
        rc = 0;
    }
    kcore_wipe(tss, sizeof tss);
    return rc;
}

int kcore_mldsa87_keypair(const uint8_t seed[32], uint8_t pk[2592], uint8_t sk[4896]) {
    uint8_t tpk[KCORE_MLDSA87_PK];
    uint8_t tsk[KCORE_MLDSA87_SK];
    int rc = -1;
    if (seed == NULL || pk == NULL || sk == NULL) return -1;
    if (kcmld_keypair_internal(tpk, tsk, seed) == 0) {
        memcpy(pk, tpk, sizeof tpk);
        memcpy(sk, tsk, sizeof tsk);
        rc = 0;
    }
    kcore_wipe(tsk, sizeof tsk);
    return rc;
}

/* FIPS 204 Algorithm 2: M' = 0x00 || len(ctx) || ctx || M, with the prefix passed separately. */
int kcore_mldsa87_sign(const uint8_t sk[4896], const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                       const uint8_t rnd[32], uint8_t sig[4627]) {
    uint8_t pre[2 + KCORE_MLDSA_CTX_MAX];
    uint8_t tsig[KCORE_MLDSA87_SIG];
    static const uint8_t empty[1] = {0};
    int rc = -1;
    if (sk == NULL || rnd == NULL || sig == NULL) return -1;
    if ((msg == NULL && msglen != 0) || (ctx == NULL && ctxlen != 0) || ctxlen > KCORE_MLDSA_CTX_MAX) return -1;
    pre[0] = 0;
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen != 0) memcpy(pre + 2, ctx, ctxlen);
    if (kcmld_signature_internal(tsig, msg != NULL ? msg : empty, msglen, pre, 2 + ctxlen, rnd, sk, 0) == 0) {
        memcpy(sig, tsig, sizeof tsig);
        rc = 0;
    }
    kcore_wipe(pre, sizeof pre);
    kcore_wipe(tsig, sizeof tsig);
    return rc;
}

int kcore_mldsa87_verify(const uint8_t pk[2592], const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                         const uint8_t sig[4627]) {
    static const uint8_t empty[1] = {0};
    if (pk == NULL || sig == NULL) return -1;
    if ((msg == NULL && msglen != 0) || (ctx == NULL && ctxlen != 0) || ctxlen > KCORE_MLDSA_CTX_MAX) return -1;
    return kcmld_verify(sig, msg != NULL ? msg : empty, msglen, ctx != NULL ? ctx : empty, ctxlen, pk) == 0 ? 0 : -1;
}
