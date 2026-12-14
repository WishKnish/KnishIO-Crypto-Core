/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 WishKnish Corp. */
/*
 * Reference FIPS-compatible Hybrid Classical + Post-Quantum envelope (P-384 ECDH + ML-KEM-1024)
 * composed exclusively from Knish.IO Crypto Core 0.6.0 primitives (Aspen PQC Accelerated Migration
 * Plan §4.2 approved hybrid path).
 *
 * Wire format (rollback-safe versioned header):
 *   version (1B = 0x01) || alg_id (1B = 0x01 hybrid-p384-mlkem1024)
 *   || eph_p384_pk (97B) || mlkem1024_ct (1568B) || aes256gcm_sealed (ptlen + 28B)
 *
 * Key derivation binds BOTH shared secrets and the full public transcript via HKDF-SHA384:
 *   ikm  = ss_mlkem1024 (32B) || ss_p384 (48B)
 *   info = "knishio:hybrid-p384-mlkem1024:v1" || eph_p384_pk || recipient_p384_pk || mlkem1024_ct || aad
 *   cek  = HKDF-SHA384(salt=0, ikm, info, 32)
 *   out  = AES-256-GCM-Seal(cek, aad=header || aad, pt)
 */
#include <kcore.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HYBRID_ENVELOPE_VERSION 0x01u
#define HYBRID_ALG_P384_MLKEM1024 0x01u
#define HYBRID_HEADER_LEN (2u + KCORE_P384_PK + KCORE_MLKEM1024_CT) /* 1667 bytes */
#define HYBRID_OVERHEAD (HYBRID_HEADER_LEN + KCORE_GCM_IV + KCORE_GCM_TAG) /* 1695 bytes */

static void wipe_bytes(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static int derive_hybrid_cek(
    const uint8_t ss_mlkem[KCORE_MLKEM_SS],
    const uint8_t ss_p384[KCORE_P384_SS],
    const uint8_t eph_p384_pk[KCORE_P384_PK],
    const uint8_t recip_p384_pk[KCORE_P384_PK],
    const uint8_t mlkem_ct[KCORE_MLKEM1024_CT],
    const uint8_t *aad,
    size_t aadlen,
    uint8_t cek_out[KCORE_AES256_KEY]
) {
    static const uint8_t label[] = "knishio:hybrid-p384-mlkem1024:v1";
    const size_t label_len = sizeof(label) - 1u;
    uint8_t ikm[KCORE_MLKEM_SS + KCORE_P384_SS];
    size_t info_len = label_len + KCORE_P384_PK + KCORE_P384_PK + KCORE_MLKEM1024_CT + aadlen;
    if (info_len > KCORE_HKDF_SHA384_INFO_MAX) {
        return -1;
    }
    uint8_t *info = (uint8_t *)malloc(info_len);
    if (info == NULL) {
        return -1;
    }
    memcpy(ikm, ss_mlkem, KCORE_MLKEM_SS);
    memcpy(ikm + KCORE_MLKEM_SS, ss_p384, KCORE_P384_SS);

    size_t off = 0u;
    memcpy(info + off, label, label_len);
    off += label_len;
    memcpy(info + off, eph_p384_pk, KCORE_P384_PK);
    off += KCORE_P384_PK;
    memcpy(info + off, recip_p384_pk, KCORE_P384_PK);
    off += KCORE_P384_PK;
    memcpy(info + off, mlkem_ct, KCORE_MLKEM1024_CT);
    off += KCORE_MLKEM1024_CT;
    if (aadlen > 0u && aad != NULL) {
        memcpy(info + off, aad, aadlen);
    }

    int rc = kcore_hkdf_sha384(NULL, 0u, ikm, sizeof(ikm), info, info_len, cek_out, KCORE_AES256_KEY);
    wipe_bytes(ikm, sizeof(ikm));
    wipe_bytes(info, info_len);
    free(info);
    return rc;
}

static int hybrid_seal(
    const uint8_t recip_p384_pk[KCORE_P384_PK],
    const uint8_t recip_mlkem_pk[KCORE_MLKEM1024_PK],
    const uint8_t *aad,
    size_t aadlen,
    const uint8_t *pt,
    size_t ptlen,
    uint8_t *out
) {
    uint8_t eph_p384_pk[KCORE_P384_PK];
    uint8_t eph_p384_sk[KCORE_P384_SK];
    uint8_t ss_p384[KCORE_P384_SS];
    uint8_t coins[KCORE_MLKEM_COINS];
    uint8_t mlkem_ct[KCORE_MLKEM1024_CT];
    uint8_t ss_mlkem[KCORE_MLKEM_SS];
    uint8_t cek[KCORE_AES256_KEY];
    uint8_t *full_aad = NULL;
    int rc = -1;

    if (kcore_p384_check_pk(recip_p384_pk) != 0 || kcore_mlkem1024_check_pk(recip_mlkem_pk) != 0) {
        goto cleanup;
    }
    if (kcore_p384_generate(eph_p384_pk, eph_p384_sk) != 0) {
        goto cleanup;
    }
    if (kcore_p384_ecdh(eph_p384_sk, recip_p384_pk, ss_p384) != 0) {
        goto cleanup;
    }
    if (kcore_random(coins, sizeof(coins)) != 0) {
        goto cleanup;
    }
    if (kcore_mlkem1024_encaps(recip_mlkem_pk, coins, mlkem_ct, ss_mlkem) != 0) {
        goto cleanup;
    }
    if (derive_hybrid_cek(ss_mlkem, ss_p384, eph_p384_pk, recip_p384_pk, mlkem_ct, aad, aadlen, cek) != 0) {
        goto cleanup;
    }

    out[0] = (uint8_t)HYBRID_ENVELOPE_VERSION;
    out[1] = (uint8_t)HYBRID_ALG_P384_MLKEM1024;
    memcpy(out + 2u, eph_p384_pk, KCORE_P384_PK);
    memcpy(out + 2u + KCORE_P384_PK, mlkem_ct, KCORE_MLKEM1024_CT);

    size_t full_aad_len = HYBRID_HEADER_LEN + aadlen;
    full_aad = (uint8_t *)malloc(full_aad_len);
    if (full_aad == NULL) {
        goto cleanup;
    }
    memcpy(full_aad, out, HYBRID_HEADER_LEN);
    if (aadlen > 0u && aad != NULL) {
        memcpy(full_aad + HYBRID_HEADER_LEN, aad, aadlen);
    }

    rc = kcore_aes256gcm_seal(cek, full_aad, full_aad_len, pt, ptlen, out + HYBRID_HEADER_LEN);

cleanup:
    wipe_bytes(eph_p384_sk, sizeof(eph_p384_sk));
    wipe_bytes(ss_p384, sizeof(ss_p384));
    wipe_bytes(coins, sizeof(coins));
    wipe_bytes(ss_mlkem, sizeof(ss_mlkem));
    wipe_bytes(cek, sizeof(cek));
    if (full_aad != NULL) {
        free(full_aad);
    }
    return rc;
}

static int hybrid_open(
    const uint8_t recip_p384_pk[KCORE_P384_PK],
    const uint8_t recip_p384_sk[KCORE_P384_SK],
    const uint8_t recip_mlkem_sk[KCORE_MLKEM1024_SK],
    const uint8_t *aad,
    size_t aadlen,
    const uint8_t *in,
    size_t inlen,
    uint8_t *pt_out
) {
    uint8_t ss_p384[KCORE_P384_SS];
    uint8_t ss_mlkem[KCORE_MLKEM_SS];
    uint8_t cek[KCORE_AES256_KEY];
    uint8_t *full_aad = NULL;
    int rc = -1;

    if (inlen < HYBRID_OVERHEAD) {
        return -1;
    }
    if (in[0] != (uint8_t)HYBRID_ENVELOPE_VERSION || in[1] != (uint8_t)HYBRID_ALG_P384_MLKEM1024) {
        return -1;
    }
    const uint8_t *eph_p384_pk = in + 2u;
    const uint8_t *mlkem_ct = in + 2u + KCORE_P384_PK;
    const uint8_t *aead_in = in + HYBRID_HEADER_LEN;
    size_t aead_len = inlen - HYBRID_HEADER_LEN;

    if (kcore_p384_check_pk(eph_p384_pk) != 0) {
        goto cleanup;
    }
    if (kcore_p384_ecdh(recip_p384_sk, eph_p384_pk, ss_p384) != 0) {
        goto cleanup;
    }
    if (kcore_mlkem1024_decaps(mlkem_ct, recip_mlkem_sk, ss_mlkem) != 0) {
        goto cleanup;
    }
    if (derive_hybrid_cek(ss_mlkem, ss_p384, eph_p384_pk, recip_p384_pk, mlkem_ct, aad, aadlen, cek) != 0) {
        goto cleanup;
    }

    size_t full_aad_len = HYBRID_HEADER_LEN + aadlen;
    full_aad = (uint8_t *)malloc(full_aad_len);
    if (full_aad == NULL) {
        goto cleanup;
    }
    memcpy(full_aad, in, HYBRID_HEADER_LEN);
    if (aadlen > 0u && aad != NULL) {
        memcpy(full_aad + HYBRID_HEADER_LEN, aad, aadlen);
    }

    rc = kcore_aes256gcm_open(cek, full_aad, full_aad_len, aead_in, aead_len, pt_out);

cleanup:
    wipe_bytes(ss_p384, sizeof(ss_p384));
    wipe_bytes(ss_mlkem, sizeof(ss_mlkem));
    wipe_bytes(cek, sizeof(cek));
    if (full_aad != NULL) {
        free(full_aad);
    }
    return rc;
}

int main(void) {
    static uint8_t p384_pk[KCORE_P384_PK];
    static uint8_t p384_sk[KCORE_P384_SK];
    static uint8_t kem_pk[KCORE_MLKEM1024_PK];
    static uint8_t kem_sk[KCORE_MLKEM1024_SK];
    const uint8_t msg[] = "aspen-accelerated-migration-hybrid-payload";
    const uint8_t aad[] = "tenant:acme:record:v1";
    const uint8_t bad_aad[] = "tenant:other:record:v1";
    uint8_t sealed[sizeof(msg) + HYBRID_OVERHEAD];
    uint8_t opened[sizeof(msg)];

    if (kcore_p384_generate(p384_pk, p384_sk) != 0) {
        return 1;
    }
    if (kcore_mlkem1024_generate(kem_pk, kem_sk) != 0) {
        return 2;
    }
    if (hybrid_seal(p384_pk, kem_pk, aad, sizeof(aad), msg, sizeof(msg), sealed) != 0) {
        return 3;
    }
    if (hybrid_open(p384_pk, p384_sk, kem_sk, aad, sizeof(aad), sealed, sizeof(sealed), opened) != 0) {
        return 4;
    }
    if (memcmp(opened, msg, sizeof(msg)) != 0) {
        return 5;
    }
    /* Tampered AAD must fail authentication */
    if (hybrid_open(p384_pk, p384_sk, kem_sk, bad_aad, sizeof(bad_aad), sealed, sizeof(sealed), opened) == 0) {
        return 6;
    }
    /* Tampered version/algorithm header must fail authentication */
    sealed[1] ^= 0x01u;
    if (hybrid_open(p384_pk, p384_sk, kem_sk, aad, sizeof(aad), sealed, sizeof(sealed), opened) == 0) {
        return 7;
    }

    wipe_bytes(p384_sk, sizeof(p384_sk));
    wipe_bytes(kem_sk, sizeof(kem_sk));
    puts("ok");
    return 0;
}
