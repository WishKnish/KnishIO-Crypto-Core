/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * AES-256-GCM for the WebAssembly build (KCORE_AES_BACKEND=bearssl; selectable on a host for
 * testing) on BearSSL's constant-time code: br_aes_ct_ctr (bitsliced AES in CTR mode) and
 * br_ghash_ctmul32 (GHASH by constant-time 32-bit multiplication). external/bearssl/PIN records the
 * upstream commit and the sha256 of every vendored file.
 *
 * NIST SP 800-38D with a 96-bit IV: H = E(K, 0^128); J0 = IV || 0^31 || 1; the payload is CTR from
 * counter 2; tag = E(K, J0) xor GHASH_H(A || 0* || C || 0* || [len(A)]64 || [len(C)]64).
 * open computes and compares the tag in constant time before any plaintext is produced, so on -1
 * pt is untouched. Nothing is allocated; key schedules and GHASH state are wiped on return.
 */
#include "kcore_backend.h"

#include "bearssl.h"

static void be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8u;
    }
}

/* tag = E(K, J0) xor GHASH over aad and ct; ctx is the initialised CTR key schedule. */
static void gcm_tag(const br_aes_ct_ctr_keys *ctx, const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                    const uint8_t *ct, size_t ctlen, uint8_t tag[16]) {
    static const uint8_t zero_iv[12] = {0};
    uint8_t h[16] = {0};
    uint8_t y[16] = {0};
    uint8_t lens[16];
    /* Counter 0 over the zero IV: E(K, 0^128) xored into a zero block. */
    (void)br_aes_ct_ctr_run(ctx, zero_iv, 0, h, sizeof h);
    br_ghash_ctmul32(y, h, aad, aadlen);
    br_ghash_ctmul32(y, h, ct, ctlen);
    be64(lens, (uint64_t)aadlen << 3u);
    be64(lens + 8, (uint64_t)ctlen << 3u);
    br_ghash_ctmul32(y, h, lens, sizeof lens);
    /* Counter 1 (J0) over y gives the tag. */
    (void)br_aes_ct_ctr_run(ctx, iv, 1, y, sizeof y);
    memcpy(tag, y, sizeof y);
    kcore_wipe(h, sizeof h);
    kcore_wipe(y, sizeof y);
}

int kb_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                      const uint8_t iv[12], uint8_t *out) {
    br_aes_ct_ctr_keys ctx;
    uint8_t niv[12];
    if (iv == NULL) {
        if (kb_random(niv, sizeof niv) != 0) return -1;
        iv = niv;
    }
    br_aes_ct_ctr_init(&ctx, key, 32);
    uint8_t *ct = out + 12;
    memcpy(out, iv, 12);
    memmove(ct, pt, ptlen);
    (void)br_aes_ct_ctr_run(&ctx, iv, 2, ct, ptlen);
    gcm_tag(&ctx, iv, aad, aadlen, ct, ptlen, ct + ptlen);
    kcore_wipe(&ctx, sizeof ctx);
    return 0;
}

int kb_aes256gcm_open(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                      uint8_t *pt) {
    br_aes_ct_ctr_keys ctx;
    uint8_t tag[16];
    const uint8_t *iv = in;
    const uint8_t *ct = in + 12;
    size_t ctlen = inlen - 28;
    br_aes_ct_ctr_init(&ctx, key, 32);
    gcm_tag(&ctx, iv, aad, aadlen, ct, ctlen, tag);
    uint32_t diff = 0;
    for (size_t i = 0; i < sizeof tag; i++) diff |= (uint32_t)tag[i] ^ (uint32_t)ct[ctlen + i];
    /* (diff - 1) >> 31 is 1 exactly when diff == 0 (diff < 256). */
    int ok = (int)((diff - 1u) >> 31u);
    if (ok) {
        memmove(pt, ct, ctlen);
        (void)br_aes_ct_ctr_run(&ctx, iv, 2, pt, ctlen);
    }
    kcore_wipe(&ctx, sizeof ctx);
    kcore_wipe(tag, sizeof tag);
    return ok ? 0 : -1;
}
