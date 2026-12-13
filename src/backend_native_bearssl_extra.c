/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * The 0.6.0 primitives of the BearSSL build (KCORE_AES_BACKEND=bearssl: WebAssembly, the MSVC CI
 * job, selectable on a host for testing): SHA-256 (br_sha256), SHA-384 (br_sha384), HMAC-SHA-384
 * (br_hmac over br_sha384_vtable) and HKDF-SHA-384 (RFC 5869 extract-then-expand over that HMAC,
 * below). external/bearssl/PIN records the upstream commit and the sha256 of every vendored file.
 *
 * P-384 is not available: no BearSSL elliptic-curve code is vendored, so kb_p384_* return -1 and
 * the three kcore_p384_* calls refuse in this build (docs/API-SPEC.md section 10).
 */
#include "kcore_backend.h"

#include "bearssl.h"

int kb_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    br_sha256_context c;
    br_sha256_init(&c);
    br_sha256_update(&c, in, inlen);
    br_sha256_out(&c, out);
    return 0;
}

int kb_sha384(const uint8_t *in, size_t inlen, uint8_t out[48]) {
    br_sha384_context c;
    br_sha384_init(&c);
    br_sha384_update(&c, in, inlen);
    br_sha384_out(&c, out);
    return 0;
}

int kb_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[48]) {
    br_hmac_key_context kc;
    br_hmac_context hc;
    br_hmac_key_init(&kc, &br_sha384_vtable, key, keylen);
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, msg, msglen);
    (void)br_hmac_out(&hc, out);
    kcore_wipe(&kc, sizeof kc);
    kcore_wipe(&hc, sizeof hc);
    return 0;
}

/* RFC 5869: PRK = HMAC(salt, IKM); T(i) = HMAC(PRK, T(i-1) || info || i), OKM = T(1) || T(2) || ...
 * truncated to outlen (at most 255 blocks, which the API layer guarantees). */
int kb_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info,
                   size_t infolen, uint8_t *out, size_t outlen) {
    br_hmac_key_context kc;
    br_hmac_context hc;
    uint8_t prk[48], t[48];
    size_t tlen = 0;
    if (outlen < 1 || outlen > 255u * sizeof t) return -1;
    if (kb_hmac_sha384(salt, saltlen, ikm, ikmlen, prk) != 0) return -1;
    br_hmac_key_init(&kc, &br_sha384_vtable, prk, sizeof prk);
    for (unsigned i = 1; outlen > 0; i++) {
        const uint8_t counter = (uint8_t)i;
        br_hmac_init(&hc, &kc, 0);
        br_hmac_update(&hc, t, tlen);
        br_hmac_update(&hc, info, infolen);
        br_hmac_update(&hc, &counter, 1);
        (void)br_hmac_out(&hc, t);
        tlen = sizeof t;
        size_t n = outlen < sizeof t ? outlen : sizeof t;
        memcpy(out, t, n);
        out += n;
        outlen -= n;
    }
    kcore_wipe(&kc, sizeof kc);
    kcore_wipe(&hc, sizeof hc);
    kcore_wipe(prk, sizeof prk);
    kcore_wipe(t, sizeof t);
    return 0;
}

/* RFC 2898 section 5.2 PBKDF2 with HMAC-SHA-256 over BearSSL's br_hmac. */
int kb_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen,
                          uint32_t iterations, uint8_t *out, size_t outlen) {
    br_hmac_key_context kc;
    br_hmac_context hc;
    uint8_t u[32], t[32], be[4];
    if (outlen < 1 || iterations < 1) return -1;
    br_hmac_key_init(&kc, &br_sha256_vtable, password, passlen);
    for (uint32_t blk = 1; outlen > 0; blk++) {
        be[0] = (uint8_t)((blk >> 24u) & 0xFFu);
        be[1] = (uint8_t)((blk >> 16u) & 0xFFu);
        be[2] = (uint8_t)((blk >> 8u) & 0xFFu);
        be[3] = (uint8_t)(blk & 0xFFu);
        br_hmac_init(&hc, &kc, 0);
        br_hmac_update(&hc, salt, saltlen);
        br_hmac_update(&hc, be, sizeof be);
        (void)br_hmac_out(&hc, u);
        memcpy(t, u, sizeof t);
        for (uint32_t j = 1; j < iterations; j++) {
            br_hmac_init(&hc, &kc, 0);
            br_hmac_update(&hc, u, sizeof u);
            (void)br_hmac_out(&hc, u);
            for (size_t k = 0; k < sizeof t; k++) t[k] ^= u[k];
        }
        size_t n = outlen < sizeof t ? outlen : sizeof t;
        memcpy(out, t, n);
        out += n;
        outlen -= n;
    }
    kcore_wipe(&kc, sizeof kc);
    kcore_wipe(&hc, sizeof hc);
    kcore_wipe(u, sizeof u);
    kcore_wipe(t, sizeof t);
    return 0;
}

/* No elliptic-curve code in this build. */
int kb_p384_generate(uint8_t pk[97], uint8_t sk[48]) {
    (void)pk;
    (void)sk;
    return -1;
}

int kb_p384_check_pk(const uint8_t pk[97]) {
    (void)pk;
    return -1;
}

int kb_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48]) {
    (void)sk;
    (void)peer_pk;
    (void)ss;
    return -1;
}

void kb_note_unapproved(void) {}
