/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * LMS signature verification (RFC 8554 section 5.4.2, Algorithms 6 and 6a, with the LM-OTS
 * candidate public key of section 4.6, Algorithm 4b), single tree only: HSS signatures are not
 * accepted. Parameter sets: the SHA-256 sets of RFC 8554 (LMS 0x05..0x09, LM-OTS 0x01..0x04, n = m
 * = 32) and the SHA-256/192 sets of the IANA LMS registry (LMS 0x0A..0x0E, LM-OTS 0x05..0x08, n = m
 * = 24, the first 24 bytes of SHA-256; NIST SP 800-208 lists their codes as TBD). Every other
 * typecode, the SHAKE sets included, is refused.
 *
 * Portable: built in every kcore variant and hashes only through kb_sha256, so in libkcore-fips the
 * module performs every SHA-256 while this logic runs outside it. Verification only; kcore has no
 * LMS signing and keeps no state. Nothing here is secret.
 *
 *   public key  u32 lmstype || u32 otstype || I[16] || T1[m]                  (24 + m bytes)
 *   signature   u32 q || u32 otstype || C[n] || y[p][n] || u32 lmstype || path[h][m]
 */
#include "kcore_backend.h"

#include <stdlib.h>

#define D_PBLC 0x8080u
#define D_MESG 0x8181u
#define D_LEAF 0x8282u
#define D_INTR 0x8383u

#define LMS_I 16u
#define LMS_MAX_N 32u
#define LMS_MAX_P 265u

struct lmots_params {
    uint32_t type;
    unsigned n, w, p, ls;
};

static const struct lmots_params LMOTS[] = {
    {0x01, 32, 1, 265, 7}, {0x02, 32, 2, 133, 6}, {0x03, 32, 4, 67, 4}, {0x04, 32, 8, 34, 0},
    {0x05, 24, 1, 200, 8}, {0x06, 24, 2, 101, 6}, {0x07, 24, 4, 51, 4}, {0x08, 24, 8, 26, 0},
};

static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) | ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)(v >> 16u);
    p[2] = (uint8_t)(v >> 8u);
    p[3] = (uint8_t)v;
}

static void put16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8u);
    p[1] = (uint8_t)v;
}

/* SHA-256 truncated to n bytes (32: SHA-256; 24: SHA-256/192). */
static int hash_n(const uint8_t *in, size_t inlen, uint8_t *out, unsigned n) {
    uint8_t full[32];
    if (kb_sha256(in, inlen, full) != 0) return -1;
    memcpy(out, full, n);
    return 0;
}

/* RFC 8554 section 3.1.3: the i-th w-bit value of S, most significant bits first. */
static unsigned coef(const uint8_t *s, unsigned i, unsigned w) {
    unsigned shift = 8u - (w * (i % (8u / w)) + w);
    return ((unsigned)s[(i * w) / 8u] >> shift) & ((1u << w) - 1u);
}

/* The LMS height and hash width m of typecode t; 0 when kcore does not accept t. */
static unsigned lms_params(uint32_t t, unsigned *m) {
    if (t >= 0x05 && t <= 0x09) {
        *m = 32;
        return 5u * (t - 0x04);
    }
    if (t >= 0x0A && t <= 0x0E) {
        *m = 24;
        return 5u * (t - 0x09);
    }
    return 0;
}

static const struct lmots_params *lmots_params(uint32_t t) {
    for (size_t i = 0; i < sizeof LMOTS / sizeof LMOTS[0]; i++) {
        if (LMOTS[i].type == t) return &LMOTS[i];
    }
    return NULL;
}

/* Algorithm 4b: the candidate LM-OTS public key Kc of msg under (I, q) from C and y. */
static int lmots_candidate(const struct lmots_params *o, const uint8_t *id, uint32_t q, const uint8_t *msg,
                           size_t msglen, const uint8_t *c, const uint8_t *y, uint8_t *kc) {
    uint8_t qc[LMS_MAX_N + 2];
    uint8_t step[LMS_I + 4 + 2 + 1 + LMS_MAX_N];
    uint8_t pblc[LMS_I + 4 + 2 + LMS_MAX_P * LMS_MAX_N];
    const unsigned n = o->n, top = (1u << o->w) - 1u;

    /* Q = H(I || u32(q) || u16(D_MESG) || C || message), one shot. */
    size_t qlen = LMS_I + 4 + 2 + n + msglen;
    uint8_t *qin = malloc(qlen);
    if (qin == NULL) return -1;
    memcpy(qin, id, LMS_I);
    put32(qin + LMS_I, q);
    put16(qin + LMS_I + 4, D_MESG);
    memcpy(qin + LMS_I + 6, c, n);
    if (msglen != 0) memcpy(qin + LMS_I + 6 + n, msg, msglen);
    int rc = hash_n(qin, qlen, qc, n);
    free(qin);
    if (rc != 0) return -1;

    /* Q || Cksm(Q) (section 4.4). */
    unsigned sum = 0;
    for (unsigned i = 0; i < n * 8u / o->w; i++) sum += top - coef(qc, i, o->w);
    put16(qc + n, (sum << o->ls) & 0xFFFFu);

    memcpy(step, id, LMS_I);
    put32(step + LMS_I, q);
    memcpy(pblc, id, LMS_I);
    put32(pblc + LMS_I, q);
    put16(pblc + LMS_I + 4, D_PBLC);
    for (unsigned i = 0; i < o->p; i++) {
        uint8_t *z = pblc + LMS_I + 6 + (size_t)i * n;
        memcpy(z, y + (size_t)i * n, n);
        put16(step + LMS_I + 4, i);
        for (unsigned j = coef(qc, i, o->w); j < top; j++) {
            step[LMS_I + 6] = (uint8_t)j;
            memcpy(step + LMS_I + 7, z, n);
            if (hash_n(step, LMS_I + 7 + n, z, n) != 0) return -1;
        }
    }
    return hash_n(pblc, LMS_I + 6 + (size_t)o->p * n, kc, n);
}

int kl_lms_verify(const uint8_t *pk, size_t pklen, const uint8_t *msg, size_t msglen, const uint8_t *sig,
                  size_t siglen) {
    uint8_t node[LMS_I + 4 + 2 + 2 * LMS_MAX_N];
    uint8_t tmp[LMS_MAX_N];
    unsigned m = 0;

    if (pklen < 8 || siglen < 8) return -1;
    const uint32_t lmstype = get32(pk), otstype = get32(pk + 4);
    const unsigned h = lms_params(lmstype, &m);
    const struct lmots_params *o = lmots_params(otstype);
    if (h == 0 || o == NULL || o->n != m || pklen != 24u + m) return -1;
    const size_t ots_len = 4u + (size_t)o->n + (size_t)o->p * o->n;
    if (siglen != 4u + ots_len + 4u + (size_t)h * m) return -1;
    const uint32_t q = get32(sig);
    if (get32(sig + 4) != otstype || get32(sig + 4 + ots_len) != lmstype || q >= (1u << h)) return -1;

    const uint8_t *id = pk + 8;
    const uint8_t *path = sig + 4 + ots_len + 4;
    if (lmots_candidate(o, id, q, msg, msglen, sig + 8, sig + 8 + o->n, tmp) != 0) return -1;

    /* Algorithm 6a: leaf H(I || u32(r) || u16(D_LEAF) || Kc), then up the authentication path. */
    uint32_t r = (1u << h) + q;
    memcpy(node, id, LMS_I);
    put32(node + LMS_I, r);
    put16(node + LMS_I + 4, D_LEAF);
    memcpy(node + LMS_I + 6, tmp, m);
    if (hash_n(node, LMS_I + 6 + m, tmp, m) != 0) return -1;
    for (unsigned i = 0; r > 1; i++, r >>= 1u) {
        const uint8_t *sib = path + (size_t)i * m;
        put32(node + LMS_I, r >> 1u);
        put16(node + LMS_I + 4, D_INTR);
        if (r & 1u) {
            memcpy(node + LMS_I + 6, sib, m);
            memcpy(node + LMS_I + 6 + m, tmp, m);
        } else {
            memcpy(node + LMS_I + 6, tmp, m);
            memcpy(node + LMS_I + 6 + m, sib, m);
        }
        if (hash_n(node, LMS_I + 6 + 2u * m, tmp, m) != 0) return -1;
    }

    /* Tc == T1, compared without an early exit. */
    uint32_t diff = 0;
    for (unsigned i = 0; i < m; i++) diff |= (uint32_t)tmp[i] ^ (uint32_t)pk[24 + i];
    return diff == 0 ? 0 : -1;
}
