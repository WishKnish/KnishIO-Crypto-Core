/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore_selftest <differential.json>
 *
 * Runs every case of <build>/vectors/differential.json (written by tests/gen_vectors.py, one case per
 * line) through kcore_* and compares with the case's `expect`. Chains run at ways 1 and 4. ML-KEM
 * cases run ML-KEM-1024, or ML-KEM-768 when they carry "set":768. Every ML-KEM keygen case checks
 * determinism, that sk embeds pk (FIPS 203 dk = dk_pke || ek || H(ek) || z) and that
 * decaps(encaps) returns the shared secret; the canonical cases (the fixture's mlkem1024.keygen and
 * mlkem768.keygen) also pin the public key bytes every SDK derives from the same seed, and the ACVP
 * keygen cases pin both keys. The ACVP sections (NIST sample vectors) also check encapsulation and
 * decapsulation outputs, implicit rejection of modified ciphertexts, and that kcore refuses keys
 * that fail the FIPS 203 input checks (-1, outputs untouched). ML-DSA-87 cases ("dseed", "dsk",
 * "dpk") check seeded keygen, signing and verification, the ACVP keygen, signing (deterministic and
 * hedged rnd) and verification sample vectors, and context binding. Finally the invalid-argument
 * contract: -1 and untouched outputs.
 *
 * Since 0.5.0: AES-256-GCM cases ("gkey": NIST CAVP and Wycheproof; open must return the plaintext,
 * or -1 with the output untouched for a tag failure, and seal/open must round-trip), Wycheproof
 * ML-KEM decapsulation ("dct"/"dss" on seeded cases) and ML-DSA-87 verification, the two frozen SDK
 * wallet envelopes as kcore_mlkem*_open known answers ("eseed"), and check_v05(): kcore_random
 * (refusals, two draws differ, parent and child differ across fork), generate/seal/open round trips,
 * a flipped bit in each part of a sealed message and in the aad, every truncation, the wrong key and
 * the argument contract, all -1 with outputs untouched. Built with KCORE_TEST_HOOKS=1 (the
 * kcore_selftest_hooks binary, never packaged) it also injects the cases' seeds, rnd, coins and IVs
 * into the 0.5.0 calls and pins their outputs: generate against ACVP keyGen, sign_hedged against ACVP
 * sigGen, aes256gcm_seal against CAVP/Wycheproof, and the sealed-message layout against ACVP
 * encapsulation. Since 0.6.0: Wycheproof HMAC-SHA-384 ("hmac384"), HKDF-SHA-384 ("hkdf384") and P-384
 * ECDH ("ecdh384"; every case -1 in a build without P-384, i.e. without KCORE_HAVE_P384), the LMS
 * vectors ("lms": NIST ACVP sigVer and RFC 8554 Appendix F split into single trees, with tampered
 * signatures, messages and q), and check_v06(): SHA-256/384 and HMAC-SHA-384 known answers, a P-384
 * agreement and refused public keys, the ML-KEM key checks on good and corrupted keys, and the
 * argument contract. Prints "SELFTEST ok <n>" (hooks build: "SELFTEST ok <n> hooks <h>") or
 * "SELFTEST FAIL <case id>".
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L /* fork, pipe */
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include "kcore.h"
#include "vecread.h"
#if defined(__x86_64__) || defined(_M_X64)
#include "kcore_cpu_x86.h"
#endif

#if defined(KCORE_TEST_HOOKS) && KCORE_TEST_HOOKS
#define HOOKS 1
void kcore_test_inject(const uint8_t *bytes, size_t n);
static int g_hooked;
#else
#define HOOKS 0
#endif
static int fail(const char *id, size_t idlen) {
    printf("SELFTEST FAIL %.*s\n", (int)idlen, id);
    return 1;
}

/* kcore_fips_mode(): 0 default build, 1 FIPS build, 2 FIPS test-hooks build. In mode 1 the module
 * draws encapsulation coins and non-zero ML-DSA rnd from its own DRBG, so cases that pin an output
 * of caller randomness are counted in g_skipped instead of run; determinism checks of those calls
 * become property checks (the outputs differ, and each decapsulates or verifies). */
static int g_mode;
static int g_skipped;

/* After a successful call: 1 when the indicator differs from what the build must report. hooked:
 * the call fed caller randomness to the module (encapsulation coins, a non-zero rnd), which only
 * the test-hooks build does and the module reports as not approved. */
static int bad_ind(int hooked) {
    int want = g_mode == 0 ? -1 : (g_mode == 2 && hooked) ? 0 : 1;
    return kcore_last_indicator() != want;
}

static int nonzero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc != 0;
}

typedef int (*seal_fn)(const uint8_t *pk, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                       uint8_t *out);
typedef int (*open_fn)(const uint8_t *sk, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                       uint8_t *pt);

/* One ML-KEM parameter set; pk_offset is where ek starts inside dk (384 * k). */
struct mlkem_set {
    int (*keypair)(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
    int (*encaps)(const uint8_t *pk, const uint8_t *coins, uint8_t *ct, uint8_t *ss);
    int (*decaps)(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
    size_t pk, sk, ct, pk_offset;
    int (*generate)(uint8_t *pk, uint8_t *sk);
    seal_fn seal;
    open_fn open;
    size_t overhead;
};
static const struct mlkem_set MLKEM1024 = {kcore_mlkem1024_keypair, kcore_mlkem1024_encaps, kcore_mlkem1024_decaps,
                                           KCORE_MLKEM1024_PK, KCORE_MLKEM1024_SK, KCORE_MLKEM1024_CT, 1536,
                                           kcore_mlkem1024_generate, kcore_mlkem1024_seal, kcore_mlkem1024_open,
                                           KCORE_MLKEM1024_SEAL_OVERHEAD};
static const struct mlkem_set MLKEM768 = {kcore_mlkem768_keypair, kcore_mlkem768_encaps, kcore_mlkem768_decaps,
                                          KCORE_MLKEM768_PK, KCORE_MLKEM768_SK, KCORE_MLKEM768_CT, 1152,
                                          kcore_mlkem768_generate, kcore_mlkem768_seal, kcore_mlkem768_open,
                                          KCORE_MLKEM768_SEAL_OVERHEAD};

/* 1 when any of the n bytes at p differs from b (an output that must be untouched). */
static int touched(const uint8_t *p, size_t n, uint8_t b) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != b) return 1;
    }
    return 0;
}

/* Returns 0 when key generation is deterministic, sk embeds pk, the optional expected pk and sk hex
 * match, encapsulation is deterministic (mode 1: two encapsulations differ) and decapsulation
 * recovers each shared secret. hex needs room for 2 * m->sk characters. */
static int check_mlkem(const struct mlkem_set *m, const uint8_t seed[64], const uint8_t coins[32],
                       const char *expect, size_t elen, const char *expect_sk, size_t sklen, char *hex) {
    uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK], pk2[KCORE_MLKEM1024_PK], sk2[KCORE_MLKEM1024_SK];
    uint8_t ct[KCORE_MLKEM1024_CT], ct2[KCORE_MLKEM1024_CT];
    uint8_t ss[KCORE_MLKEM_SS], ss2[KCORE_MLKEM_SS], dss[KCORE_MLKEM_SS];
    if (m->keypair(seed, pk, sk) != 0 || m->keypair(seed, pk2, sk2) != 0 || bad_ind(0)) return 1;
    if (memcmp(pk, pk2, m->pk) != 0 || memcmp(sk, sk2, m->sk) != 0) return 1;
    if (memcmp(sk + m->pk_offset, pk, m->pk) != 0) return 1;
    /* Canonical cases carry the byte-frozen public key (cross-SDK KAT); ACVP cases add sk. */
    if (expect != NULL) {
        if (elen != 2 * m->pk) return 1;
        vr_tohex(pk, m->pk, hex);
        if (memcmp(hex, expect, elen) != 0) return 1;
    }
    if (expect_sk != NULL) {
        if (sklen != 2 * m->sk) return 1;
        vr_tohex(sk, m->sk, hex);
        if (memcmp(hex, expect_sk, sklen) != 0) return 1;
    }
    if (m->encaps(pk, coins, ct, ss) != 0 || bad_ind(1) || m->encaps(pk, coins, ct2, ss2) != 0) return 1;
    if (g_mode == 1) {
        if (memcmp(ct, ct2, m->ct) == 0 || memcmp(ss, ss2, sizeof ss) == 0) return 1;
        if (m->decaps(ct2, sk, dss) != 0 || memcmp(dss, ss2, sizeof ss) != 0) return 1;
    } else if (memcmp(ct, ct2, m->ct) != 0 || memcmp(ss, ss2, sizeof ss) != 0) {
        return 1;
    }
    if (m->decaps(ct, sk, dss) != 0 || bad_ind(0) || memcmp(dss, ss, sizeof ss) != 0) return 1;
    return 0;
}

/* The case's parameter set: ML-KEM-1024 without "set", ML-KEM-768 with "set":768, NULL otherwise. */
static const struct mlkem_set *pick_set(const char *line) {
    size_t slen = 0;
    const char *set = vr_field(line, "set", &slen);
    if (set == NULL) return &MLKEM1024;
    if (slen == 3 && memcmp(set, "768", 3) == 0) return &MLKEM768;
    return NULL;
}

/* Reads hex field `name` of exactly n bytes into out; 0 on success. */
static int hex_field(const char *line, const char *name, uint8_t *out, size_t n) {
    size_t len = 0;
    const char *v = vr_field(line, name, &len);
    if (v == NULL || len != 2 * n) return 1;
    return vr_unhex(v, len, out) != 0;
}

/* The "valid" field: 1 or 0, or -1 when absent or malformed. */
static int valid_field(const char *line) {
    size_t len = 0;
    const char *v = vr_field(line, "valid", &len);
    if (v == NULL || len != 1 || (v[0] != '0' && v[0] != '1')) return -1;
    return v[0] - '0';
}

/* An entry point's result against a key-check case: 0 for a valid key; for an invalid key -1 with
 * the 0xA5-filled outputs untouched (first and last byte). */
static int check_refusal(int rc, int valid, const uint8_t *out1, size_t n1, const uint8_t *out2, size_t n2) {
    if (valid == 1) return rc != 0;
    if (rc != -1) return 1;
    if (out1[0] != 0xA5 || out1[n1 - 1] != 0xA5) return 1;
    if (out2 != NULL && (out2[0] != 0xA5 || out2[n2 - 1] != 0xA5)) return 1;
    return 0;
}

/* ACVP encapsulation (ek, coins, ct, ss) and encapsulation-key-check (ek, valid) cases. */
static int check_acvp_ek(const struct mlkem_set *m, const char *line, const char *ek, size_t eklen) {
    uint8_t pk[KCORE_MLKEM1024_PK], coins[KCORE_MLKEM_COINS];
    uint8_t ct[KCORE_MLKEM1024_CT], ss[KCORE_MLKEM_SS], want_ct[KCORE_MLKEM1024_CT], want_ss[KCORE_MLKEM_SS];
    size_t ctlen = 0;
    if (eklen != 2 * m->pk || vr_unhex(ek, eklen, pk) != 0) return 1;
    if (vr_field(line, "ct", &ctlen) != NULL) {
        if (g_mode == 1) { /* pins the output of caller coins */
            g_skipped++;
            return 0;
        }
        if (hex_field(line, "coins", coins, sizeof coins) != 0) return 1;
        if (hex_field(line, "ct", want_ct, m->ct) != 0 || hex_field(line, "ss", want_ss, sizeof want_ss) != 0) return 1;
        if (m->encaps(pk, coins, ct, ss) != 0 || bad_ind(1)) return 1;
        if (memcmp(ct, want_ct, m->ct) != 0 || memcmp(ss, want_ss, sizeof ss) != 0) return 1;
#if HOOKS
        /* Sealed-message layout (docs/API-SPEC.md section 4) on the ACVP-pinned encapsulation: with
         * the case's coins and a fixed IV injected, seal writes c, then exactly what AES-256-GCM
         * under the ACVP shared secret writes for the same IV, aad and plaintext. */
        static const uint8_t aad[4] = {'a', 'c', 'v', 'p'}, msg[13] = "kcore sealkat";
        static const uint8_t iv[KCORE_GCM_IV] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        uint8_t inject[KCORE_MLKEM_COINS + KCORE_GCM_IV];
        uint8_t sealed[KCORE_MLKEM1024_SEAL_OVERHEAD + sizeof msg], gcm[KCORE_GCM_IV + sizeof msg + KCORE_GCM_TAG];
        memcpy(inject, coins, sizeof coins);
        memcpy(inject + sizeof coins, iv, sizeof iv);
        kcore_test_inject(inject, sizeof inject);
        if (m->seal(pk, aad, sizeof aad, msg, sizeof msg, sealed) != 0 || bad_ind(1)) return 1;
        kcore_test_inject(iv, sizeof iv);
        if (kcore_aes256gcm_seal(want_ss, aad, sizeof aad, msg, sizeof msg, gcm) != 0) return 1;
        if (memcmp(sealed, want_ct, m->ct) != 0 || memcmp(sealed + m->ct, gcm, sizeof gcm) != 0) return 1;
        g_hooked++;
#endif
        return 0;
    }
    int valid = valid_field(line);
    if (valid < 0) return 1;
    memset(coins, 0, sizeof coins);
    memset(ct, 0xA5, sizeof ct);
    memset(ss, 0xA5, sizeof ss);
    int rc = m->encaps(pk, coins, ct, ss);
    return check_refusal(rc, valid, ct, m->ct, ss, sizeof ss) || (rc == 0 && bad_ind(1));
}

/* ACVP decapsulation (dk, ct, ss; includes modified ciphertexts) and decapsulation-key-check
 * (dk, valid) cases. */
static int check_acvp_dk(const struct mlkem_set *m, const char *line, const char *dk, size_t dklen) {
    uint8_t sk[KCORE_MLKEM1024_SK], ct[KCORE_MLKEM1024_CT], ss[KCORE_MLKEM_SS], want_ss[KCORE_MLKEM_SS];
    size_t sslen = 0;
    if (dklen != 2 * m->sk || vr_unhex(dk, dklen, sk) != 0) return 1;
    if (vr_field(line, "ss", &sslen) != NULL) {
        if (hex_field(line, "ct", ct, m->ct) != 0 || hex_field(line, "ss", want_ss, sizeof want_ss) != 0) return 1;
        if (m->decaps(ct, sk, ss) != 0 || bad_ind(0)) return 1;
        return memcmp(ss, want_ss, sizeof ss) != 0;
    }
    int valid = valid_field(line);
    if (valid < 0) return 1;
    memset(ct, 0, sizeof ct);
    memset(ss, 0xA5, sizeof ss);
    int rc = m->decaps(ct, sk, ss);
    return check_refusal(rc, valid, ss, sizeof ss, NULL, 0) || (rc == 0 && bad_ind(0));
}

/* Variable-length hex field `name` (at most cap bytes) into out; its byte length in *n. 0 on success. */
static int hex_var(const char *line, const char *name, uint8_t *out, size_t cap, size_t *n) {
    size_t len = 0;
    const char *v = vr_field(line, name, &len);
    if (v == NULL || len % 2 != 0 || len / 2 > cap) return 1;
    *n = len / 2;
    return vr_unhex(v, len, out) != 0;
}

/* ML-DSA-87 keygen case. With "expect" (ACVP keygen) the public and secret key bytes are pinned.
 * Otherwise (seeded cases with "rnd" and "msg"): keygen and signing are deterministic (mode 1 with a
 * non-zero rnd: both signatures verify), the signature verifies, and a changed message (or, for an
 * empty message, a changed signature byte) and a changed context are both rejected; a signature
 * made under a context verifies only under it. */
static int check_mldsa_seed(const char *line, const char *v, size_t len, const char *expect, size_t elen, char *hex,
                            uint8_t *msg, size_t msgcap) {
    uint8_t seed[KCORE_MLDSA_SEED], rnd[KCORE_MLDSA_RND];
    uint8_t pk[KCORE_MLDSA87_PK], sk[KCORE_MLDSA87_SK], pk2[KCORE_MLDSA87_PK], sk2[KCORE_MLDSA87_SK];
    uint8_t sig[KCORE_MLDSA87_SIG], sig2[KCORE_MLDSA87_SIG];
    static const uint8_t ctx[2] = {'k', 'c'};
    size_t msglen = 0, sklen = 0;
    if (len != 2 * KCORE_MLDSA_SEED || vr_unhex(v, len, seed) != 0) return 1;
    if (kcore_mldsa87_keypair(seed, pk, sk) != 0 || kcore_mldsa87_keypair(seed, pk2, sk2) != 0 || bad_ind(0)) return 1;
    if (memcmp(pk, pk2, sizeof pk) != 0 || memcmp(sk, sk2, sizeof sk) != 0) return 1;
    if (expect != NULL) {
        const char *expect_sk = vr_field(line, "expect_sk", &sklen);
        if (elen != 2 * sizeof pk || expect_sk == NULL || sklen != 2 * sizeof sk) return 1;
#if HOOKS
        /* kcore_mldsa87_generate with the ACVP seed injected gives the ACVP key pair. */
        kcore_test_inject(seed, sizeof seed);
        if (kcore_mldsa87_generate(pk2, sk2) != 0 || memcmp(pk, pk2, sizeof pk) != 0 || memcmp(sk, sk2, sizeof sk) != 0) {
            return 1;
        }
        g_hooked++;
#endif
        vr_tohex(pk, sizeof pk, hex);
        if (memcmp(hex, expect, elen) != 0) return 1;
        vr_tohex(sk, sizeof sk, hex);
        return memcmp(hex, expect_sk, sklen) != 0;
    }
    if (hex_field(line, "rnd", rnd, sizeof rnd) != 0 || hex_var(line, "msg", msg, msgcap, &msglen) != 0) return 1;
    int hedged = nonzero(rnd, sizeof rnd);
    if (kcore_mldsa87_sign(sk, msg, msglen, NULL, 0, rnd, sig) != 0 || bad_ind(hedged)) return 1;
    if (kcore_mldsa87_sign(sk, msg, msglen, NULL, 0, rnd, sig2) != 0) return 1;
    if (g_mode == 1 && hedged) {
        if (kcore_mldsa87_verify(pk, msg, msglen, NULL, 0, sig2) != 0) return 1;
    } else if (memcmp(sig, sig2, sizeof sig) != 0) {
        return 1;
    }
    if (kcore_mldsa87_verify(pk, msg, msglen, NULL, 0, sig) != 0 || bad_ind(0)) return 1;
    if (kcore_mldsa87_verify(pk, msg, msglen, ctx, sizeof ctx, sig) != -1) return 1;
    if (msglen > 0) {
        msg[msglen - 1] = (uint8_t)((unsigned)msg[msglen - 1] ^ 1u);
        int rc = kcore_mldsa87_verify(pk, msg, msglen, NULL, 0, sig);
        msg[msglen - 1] = (uint8_t)((unsigned)msg[msglen - 1] ^ 1u);
        if (rc != -1) return 1;
    } else {
        sig2[sizeof sig2 / 2] = (uint8_t)((unsigned)sig2[sizeof sig2 / 2] ^ 1u);
        if (kcore_mldsa87_verify(pk, msg, 0, NULL, 0, sig2) != -1) return 1;
    }
    if (kcore_mldsa87_sign(sk, msg, msglen, ctx, sizeof ctx, rnd, sig2) != 0) return 1;
    if (kcore_mldsa87_verify(pk, msg, msglen, ctx, sizeof ctx, sig2) != 0) return 1;
    return kcore_mldsa87_verify(pk, msg, msglen, NULL, 0, sig2) != -1;
}

/* ML-DSA-87 ACVP signing case (dsk, msg, ctx, rnd, expect). */
static int check_mldsa_sign(const char *line, const char *v, size_t len, const char *expect, size_t elen, char *hex,
                            uint8_t *msg, size_t msgcap) {
    uint8_t sk[KCORE_MLDSA87_SK], rnd[KCORE_MLDSA_RND], ctx[KCORE_MLDSA_CTX_MAX], sig[KCORE_MLDSA87_SIG];
    size_t msglen = 0, ctxlen = 0;
    if (len != 2 * sizeof sk || vr_unhex(v, len, sk) != 0) return 1;
    if (hex_field(line, "rnd", rnd, sizeof rnd) != 0 || hex_var(line, "msg", msg, msgcap, &msglen) != 0) return 1;
    if (hex_var(line, "ctx", ctx, sizeof ctx, &ctxlen) != 0) return 1;
    if (expect == NULL || elen != 2 * sizeof sig) return 1;
    int hedged = nonzero(rnd, sizeof rnd);
    if (g_mode == 1 && hedged) { /* pins the output of a caller rnd */
        g_skipped++;
        return 0;
    }
    if (kcore_mldsa87_sign(sk, msg, msglen, ctx, ctxlen, rnd, sig) != 0 || bad_ind(hedged)) return 1;
    vr_tohex(sig, sizeof sig, hex);
    if (memcmp(hex, expect, elen) != 0) return 1;
#if HOOKS
    /* kcore_mldsa87_sign_hedged with the case's rnd injected gives the ACVP signature. */
    kcore_test_inject(rnd, sizeof rnd);
    if (kcore_mldsa87_sign_hedged(sk, msg, msglen, ctx, ctxlen, sig) != 0) return 1;
    vr_tohex(sig, sizeof sig, hex);
    if (memcmp(hex, expect, elen) != 0) return 1;
    g_hooked++;
#endif
    return 0;
}

/* ML-DSA-87 ACVP and Wycheproof verification case (dpk, msg, ctx, sig, valid). A public key or
 * signature of the wrong size must be rejected; the library is only called with well-sized inputs.
 * A 256-byte context reaches kcore, which must refuse it. */
static int check_mldsa_verify(const char *line, const char *v, size_t len, uint8_t *msg, size_t msgcap) {
    uint8_t pk[KCORE_MLDSA87_PK], ctx[KCORE_MLDSA_CTX_MAX + 1], sig[KCORE_MLDSA87_SIG + 64];
    size_t msglen = 0, ctxlen = 0, siglen = 0;
    int valid = valid_field(line);
    if (valid < 0) return 1;
    if (hex_var(line, "msg", msg, msgcap, &msglen) != 0 || hex_var(line, "ctx", ctx, sizeof ctx, &ctxlen) != 0) return 1;
    if (hex_var(line, "sig", sig, sizeof sig, &siglen) != 0) return 1;
    if (len != 2 * sizeof pk || siglen != KCORE_MLDSA87_SIG) return valid != 0;
    if (vr_unhex(v, len, pk) != 0) return 1;
    int rc = kcore_mldsa87_verify(pk, msg, msglen, ctx, ctxlen, sig);
    return (rc == 0) != (valid == 1) || (rc == 0 && bad_ind(0));
}

/* AES-256-GCM case (gkey, iv, aad, ct, tag, valid, and pt when valid). open of IV || ct || tag must
 * give pt, or for a tag failure return -1 with pt untouched; a valid case must also round-trip
 * through seal (fresh IV), and in the hooks build seal with the case's IV injected must give the
 * case's bytes. */
static int check_aes(const char *line, const char *v, size_t len) {
    enum { CAP = 1024 };
    uint8_t key[KCORE_AES256_KEY], aad[CAP], pt[CAP], want[CAP];
    uint8_t in[KCORE_GCM_IV + CAP + KCORE_GCM_TAG], out[KCORE_GCM_IV + CAP + KCORE_GCM_TAG];
    size_t aadlen = 0, ctlen = 0, wantlen = 0;
    int valid = valid_field(line);
    if (valid < 0 || len != 2 * sizeof key || vr_unhex(v, len, key) != 0) return 1;
    if (hex_field(line, "iv", in, KCORE_GCM_IV) != 0 || hex_var(line, "aad", aad, sizeof aad, &aadlen) != 0) return 1;
    if (hex_var(line, "ct", in + KCORE_GCM_IV, CAP, &ctlen) != 0) return 1;
    if (hex_field(line, "tag", in + KCORE_GCM_IV + ctlen, KCORE_GCM_TAG) != 0) return 1;
    size_t inlen = KCORE_GCM_IV + ctlen + KCORE_GCM_TAG;
    memset(pt, 0xA5, sizeof pt);
    int rc = kcore_aes256gcm_open(key, aad, aadlen, in, inlen, pt);
    if (valid == 0) return rc != -1 || touched(pt, sizeof pt, 0xA5);
    if (rc != 0 || bad_ind(0) || hex_var(line, "pt", want, sizeof want, &wantlen) != 0) return 1;
    if (wantlen != ctlen || memcmp(pt, want, ctlen) != 0 || touched(pt + ctlen, sizeof pt - ctlen, 0xA5)) return 1;
    if (kcore_aes256gcm_seal(key, aad, aadlen, want, wantlen, out) != 0 || bad_ind(0)) return 1;
    memset(pt, 0xA5, sizeof pt);
    if (kcore_aes256gcm_open(key, aad, aadlen, out, inlen, pt) != 0 || memcmp(pt, want, wantlen) != 0) return 1;
#if HOOKS
    kcore_test_inject(in, KCORE_GCM_IV);
    if (kcore_aes256gcm_seal(key, aad, aadlen, want, wantlen, out) != 0 || bad_ind(1)) return 1;
    if (memcmp(out, in, inlen) != 0) return 1;
    g_hooked++;
#endif
    return 0;
}

/* Frozen SDK wallet envelope (eseed, sealed, pt): the key pair from the seed opens the sealed message
 * to pt; with any aad, or with the last byte changed, it does not. */
static int check_envelope(const struct mlkem_set *m, const char *line, const char *v, size_t len, uint8_t *in,
                          size_t incap) {
    uint8_t seed[KCORE_MLKEM_SEED], pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK], pt[512], want[512];
    static const uint8_t aad[1] = {0};
    size_t inlen = 0, wantlen = 0;
    if (len != 2 * sizeof seed || vr_unhex(v, len, seed) != 0 || m->keypair(seed, pk, sk) != 0) return 1;
    if (hex_var(line, "sealed", in, incap, &inlen) != 0 || hex_var(line, "pt", want, sizeof want, &wantlen) != 0) return 1;
    if (inlen != m->overhead + wantlen) return 1;
    if (m->open(sk, NULL, 0, in, inlen, pt) != 0 || bad_ind(0) || memcmp(pt, want, wantlen) != 0) return 1;
    memset(pt, 0xA5, sizeof pt);
    if (m->open(sk, aad, sizeof aad, in, inlen, pt) != -1 || touched(pt, sizeof pt, 0xA5)) return 1;
    in[inlen - 1] = (uint8_t)((unsigned)in[inlen - 1] ^ 0x80u);
    return m->open(sk, NULL, 0, in, inlen, pt) != -1 || touched(pt, sizeof pt, 0xA5);
}

/* --- 0.6.0 ------------------------------------------------------------------------------------- */

/* What kcore_last_indicator() must report after a successful kcore_lms_verify: none in the default
 * build, 0 (not approved) in the FIPS build, whose module performs only the SHA-256 calls. */
static int bad_lms_ind(void) { return kcore_last_indicator() != (g_mode == 0 ? -1 : 0); }

static long int_field(const char *line, const char *name) {
    size_t len = 0;
    const char *v = vr_field(line, name, &len);
    return v != NULL ? strtol(v, NULL, 10) : -1;
}

/* Wycheproof HMAC-SHA-384 (hmac384 = key, msg, tag, tlen, valid): the first tlen bytes of the
 * 48-byte HMAC equal tag exactly when the case is valid. */
static int check_hmac384(const char *line, const char *v, size_t len, uint8_t *msg, size_t msgcap) {
    uint8_t key[256], tag[KCORE_SHA384_LEN], out[KCORE_SHA384_LEN];
    size_t msglen = 0, taglen = 0;
    long tlen = int_field(line, "tlen");
    int valid = valid_field(line);
    if (valid < 0 || tlen < 1 || tlen > KCORE_SHA384_LEN || len % 2 != 0 || len / 2 > sizeof key) return 1;
    if (vr_unhex(v, len, key) != 0 || hex_var(line, "msg", msg, msgcap, &msglen) != 0) return 1;
    if (hex_var(line, "tag", tag, sizeof tag, &taglen) != 0) return 1;
    if (kcore_hmac_sha384(key, len / 2, msg, msglen, out) != 0 || bad_ind(0)) return 1;
    int match = taglen == (size_t)tlen && memcmp(out, tag, taglen) == 0;
    return match != valid;
}

/* Wycheproof HKDF-SHA-384 (hkdf384 = ikm, salt, info, size, okm, valid): okm for a valid case; an
 * invalid case (size above 12240) is refused with the output untouched. */
static int check_hkdf384(const char *line, const char *v, size_t len) {
    uint8_t ikm[256], salt[256], info[256], okm[KCORE_HKDF_SHA384_MAX], out[KCORE_HKDF_SHA384_MAX + 1];
    size_t saltlen = 0, infolen = 0, okmlen = 0;
    long size = int_field(line, "size");
    int valid = valid_field(line);
    if (valid < 0 || size < 1 || len % 2 != 0 || len / 2 > sizeof ikm || vr_unhex(v, len, ikm) != 0) return 1;
    if (hex_var(line, "salt", salt, sizeof salt, &saltlen) != 0 || hex_var(line, "info", info, sizeof info, &infolen) != 0) {
        return 1;
    }
    if (hex_var(line, "okm", okm, sizeof okm, &okmlen) != 0 || (size_t)size > sizeof out) return 1;
    memset(out, 0xA5, sizeof out);
    int rc = kcore_hkdf_sha384(salt, saltlen, ikm, len / 2, info, infolen, out, (size_t)size);
    if (valid == 0) return rc != -1 || touched(out, sizeof out, 0xA5);
    return rc != 0 || bad_ind(0) || okmlen != (size_t)size || memcmp(out, okm, okmlen) != 0;
}

/* Wycheproof P-384 ECDH (ecdh384 = private key, pub, shared, valid): a valid case passes
 * kcore_p384_check_pk and gives shared; an invalid one (a point off the curve) is refused by both
 * calls with ss untouched. Without P-384 every case is -1. */
static int check_ecdh384(const char *line, const char *v, size_t len) {
    uint8_t sk[KCORE_P384_SK], pub[KCORE_P384_PK], want[KCORE_P384_SS], ss[KCORE_P384_SS];
    size_t wantlen = 0;
    int valid = valid_field(line);
    if (valid < 0 || len != 2 * sizeof sk || vr_unhex(v, len, sk) != 0) return 1;
    if (hex_field(line, "pub", pub, sizeof pub) != 0 || hex_var(line, "shared", want, sizeof want, &wantlen) != 0) {
        return 1;
    }
    memset(ss, 0xA5, sizeof ss);
    int check = kcore_p384_check_pk(pub);
    int rc = kcore_p384_ecdh(sk, pub, ss);
#if defined(KCORE_HAVE_P384) && KCORE_HAVE_P384
    if (valid == 1) {
        return check != 0 || rc != 0 || bad_ind(0) || wantlen != sizeof ss || memcmp(ss, want, sizeof ss) != 0;
    }
#endif
    return check != -1 || rc != -1 || touched(ss, sizeof ss, 0xA5);
}

/* LMS (lms = pk, msg, sig, valid): kcore_lms_verify returns 0 exactly for the valid cases, which
 * are also refused with the public key or the signature one byte short or long. */
static int check_lms(const char *line, const char *v, size_t len, uint8_t *msg, size_t msgcap) {
    uint8_t pk[64], sig[8192];
    size_t msglen = 0, siglen = 0;
    int valid = valid_field(line);
    if (valid < 0 || len % 2 != 0 || len / 2 > sizeof pk - 1 || vr_unhex(v, len, pk) != 0) return 1;
    if (hex_var(line, "msg", msg, msgcap, &msglen) != 0 || hex_var(line, "sig", sig, sizeof sig - 1, &siglen) != 0) {
        return 1;
    }
    size_t pklen = len / 2;
    int rc = kcore_lms_verify(pk, pklen, msg, msglen, sig, siglen);
    if ((rc == 0) != (valid == 1)) return 1;
    if (valid == 0) return 0;
    if (bad_lms_ind()) return 1;
    pk[pklen] = 0;
    sig[siglen] = 0;
    return kcore_lms_verify(pk, pklen - 1, msg, msglen, sig, siglen) != -1 ||
           kcore_lms_verify(pk, pklen + 1, msg, msglen, sig, siglen) != -1 ||
           kcore_lms_verify(pk, pklen, msg, msglen, sig, siglen - 1) != -1 ||
           kcore_lms_verify(pk, pklen, msg, msglen, sig, siglen + 1) != -1;
}

static int hex_eq(const uint8_t *p, size_t n, const char *want) {
    char hex[2 * KCORE_SHA384_LEN];
    if (n > KCORE_SHA384_LEN) return 0;
    vr_tohex(p, n, hex);
    return memcmp(hex, want, 2 * n) == 0;
}

/* SHA-256 and SHA-384 of "" and "abc" (FIPS 180-4 examples), HMAC-SHA-384 of RFC 4231 test case
 * 2, and the argument contract of the four calls. */
static int check_hash_v06(void) {
    static const uint8_t abc[3] = {'a', 'b', 'c'};
    static const char jefe[] = "Jefe", data[] = "what do ya want for nothing?";
    uint8_t out[KCORE_SHA384_LEN], buf[64];
    if (kcore_sha256(NULL, 0, out) != 0 || bad_ind(0) ||
        !hex_eq(out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) {
        return 1;
    }
    if (kcore_sha256(abc, sizeof abc, out) != 0 ||
        !hex_eq(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
        return 1;
    }
    if (kcore_sha384(NULL, 0, out) != 0 ||
        !hex_eq(out, 48, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")) {
        return 1;
    }
    /* The FIPS build reports the module's indicator after kcore_sha384: approved. */
    if (kcore_sha384(abc, sizeof abc, out) != 0 || bad_ind(0) ||
        !hex_eq(out, 48, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")) {
        return 1;
    }
    /* RFC 4231 test case 2 uses a 4-byte key. The FIPS build's module (fipsinstall -pedantic sets
     * hmac-key-check and hkdf-key-check) refuses HMAC keys and HKDF input keys under 112 bits
     * (measured, docs/API-SPEC.md section 10): there the case must be -1 with out untouched, and a
     * 13-byte HKDF key is refused while a 14-byte one works. */
    if (g_mode != 0) {
        uint8_t okm[32];
        memset(out, 0xA5, sizeof out);
        if (kcore_hmac_sha384((const uint8_t *)jefe, 4, (const uint8_t *)data, 28, out) != -1) return 1;
        if (touched(out, sizeof out, 0xA5)) return 1;
        memset(buf, 1, 14);
        if (kcore_hkdf_sha384(NULL, 0, buf, 13, NULL, 0, okm, sizeof okm) != -1) return 1;
        if (kcore_hkdf_sha384(NULL, 0, buf, 14, NULL, 0, okm, sizeof okm) != 0 || bad_ind(0)) return 1;
        if (kcore_hmac_sha384(buf, 14, abc, sizeof abc, out) != 0 || bad_ind(0)) return 1;
    } else if (kcore_hmac_sha384((const uint8_t *)jefe, 4, (const uint8_t *)data, 28, out) != 0 || bad_ind(0) ||
               !hex_eq(out, 48, "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")) {
        return 1;
    }
    /* Refusals: NULL with a length, NULL output, aliased output, hkdf outlen 0 and 12241. */
    memset(out, 0xA5, sizeof out);
    memset(buf, 0x5A, sizeof buf);
    if (kcore_sha256(NULL, 1, out) != -1 || kcore_sha384(NULL, 1, out) != -1 || kcore_sha256(abc, 3, NULL) != -1) return 1;
    if (kcore_sha384(buf, 48, buf) != -1 || kcore_sha256(buf, 32, buf) != -1) return 1;
    if (kcore_hmac_sha384(NULL, 1, abc, 3, out) != -1 || kcore_hmac_sha384(abc, 3, NULL, 1, out) != -1) return 1;
    if (kcore_hmac_sha384(buf, 16, abc, 3, buf) != -1 || kcore_hmac_sha384(abc, 3, buf, 16, buf) != -1) return 1;
    if (kcore_hmac_sha384(abc, 3, abc, KCORE_AEAD_MAX + 1u, out) != -1) return 1;
    if (kcore_hkdf_sha384(NULL, 0, buf, 16, NULL, 0, out, 0) != -1) return 1;
    if (kcore_hkdf_sha384(NULL, 0, buf, 16, NULL, 0, out, KCORE_HKDF_SHA384_MAX + 1u) != -1) return 1;
    if (kcore_hkdf_sha384(NULL, 1, buf, 16, NULL, 0, out, 32) != -1 || kcore_hkdf_sha384(NULL, 0, NULL, 16, NULL, 0, out, 32) != -1) return 1;
    if (kcore_hkdf_sha384(NULL, 0, buf, 16, NULL, 1, out, 32) != -1 || kcore_hkdf_sha384(NULL, 0, buf, 16, NULL, 0, NULL, 32) != -1) return 1;
    if (kcore_hkdf_sha384(NULL, 0, buf, 48, NULL, 0, buf, 32) != -1 || kcore_hkdf_sha384(buf, 48, abc, 3, NULL, 0, buf, 32) != -1) return 1;
    if (kcore_hkdf_sha384(NULL, 0, abc, 3, buf, 16, buf, 32) != -1) return 1;
    if (touched(out, sizeof out, 0xA5) || touched(buf, sizeof buf, 0x5A)) return 1;
    /* info is capped at KCORE_HKDF_SHA384_INFO_MAX in every build (BearSSL alone would take more). */
    uint8_t okm_t[32];
    memset(okm_t, 0xA5, sizeof okm_t);
    uint8_t *big = calloc(KCORE_HKDF_SHA384_INFO_MAX + 1u, 1);
    if (big == NULL) return 1;
    int info_max = kcore_hkdf_sha384(NULL, 0, buf, 16, big, KCORE_HKDF_SHA384_INFO_MAX, out, 32);
    int info_over = kcore_hkdf_sha384(NULL, 0, buf, 16, big, KCORE_HKDF_SHA384_INFO_MAX + 1u, okm_t, 32);
    free(big);
    if (info_max != 0 || info_over != -1 || touched(okm_t, sizeof okm_t, 0xA5)) return 1;
    /* saltlen 0 is the RFC 5869 default salt: equal to an explicit salt of 48 zero bytes. */
    uint8_t zero[KCORE_SHA384_LEN] = {0}, okm1[KCORE_SHA384_LEN + 1], okm2[KCORE_SHA384_LEN + 1];
    if (kcore_hkdf_sha384(NULL, 0, buf, 16, abc, 3, okm1, sizeof okm1) != 0 || bad_ind(0)) return 1;
    if (kcore_hkdf_sha384(zero, sizeof zero, buf, 16, abc, 3, okm2, sizeof okm2) != 0) return 1;
    if (memcmp(okm1, okm2, sizeof okm1) != 0) return 1;

    /* PBKDF2-HMAC-SHA-256: SP 800-132 compliant case (1000 iterations, 16-byte salt, 32 and 48
     * bytes, multi-block) runs in every build and reports indicator 1 in libkcore-fips. */
    static const uint8_t pw[] = "correct horse battery staple", slt[] = "0123456789abcdef";
    if (kcore_pbkdf2_hmac_sha256(pw, sizeof pw - 1, slt, sizeof slt - 1, 1000, out, 32) != 0 || bad_ind(0) ||
        !hex_eq(out, 32, "caa4aad92ca0635b01e04707f5fd851b42533044bec2a2ec393e589a2441a652")) {
        return 1;
    }
    if (kcore_pbkdf2_hmac_sha256(pw, sizeof pw - 1, slt, sizeof slt - 1, 1000, out, 48) != 0 || bad_ind(0) ||
        !hex_eq(out, 48,
                "caa4aad92ca0635b01e04707f5fd851b42533044bec2a2ec393e589a2441a652d86dac01e25c2374f088dcdb35777a51")) {
        return 1;
    }
    /* RFC 6070 / RFC 7914 short-salt / low-iteration vectors: default build computes them; the
     * FIPS provider enforces SP 800-132 minimums and refuses iterations < 1000 or salt < 16 bytes. */
    static const uint8_t rpw[] = "password", rslt[] = "salt";
    if (g_mode != 0) {
        memset(out, 0xA5, sizeof out);
        if (kcore_pbkdf2_hmac_sha256(rpw, 8, rslt, 4, 1, out, 32) != -1 || touched(out, sizeof out, 0xA5)) return 1;
        if (kcore_pbkdf2_hmac_sha256(pw, sizeof pw - 1, slt, 15, 1000, out, 32) != -1 ||
            touched(out, sizeof out, 0xA5)) {
            return 1;
        }
        if (kcore_pbkdf2_hmac_sha256(pw, sizeof pw - 1, slt, 16, 999, out, 32) != -1 ||
            touched(out, sizeof out, 0xA5)) {
            return 1;
        }
    } else {
        if (kcore_pbkdf2_hmac_sha256(rpw, 8, rslt, 4, 1, out, 32) != 0 ||
            !hex_eq(out, 32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")) {
            return 1;
        }
        if (kcore_pbkdf2_hmac_sha256(rpw, 8, rslt, 4, 2, out, 32) != 0 ||
            !hex_eq(out, 32, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")) {
            return 1;
        }
        if (kcore_pbkdf2_hmac_sha256(rpw, 8, rslt, 4, 4096, out, 32) != 0 ||
            !hex_eq(out, 32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")) {
            return 1;
        }
        static const uint8_t pw5[] = "passwordPASSWORDpassword";
        static const uint8_t slt5[] = "saltSALTsaltSALTsaltSALTsaltSALTsalt";
        if (kcore_pbkdf2_hmac_sha256(pw5, sizeof pw5 - 1, slt5, sizeof slt5 - 1, 4096, out, 40) != 0 ||
            !hex_eq(out, 40, "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9")) {
            return 1;
        }
    }
    /* PBKDF2 refusals: 0 iterations, > max iterations, outlen 0 or > max, NULLs, aliased output. */
    memset(out, 0xA5, sizeof out);
    memset(buf, 0x5A, sizeof buf);
    if (kcore_pbkdf2_hmac_sha256(pw, 8, slt, 16, 0, out, 32) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(pw, 8, slt, 16, KCORE_PBKDF2_MAX_ITER + 1u, out, 32) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(pw, 8, slt, 16, 1000, out, 0) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(pw, 8, slt, 16, 1000, out, KCORE_PBKDF2_MAX_OUT + 1u) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(NULL, 1, slt, 16, 1000, out, 32) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(pw, 8, NULL, 1, 1000, out, 32) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(pw, 8, slt, 16, 1000, NULL, 32) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(buf, 16, slt, 16, 1000, buf, 32) != -1) return 1;
    if (kcore_pbkdf2_hmac_sha256(pw, 8, buf, 16, 1000, buf, 32) != -1) return 1;
    return touched(out, sizeof out, 0xA5) || touched(buf, sizeof buf, 0x5A);
}

/* P-384: two key pairs agree in both directions, and kcore_p384_check_pk refuses a compressed
 * prefix, Y + 1 and the all-zero point. Without P-384 the three calls return -1, outputs untouched. */
static int check_p384_v06(void) {
    uint8_t pk1[KCORE_P384_PK], sk1[KCORE_P384_SK], pk2[KCORE_P384_PK], sk2[KCORE_P384_SK];
    uint8_t ss1[KCORE_P384_SS], ss2[KCORE_P384_SS], bad[KCORE_P384_PK];
    memset(pk1, 0xA5, sizeof pk1);
    memset(sk1, 0xA5, sizeof sk1);
    memset(ss1, 0xA5, sizeof ss1);
#if defined(KCORE_HAVE_P384) && KCORE_HAVE_P384
    if (kcore_p384_generate(pk1, sk1) != 0 || bad_ind(0) || kcore_p384_generate(pk2, sk2) != 0) return 1;
    if (pk1[0] != 0x04 || memcmp(pk1, pk2, sizeof pk1) == 0) return 1;
    /* A public-key check is a key validation with no operation indicator: -1 in every build
     * (measured in the FIPS build, docs/API-SPEC.md section 10). */
    if (kcore_p384_check_pk(pk1) != 0 || kcore_last_indicator() != -1 || kcore_p384_check_pk(pk2) != 0) return 1;
    if (kcore_p384_ecdh(sk1, pk2, ss1) != 0 || bad_ind(0) || kcore_p384_ecdh(sk2, pk1, ss2) != 0) return 1;
    if (memcmp(ss1, ss2, sizeof ss1) != 0 || !nonzero(ss1, sizeof ss1)) return 1;
    memcpy(bad, pk1, sizeof bad);
    bad[0] = 0x02;
    if (kcore_p384_check_pk(bad) != -1) return 1;
    memcpy(bad, pk1, sizeof bad);
    for (size_t i = sizeof bad; i-- > 49;) { /* Y + 1, big-endian with carry */
        bad[i] = (uint8_t)(bad[i] + 1u);
        if (bad[i] != 0) break;
    }
    if (kcore_p384_check_pk(bad) != -1) return 1;
    memset(bad, 0, sizeof bad);
    bad[0] = 0x04;
    if (kcore_p384_check_pk(bad) != -1) return 1;
    /* Refusals: a scalar of 0 or the group order, an aliased output, NULLs; ss stays untouched. */
    memset(ss1, 0xA5, sizeof ss1);
    static const uint8_t order[KCORE_P384_SK] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
        0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};
    uint8_t k[KCORE_P384_SK];
    memset(k, 0, sizeof k);
    if (kcore_p384_ecdh(k, pk2, ss1) != -1 || kcore_p384_ecdh(order, pk2, ss1) != -1) return 1;
    memcpy(k, order, sizeof k);
    k[sizeof k - 1]--; /* n - 1 is a valid scalar */
    if (kcore_p384_ecdh(k, pk2, ss2) != 0) return 1;
    if (kcore_p384_ecdh(sk1, bad, ss1) != -1 || kcore_p384_ecdh(NULL, pk2, ss1) != -1) return 1;
    if (kcore_p384_ecdh(sk1, pk2, NULL) != -1 || kcore_p384_ecdh(sk1, pk2, sk1) != -1) return 1;
    if (touched(ss1, sizeof ss1, 0xA5)) return 1;
    memset(pk2, 0xA5, sizeof pk2);
    if (kcore_p384_generate(pk2, NULL) != -1 || kcore_p384_generate(pk2, pk2) != -1) return 1;
    return touched(pk2, sizeof pk2, 0xA5) || kcore_p384_check_pk(NULL) != -1;
#else
    (void)pk2;
    (void)sk2;
    (void)ss2;
    memset(bad, 0, sizeof bad);
    bad[0] = 0x04;
    bad[96] = 1;
    memset(sk2, 1, sizeof sk2);
    if (kcore_p384_generate(pk1, sk1) != -1 || kcore_p384_check_pk(bad) != -1) return 1;
    if (kcore_p384_ecdh(sk2, bad, ss1) != -1) return 1;
    return touched(pk1, sizeof pk1, 0xA5) || touched(sk1, sizeof sk1, 0xA5) || touched(ss1, sizeof ss1, 0xA5);
#endif
}

/* ML-KEM key checks for one parameter set: a generated key pair passes; a public key whose first
 * 12-bit coefficient is 3329 (= q) fails the modulus check; a secret key with one byte of its
 * stored H(ek) flipped fails the hash check. */
static int check_mlkem_keys(const struct mlkem_set *m, int (*check_pk)(const uint8_t *),
                            int (*check_sk)(const uint8_t *)) {
    uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK];
    if (m->generate(pk, sk) != 0) return 1;
    if (check_pk(pk) != 0 || kcore_last_indicator() != -1 || check_sk(sk) != 0) return 1;
    size_t h_at = m->pk_offset + m->pk; /* dk = dk_pke || ek || H(ek) || z */
    sk[h_at + 7] = (uint8_t)((unsigned)sk[h_at + 7] ^ 0x01u);
    if (check_sk(sk) != -1) return 1;
    sk[h_at + 7] = (uint8_t)((unsigned)sk[h_at + 7] ^ 0x01u);
    if (check_sk(sk) != 0) return 1;
    pk[0] = 0x01;
    pk[1] = (uint8_t)(((unsigned)pk[1] & 0xF0u) | 0x0Du);
    if (check_pk(pk) != -1) return 1;
    return check_pk(NULL) != -1 || check_sk(NULL) != -1;
}

/* Returns NULL when every 0.6.0 contract check passes, else the name of the one that failed. */
static const char *check_v06(void) {
    if (check_hash_v06() != 0) return "v06-hash";
    if (check_p384_v06() != 0) return "v06-p384";
    if (check_mlkem_keys(&MLKEM1024, kcore_mlkem1024_check_pk, kcore_mlkem1024_check_sk) != 0) return "v06-mlkem1024-check";
    if (check_mlkem_keys(&MLKEM768, kcore_mlkem768_check_pk, kcore_mlkem768_check_sk) != 0) return "v06-mlkem768-check";
    /* kcore_lms_verify: NULL with a length, empty key or signature. */
    uint8_t b[8] = {0};
    if (kcore_lms_verify(NULL, 56, b, 0, b, 8) != -1 || kcore_lms_verify(b, 8, NULL, 1, b, 8) != -1) return "v06-lms";
    if (kcore_lms_verify(b, 8, b, 0, NULL, 0) != -1 || kcore_lms_verify(b, 0, b, 0, b, 8) != -1) return "v06-lms";
    return NULL;
}

/* kcore_random: refusals leave the output alone, two draws differ, the largest draw works, and
 * after fork() parent and child draw different bytes (kcore keeps no generator state to copy). */
static int check_random(void) {
    uint8_t a[32], b[32];
    memset(a, 0xA5, sizeof a);
    if (kcore_random(NULL, 1) != -1 || kcore_random(a, 0) != -1 || kcore_random(a, KCORE_RANDOM_MAX + 1u) != -1) return 1;
    if (touched(a, sizeof a, 0xA5)) return 1;
    if (kcore_random(a, sizeof a) != 0 || bad_ind(0) || kcore_random(b, sizeof b) != 0) return 1;
    if (memcmp(a, b, sizeof a) == 0) return 1;
    uint8_t *big = malloc(KCORE_RANDOM_MAX);
    if (big == NULL) return 1;
    memset(big, 0, KCORE_RANDOM_MAX);
    int rc = kcore_random(big, KCORE_RANDOM_MAX);
    /* The last 32 bytes all zero after a successful draw: probability 2^-256. */
    int stale = !nonzero(big + KCORE_RANDOM_MAX - 32, 32);
    free(big);
    if (rc != 0 || stale) return 1;
#if !defined(_WIN32)
    int fd[2];
    if (pipe(fd) != 0) return 1;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        uint8_t c[32];
        int ok = kcore_random(c, sizeof c) == 0 && write(fd[1], c, sizeof c) == (ssize_t)sizeof c;
        _exit(ok ? 0 : 1);
    }
    (void)close(fd[1]);
    rc = kcore_random(a, sizeof a);
    size_t got = 0;
    while (got < sizeof b) {
        ssize_t n = read(fd[0], b + got, sizeof b - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    (void)close(fd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 1;
    if (rc != 0 || got != sizeof b || memcmp(a, b, sizeof a) == 0) return 1;
#endif
    return 0;
}

/* AES-256-GCM contract: refusals, and a flipped bit anywhere or any truncation is -1 with pt
 * untouched. */
static int check_aes_contract(void) {
    uint8_t key[KCORE_AES256_KEY], msg[40], aad[3] = {'a', 'a', 'd'}, out[KCORE_GCM_IV + 40 + KCORE_GCM_TAG];
    uint8_t pt[64];
    const size_t n = sizeof out;
    if (kcore_random(key, sizeof key) != 0 || kcore_random(msg, sizeof msg) != 0) return 1;
    memset(out, 0xA5, sizeof out);
    if (kcore_aes256gcm_seal(NULL, aad, sizeof aad, msg, sizeof msg, out) != -1) return 1;
    if (kcore_aes256gcm_seal(key, NULL, 1, msg, sizeof msg, out) != -1) return 1;
    if (kcore_aes256gcm_seal(key, aad, sizeof aad, NULL, 1, out) != -1) return 1;
    if (kcore_aes256gcm_seal(key, aad, KCORE_AEAD_MAX + 1u, msg, sizeof msg, out) != -1) return 1;
    if (kcore_aes256gcm_seal(key, aad, sizeof aad, msg, KCORE_AEAD_MAX + 1u, out) != -1) return 1;
    if (kcore_aes256gcm_seal(key, aad, sizeof aad, msg, sizeof msg, NULL) != -1) return 1;
    if (kcore_aes256gcm_seal(key, aad, sizeof aad, out, sizeof msg, out) != -1) return 1; /* out == pt */
    if (touched(out, sizeof out, 0xA5)) return 1;
    if (kcore_aes256gcm_seal(key, aad, sizeof aad, msg, sizeof msg, out) != 0) return 1;
    /* Two seals of the same input differ (fresh IV). */
    uint8_t out2[sizeof out];
    if (kcore_aes256gcm_seal(key, aad, sizeof aad, msg, sizeof msg, out2) != 0 || memcmp(out, out2, n) == 0) return 1;
    memset(pt, 0xA5, sizeof pt);
    if (kcore_aes256gcm_open(NULL, aad, sizeof aad, out, n, pt) != -1) return 1;
    if (kcore_aes256gcm_open(key, aad, sizeof aad, NULL, n, pt) != -1) return 1;
    if (kcore_aes256gcm_open(key, aad, sizeof aad, out, n, NULL) != -1) return 1;
    if (kcore_aes256gcm_open(key, aad, sizeof aad, out, n, out) != -1) return 1; /* pt == in */
    for (size_t len = 0; len < n; len++) {
        if (kcore_aes256gcm_open(key, aad, sizeof aad, out, len, pt) != -1) return 1;
    }
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)((unsigned)out[i] ^ (1u << (i % 8)));
        int rc = kcore_aes256gcm_open(key, aad, sizeof aad, out, n, pt);
        out[i] = (uint8_t)((unsigned)out[i] ^ (1u << (i % 8)));
        if (rc != -1) return 1;
    }
    aad[1] = (uint8_t)((unsigned)aad[1] ^ 1u);
    if (kcore_aes256gcm_open(key, aad, sizeof aad, out, n, pt) != -1) return 1;
    if (kcore_aes256gcm_open(key, NULL, 0, out, n, pt) != -1) return 1;
    if (touched(pt, sizeof pt, 0xA5)) return 1;
    aad[1] = (uint8_t)((unsigned)aad[1] ^ 1u);
    if (kcore_aes256gcm_open(key, aad, sizeof aad, out, n, pt) != 0 || memcmp(pt, msg, sizeof msg) != 0) return 1;
    /* Empty plaintext and aad: 28 bytes, opened with a NULL pt. */
    if (kcore_aes256gcm_seal(key, NULL, 0, NULL, 0, out) != 0) return 1;
    return kcore_aes256gcm_open(key, NULL, 0, out, KCORE_GCM_IV + KCORE_GCM_TAG, NULL) != 0;
}

/* Sealed messages for one parameter set: generate twice (different keys), seal twice (different
 * bytes), open both; a flipped bit in each byte of the KEM ciphertext's first and last 8 bytes, the
 * IV, the ciphertext and the tag, a changed or missing aad, the other key, and every truncation are
 * -1 with pt untouched; then the argument contract. */
static int check_sealed(const struct mlkem_set *m) {
    enum { MSG = 100 };
    uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK], pk2[KCORE_MLKEM1024_PK], sk2[KCORE_MLKEM1024_SK];
    uint8_t msg[MSG], pt[MSG + 16], aad[5] = {'k', 'c', 'o', 'r', 'e'};
    uint8_t sealed[KCORE_MLKEM1024_SEAL_OVERHEAD + MSG], sealed2[KCORE_MLKEM1024_SEAL_OVERHEAD + MSG];
    const size_t n = m->overhead + MSG;
    if (m->generate(pk, sk) != 0 || bad_ind(0) || m->generate(pk2, sk2) != 0) return 1;
    if (memcmp(pk, pk2, m->pk) == 0 || memcmp(sk + m->pk_offset, pk, m->pk) != 0) return 1;
    if (kcore_random(msg, sizeof msg) != 0) return 1;
    if (m->seal(pk, aad, sizeof aad, msg, MSG, sealed) != 0 || bad_ind(0)) return 1;
    if (m->seal(pk, aad, sizeof aad, msg, MSG, sealed2) != 0 || memcmp(sealed, sealed2, n) == 0) return 1;
    memset(pt, 0xA5, sizeof pt);
    if (m->open(sk, aad, sizeof aad, sealed, n, pt) != 0 || bad_ind(0) || memcmp(pt, msg, MSG) != 0) return 1;
    if (touched(pt + MSG, sizeof pt - MSG, 0xA5)) return 1;
    if (m->open(sk, aad, sizeof aad, sealed2, n, pt) != 0 || memcmp(pt, msg, MSG) != 0) return 1;
    memset(pt, 0xA5, sizeof pt);
    for (size_t i = 0; i < n; i++) {
        /* Every byte after the KEM ciphertext; its first and last 8 bytes (each decapsulation costs). */
        if (i >= 8 && i + 8 < m->ct) continue;
        sealed[i] = (uint8_t)((unsigned)sealed[i] ^ (1u << (i % 8)));
        int rc = m->open(sk, aad, sizeof aad, sealed, n, pt);
        sealed[i] = (uint8_t)((unsigned)sealed[i] ^ (1u << (i % 8)));
        if (rc != -1) return 1;
    }
    for (size_t len = 0; len < n; len++) {
        if (m->open(sk, aad, sizeof aad, sealed, len, pt) != -1) return 1;
    }
    aad[0] = 'K';
    if (m->open(sk, aad, sizeof aad, sealed, n, pt) != -1) return 1;
    aad[0] = 'k';
    if (m->open(sk, NULL, 0, sealed, n, pt) != -1 || m->open(sk2, aad, sizeof aad, sealed, n, pt) != -1) return 1;
    if (touched(pt, sizeof pt, 0xA5)) return 1;
    /* Contract: NULL key, NULL data with a length, over-long lengths, out aliasing an input. */
    memset(sealed2, 0xA5, sizeof sealed2);
    if (m->seal(NULL, aad, sizeof aad, msg, MSG, sealed2) != -1) return 1;
    if (m->seal(pk, NULL, 1, msg, MSG, sealed2) != -1 || m->seal(pk, aad, sizeof aad, NULL, 1, sealed2) != -1) return 1;
    if (m->seal(pk, aad, KCORE_AEAD_MAX + 1u, msg, MSG, sealed2) != -1) return 1;
    if (m->seal(pk, aad, sizeof aad, msg, KCORE_AEAD_MAX + 1u, sealed2) != -1) return 1;
    if (m->seal(pk, aad, sizeof aad, sealed2, MSG, sealed2) != -1 || m->seal(pk, aad, sizeof aad, msg, MSG, NULL) != -1) {
        return 1;
    }
    if (touched(sealed2, sizeof sealed2, 0xA5)) return 1;
    if (m->open(NULL, aad, sizeof aad, sealed, n, pt) != -1 || m->open(sk, aad, sizeof aad, NULL, n, pt) != -1) return 1;
    if (m->open(sk, aad, sizeof aad, sealed, n, NULL) != -1 || m->open(sk, aad, sizeof aad, sealed, n, sealed) != -1) {
        return 1;
    }
    if (touched(pt, sizeof pt, 0xA5)) return 1;
    if (m->generate(NULL, sk2) != -1 || m->generate(pk2, NULL) != -1) return 1;
    /* Empty message, no aad: exactly the overhead, opened with a NULL pt. */
    if (m->seal(pk, NULL, 0, NULL, 0, sealed) != 0) return 1;
    return m->open(sk, NULL, 0, sealed, m->overhead, NULL) != 0;
}

/* ML-DSA-87 generate and hedged signing: fresh keys differ, hedged signatures differ and both verify,
 * and the contract (ctx 256 bytes, NULL arguments) leaves the outputs alone. */
static int check_mldsa_generate(void) {
    uint8_t pk[KCORE_MLDSA87_PK], sk[KCORE_MLDSA87_SK], pk2[KCORE_MLDSA87_PK], sk2[KCORE_MLDSA87_SK];
    uint8_t sig[KCORE_MLDSA87_SIG], sig2[KCORE_MLDSA87_SIG], ctx[KCORE_MLDSA_CTX_MAX + 1] = {0};
    static const uint8_t msg[3] = {'m', 's', 'g'};
    if (kcore_mldsa87_generate(pk, sk) != 0 || bad_ind(0) || kcore_mldsa87_generate(pk2, sk2) != 0) return 1;
    if (memcmp(pk, pk2, sizeof pk) == 0) return 1;
    if (kcore_mldsa87_sign_hedged(sk, msg, sizeof msg, ctx, 2, sig) != 0 || bad_ind(0)) return 1;
    if (kcore_mldsa87_sign_hedged(sk, msg, sizeof msg, ctx, 2, sig2) != 0 || memcmp(sig, sig2, sizeof sig) == 0) return 1;
    if (kcore_mldsa87_verify(pk, msg, sizeof msg, ctx, 2, sig) != 0) return 1;
    if (kcore_mldsa87_verify(pk, msg, sizeof msg, ctx, 2, sig2) != 0) return 1;
    if (kcore_mldsa87_verify(pk2, msg, sizeof msg, ctx, 2, sig) != -1) return 1;
    memset(sig, 0xA5, sizeof sig);
    if (kcore_mldsa87_sign_hedged(sk, msg, sizeof msg, ctx, sizeof ctx, sig) != -1) return 1;
    if (kcore_mldsa87_sign_hedged(NULL, msg, sizeof msg, NULL, 0, sig) != -1) return 1;
    if (kcore_mldsa87_sign_hedged(sk, NULL, 1, NULL, 0, sig) != -1) return 1;
    if (kcore_mldsa87_sign_hedged(sk, msg, sizeof msg, NULL, 0, NULL) != -1) return 1;
    if (touched(sig, sizeof sig, 0xA5)) return 1;
    memset(pk2, 0xA5, sizeof pk2);
    if (kcore_mldsa87_generate(pk2, NULL) != -1 || kcore_mldsa87_generate(NULL, sk2) != -1) return 1;
    return touched(pk2, sizeof pk2, 0xA5);
}

/* Returns NULL when every 0.5.0 contract check passes, else the name of the one that failed. */
static const char *check_v05(void) {
    if (check_random() != 0) return "random";
    if (check_aes_contract() != 0) return "aes256gcm";
    if (check_sealed(&MLKEM1024) != 0) return "mlkem1024-sealed";
    if (check_sealed(&MLKEM768) != 0) return "mlkem768-sealed";
    if (check_mldsa_generate() != 0) return "mldsa87-generate";
    return NULL;
}

static int check_contract(void) {
    char chunk[129];
    char copy[129];
    int counts[1] = {65};
    uint8_t out[4] = {1, 2, 3, 4};
    memset(chunk, 'a', 128);
    chunk[128] = 0;
    memcpy(copy, chunk, sizeof chunk);
    if (kcore_chains_hex(chunk, counts, 1, 4) != -1 || memcmp(chunk, copy, 129) != 0) return 1;
    counts[0] = -1;
    if (kcore_chains_hex(chunk, counts, 1, 1) != -1 || memcmp(chunk, copy, 129) != 0) return 1;
    counts[0] = 1;
    if (kcore_chains_hex(chunk, counts, 0, 4) != -1) return 1;
    if (kcore_chains_hex(chunk, counts, 1, 2) != -1) return 1;
    chunk[127] = 0; /* a 127-character chunk */
    memcpy(copy, chunk, sizeof chunk);
    if (kcore_chains_hex(chunk, counts, 1, 4) != -1 || memcmp(chunk, copy, 129) != 0) return 1;
    if (kcore_shake256((const uint8_t *)"x", 1, out, 0) != -1) return 1;
    if (kcore_shake256((const uint8_t *)"x", 1, out, 1048577) != -1) return 1;
    if (kcore_shake256(NULL, 1, out, 4) != -1) return 1;
    if (out[0] != 1 || out[3] != 4) return 1;
    if (kcore_shake256(NULL, 0, out, 4) != 0) return 1; /* empty input is valid */
    /* A 2048-hex key is not a 64-chain key: kcore_wots_address_v2 refuses it and leaves the output. */
    char key[8 * 1024 + 1];
    char addr[64];
    memset(key, 'a', sizeof key);
    key[2048] = 0;
    memset(addr, 'z', sizeof addr);
    if (kcore_wots_address_v2(key, addr) != -1 || addr[0] != 'z' || addr[63] != 'z') return 1;
    if (kcore_wots_address_v2(NULL, addr) != -1 || kcore_wots_address_v2(key, NULL) != -1) return 1;
    /* ML-DSA-87: NULL pointers, a NULL message or context with a non-zero length, and a 256-byte
     * context are refused, and the outputs stay untouched. */
    uint8_t seed[KCORE_MLDSA_SEED] = {0}, rnd[KCORE_MLDSA_RND] = {0}, ctx[KCORE_MLDSA_CTX_MAX + 1] = {0};
    uint8_t pk[KCORE_MLDSA87_PK], sk[KCORE_MLDSA87_SK], sig[KCORE_MLDSA87_SIG];
    memset(pk, 0xA5, sizeof pk);
    memset(sk, 0xA5, sizeof sk);
    memset(sig, 0xA5, sizeof sig);
    if (kcore_mldsa87_keypair(NULL, pk, sk) != -1 || kcore_mldsa87_keypair(seed, NULL, sk) != -1) return 1;
    if (kcore_mldsa87_keypair(seed, pk, NULL) != -1 || pk[0] != 0xA5 || pk[sizeof pk - 1] != 0xA5) return 1;
    if (kcore_mldsa87_sign(sk, (const uint8_t *)"m", 1, ctx, sizeof ctx, rnd, sig) != -1) return 1;
    if (kcore_mldsa87_sign(sk, NULL, 1, NULL, 0, rnd, sig) != -1) return 1;
    if (kcore_mldsa87_sign(sk, (const uint8_t *)"m", 1, NULL, 1, rnd, sig) != -1) return 1;
    if (kcore_mldsa87_sign(sk, (const uint8_t *)"m", 1, NULL, 0, NULL, sig) != -1) return 1;
    if (kcore_mldsa87_sign(NULL, (const uint8_t *)"m", 1, NULL, 0, rnd, sig) != -1) return 1;
    if (sig[0] != 0xA5 || sig[sizeof sig - 1] != 0xA5) return 1;
    if (kcore_mldsa87_verify(NULL, (const uint8_t *)"m", 1, NULL, 0, sig) != -1) return 1;
    if (kcore_mldsa87_verify(pk, (const uint8_t *)"m", 1, NULL, 0, NULL) != -1) return 1;
    if (kcore_mldsa87_verify(pk, (const uint8_t *)"m", 1, ctx, sizeof ctx, sig) != -1) return 1;
    /* kcore_module_info: a NULL buffer, or one byte too short for the description and its NUL, is
     * refused and left untouched; the default build reports no indicator. */
    char info[KCORE_MODULE_INFO_MAX];
    if (kcore_module_info(NULL, sizeof info) != -1 || kcore_module_info(info, sizeof info) != 0) return 1;
    const char *nul = memchr(info, '\0', sizeof info);
    if (nul == NULL || nul == info) return 1;
    size_t infolen = (size_t)(nul - info);
    memset(info, 'z', sizeof info);
    if (kcore_module_info(info, infolen) != -1 || info[0] != 'z' || info[infolen - 1] != 'z') return 1;
    if (kcore_fips_mode() == 0 && kcore_last_indicator() != -1) return 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: kcore_selftest <differential.json>\n");
        return 2;
    }
    char *buf = vr_slurp(argv[1]);
    if (buf == NULL) {
        perror(argv[1]);
        return 2;
    }
#if defined(__x86_64__) || defined(_M_X64)
    fprintf(stderr, "cpu x86_64 avx2=%d\n", kcore_x86_avx2_usable());
#endif

    /* Every buffer lives on the heap: any .bss makes lld emit a file-less PT_LOAD segment, which
     * Docker Desktop's x86_64 emulation fails to map (segfault before main). */
    enum { IN_CAP = 8192, OUT_CAP = 1048576, WORK_CAP = 64 * 128 };
    uint8_t *in = malloc(IN_CAP);
    uint8_t *out = malloc(OUT_CAP);
    char *hex = malloc(2 * OUT_CAP);
    char *work = malloc(WORK_CAP);
    if (in == NULL || out == NULL || hex == NULL || work == NULL) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }
    int counts[64];
    int cases = 0;
    if (kcore_abi_version() != KCORE_ABI_VERSION) {
        printf("SELFTEST FAIL abi\n");
        return 1;
    }
    char info[KCORE_MODULE_INFO_MAX];
    g_mode = kcore_fips_mode();
    if (kcore_module_info(info, sizeof info) != 0) info[0] = '\0';
    fprintf(stderr, "mode %d module %s\n", g_mode, info);
    if (g_mode < 0 || g_mode > 2) {
        printf("SELFTEST FAIL module\n");
        return 1;
    }

    for (char *line = strtok(buf, "\n"); line != NULL; line = strtok(NULL, "\n")) {
        size_t idlen, len, elen = 0;
        const char *id = vr_field(line, "id", &idlen);
        if (id == NULL) continue;
        const char *expect = vr_field(line, "expect", &elen);
        const char *v;

        if ((v = vr_field(line, "counts", &len)) != NULL) {
            int n = vr_counts(v, len, counts, 64);
            const char *chunks = vr_field(line, "chunks", &len);
            if (n <= 0 || chunks == NULL || len != (size_t)n * 128 || expect == NULL || elen != len) return fail(id, idlen);
            int steps = 0;
            for (int i = 0; i < n; i++) steps += counts[i];
            for (int ways = 1; ways <= 4; ways += 3) {
                memcpy(work, chunks, len);
                if (kcore_chains_hex(work, counts, (size_t)n, ways) != 0 || memcmp(work, expect, len) != 0) {
                    return fail(id, idlen);
                }
                /* No step, no module operation: no indicator. */
                if (steps == 0 ? kcore_last_indicator() != -1 : bad_ind(0)) return fail(id, idlen);
            }
        } else if ((v = vr_field(line, "key", &len)) != NULL) {
            char addr[64];
            if ((len != 2048 && len != 8192) || expect == NULL || elen != 64) return fail(id, idlen);
            memcpy(work, v, len);
            int rc = len == 2048 ? kcore_wots_address(work, addr) : kcore_wots_address_v2(work, addr);
            if (rc != 0 || bad_ind(0) || memcmp(addr, expect, 64) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "ek", &len)) != NULL) {
            const struct mlkem_set *m = pick_set(line);
            if (m == NULL || check_acvp_ek(m, line, v, len) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "dk", &len)) != NULL) {
            const struct mlkem_set *m = pick_set(line);
            if (m == NULL || check_acvp_dk(m, line, v, len) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "seed", &len)) != NULL) {
            uint8_t seed[64], coins[32];
            size_t sklen = 0;
            const struct mlkem_set *m = pick_set(line);
            if (m == NULL || len != 128 || vr_unhex(v, len, seed) != 0) return fail(id, idlen);
            if (hex_field(line, "coins", coins, sizeof coins) != 0) return fail(id, idlen);
            const char *expect_sk = vr_field(line, "expect_sk", &sklen);
            if (check_mlkem(m, seed, coins, expect, elen, expect_sk, sklen, hex) != 0) return fail(id, idlen);
            /* Wycheproof: decapsulating the case's ciphertext under the seed's key gives K. */
            size_t dctlen = 0;
            if (vr_field(line, "dct", &dctlen) != NULL) {
                uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK], ct[KCORE_MLKEM1024_CT];
                uint8_t ss[KCORE_MLKEM_SS], want_ss[KCORE_MLKEM_SS];
                if (hex_field(line, "dct", ct, m->ct) != 0 || hex_field(line, "dss", want_ss, sizeof want_ss) != 0) {
                    return fail(id, idlen);
                }
                if (m->keypair(seed, pk, sk) != 0 || m->decaps(ct, sk, ss) != 0 || memcmp(ss, want_ss, sizeof ss) != 0) {
                    return fail(id, idlen);
                }
            }
#if HOOKS
            /* ACVP keyGen: *_generate with the case's seed injected gives the ACVP key pair. */
            if (expect_sk != NULL) {
                uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK];
                kcore_test_inject(seed, sizeof seed);
                if (m->generate(pk, sk) != 0) return fail(id, idlen);
                vr_tohex(pk, m->pk, hex);
                if (elen != 2 * m->pk || memcmp(hex, expect, elen) != 0) return fail(id, idlen);
                vr_tohex(sk, m->sk, hex);
                if (sklen != 2 * m->sk || memcmp(hex, expect_sk, sklen) != 0) return fail(id, idlen);
                g_hooked++;
            }
#endif
        } else if ((v = vr_field(line, "outlen", &len)) != NULL) {
            long outlen = strtol(v, NULL, 10);
            const char *data = vr_field(line, "in", &len);
            if (data == NULL || len / 2 > IN_CAP || vr_unhex(data, len, in) != 0 || expect == NULL) return fail(id, idlen);
            if (outlen < 1 || outlen > OUT_CAP || (size_t)outlen * 2 != elen) return fail(id, idlen);
            if (kcore_shake256(in, len / 2, out, (size_t)outlen) != 0 || bad_ind(0)) return fail(id, idlen);
            vr_tohex(out, (size_t)outlen, hex);
            if (memcmp(hex, expect, elen) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "dseed", &len)) != NULL) {
            if (check_mldsa_seed(line, v, len, expect, elen, hex, in, IN_CAP) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "dsk", &len)) != NULL) {
            if (check_mldsa_sign(line, v, len, expect, elen, hex, in, IN_CAP) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "dpk", &len)) != NULL) {
            if (check_mldsa_verify(line, v, len, in, IN_CAP) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "gkey", &len)) != NULL) {
            if (check_aes(line, v, len) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "eseed", &len)) != NULL) {
            const struct mlkem_set *m = pick_set(line);
            if (m == NULL || check_envelope(m, line, v, len, in, IN_CAP) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "hmac384", &len)) != NULL) {
            if (check_hmac384(line, v, len, in, IN_CAP) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "hkdf384", &len)) != NULL) {
            if (check_hkdf384(line, v, len) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "ecdh384", &len)) != NULL) {
            if (check_ecdh384(line, v, len) != 0) return fail(id, idlen);
        } else if ((v = vr_field(line, "lms", &len)) != NULL) {
            if (check_lms(line, v, len, in, IN_CAP) != 0) return fail(id, idlen);
        } else {
            return fail(id, idlen);
        }
        cases++;
    }
    free(buf);
    free(in);
    free(out);
    free(hex);
    free(work);
    if (check_contract() != 0) {
        printf("SELFTEST FAIL contract\n");
        return 1;
    }
    const char *v05 = check_v05();
    if (v05 != NULL) {
        printf("SELFTEST FAIL %s\n", v05);
        return 1;
    }
    const char *v06 = check_v06();
    if (v06 != NULL) {
        printf("SELFTEST FAIL %s\n", v06);
        return 1;
    }
#if HOOKS
    printf("SELFTEST ok %d hooks %d\n", cases, g_hooked);
    return 0;
#endif
    if (g_mode == 0) {
        printf("SELFTEST ok %d\n", cases);
    } else {
        printf("SELFTEST ok %d mode %d skipped %d\n", cases, g_mode, g_skipped);
    }
    return 0;
}
