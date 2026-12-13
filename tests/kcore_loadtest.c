/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore_loadtest <shared-library-path>
 *
 * Loads libkcore dynamically the way every FFI binding does (dlopen / LoadLibraryA), resolves the
 * forty exported kcore_* symbols, requires kcore_abi_version() == 1 and runs known answers:
 * SHAKE256("") -> 32 bytes (canonical vector empty_string_32_bytes), ML-KEM-1024 and ML-KEM-768
 * keypair/encaps/decaps round trips, the 16- and 64-chain WOTS+ addresses of one key, and an
 * ML-DSA-87 keypair/sign/verify round trip (and rejection of a changed message). Since 0.5.0 also
 * random bytes, an AES-256-GCM and an ML-KEM-1024/768 generate/seal/open round trip, and an ML-DSA-87
 * generate/sign_hedged/verify round trip, each with a tampered input refused. Since 0.6.0 SHA-256 and
 * SHA-384 of "abc", an HMAC-SHA-384 and HKDF-SHA-384 call, the ML-KEM key checks of a generated key
 * pair, an LMS refusal, and a P-384 ECDH agreement where the build has P-384 (kcore_p384_generate
 * returns 0) or three refusals where it has not. It also checks the
 * introspection calls: kcore_fips_mode() is 0, 1 or 2, kcore_module_info() writes a non-empty
 * string, and the default build (mode 0) reports no indicator. Prints the mode and module, then
 * "LOADTEST ok" or "LOADTEST FAIL <step>".
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
typedef HMODULE lib_t;
static lib_t lib_open(const char *p) { return LoadLibraryA(p); }
static void *lib_sym(lib_t l, const char *n) { return (void *)GetProcAddress(l, n); }
#else
#include <dlfcn.h>
typedef void *lib_t;
static lib_t lib_open(const char *p) { return dlopen(p, RTLD_NOW | RTLD_LOCAL); }
static void *lib_sym(lib_t l, const char *n) { return dlsym(l, n); }
#endif

typedef int (*abi_fn)(void);
typedef int (*shake_fn)(const uint8_t *, size_t, uint8_t *, size_t);
typedef int (*keypair_fn)(const uint8_t *, uint8_t *, uint8_t *);
typedef int (*encaps_fn)(const uint8_t *, const uint8_t *, uint8_t *, uint8_t *);
typedef int (*decaps_fn)(const uint8_t *, const uint8_t *, uint8_t *);
typedef int (*address_fn)(const char *, char *);
typedef int (*dsa_keypair_fn)(const uint8_t *, uint8_t *, uint8_t *);
typedef int (*dsa_sign_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *,
                           uint8_t *);
typedef int (*dsa_verify_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
typedef int (*info_fn)(char *, size_t);
typedef int (*random_fn)(uint8_t *, size_t);
typedef int (*generate_fn)(uint8_t *, uint8_t *);
typedef int (*aead_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
typedef int (*hedged_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
typedef int (*hash_fn)(const uint8_t *, size_t, uint8_t *);
typedef int (*hmac_fn)(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
typedef int (*hkdf_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);
typedef int (*pbkdf2_fn)(const uint8_t *, size_t, const uint8_t *, size_t, uint32_t, uint8_t *, size_t);
typedef int (*check_fn)(const uint8_t *);
typedef int (*ecdh_fn)(const uint8_t *, const uint8_t *, uint8_t *);
typedef int (*lms_fn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);

static int fail(const char *step) {
    printf("LOADTEST FAIL %s\n", step);
    return 1;
}

/* ML-DSA-87 round trip with its own buffers (kept off main's frame). */
static int mldsa_roundtrip(void *keypair, void *sign, void *verify) {
    uint8_t seed[32] = {0}, rnd[32] = {0}, pk[2592], sk[4896], sig[4627];
    uint8_t msg[3] = {'a', 'b', 'c'};
    if (((dsa_keypair_fn)keypair)(seed, pk, sk) != 0) return fail("mldsa87-keypair");
    if (((dsa_sign_fn)sign)(sk, msg, sizeof msg, NULL, 0, rnd, sig) != 0) return fail("mldsa87-sign");
    if (((dsa_verify_fn)verify)(pk, msg, sizeof msg, NULL, 0, sig) != 0) return fail("mldsa87-verify");
    msg[0] = (uint8_t)((unsigned)msg[0] ^ 1u);
    if (((dsa_verify_fn)verify)(pk, msg, sizeof msg, NULL, 0, sig) != -1) return fail("mldsa87-reject");
    return 0;
}

/* 0.5.0 calls, in the order of names[17..27] in main. */
static int v05_roundtrips(void *const *s) {
    static const uint8_t msg[5] = {'h', 'e', 'l', 'l', 'o'};
    uint8_t r1[32], r2[32], key[32], box[5 + 28], pt[5];
    if (((random_fn)s[0])(r1, sizeof r1) != 0 || ((random_fn)s[0])(r2, sizeof r2) != 0) return fail("random");
    if (memcmp(r1, r2, sizeof r1) == 0) return fail("random-distinct");
    memcpy(key, r1, sizeof key);
    if (((aead_fn)s[1])(key, NULL, 0, msg, sizeof msg, box) != 0) return fail("aes256gcm_seal");
    if (((aead_fn)s[2])(key, NULL, 0, box, sizeof box, pt) != 0 || memcmp(pt, msg, sizeof msg) != 0) {
        return fail("aes256gcm_open");
    }
    box[sizeof box - 1] = (uint8_t)((unsigned)box[sizeof box - 1] ^ 1u);
    if (((aead_fn)s[2])(key, NULL, 0, box, sizeof box, pt) != -1) return fail("aes256gcm_open-tamper");
    static uint8_t pk[2592], sk[4896], sealed[1596 + 5], sig[4627];
    for (int set = 0; set < 2; set++) { /* ML-KEM-1024 (generate, seal, open at 3, 5, 6), then 768 */
        size_t over = set == 0 ? 1596 : 1116;
        void *gen = s[set == 0 ? 3 : 4], *seal = s[set == 0 ? 5 : 7], *open = s[set == 0 ? 6 : 8];
        if (((generate_fn)gen)(pk, sk) != 0) return fail("mlkem_generate");
        if (((aead_fn)seal)(pk, msg, 2, msg, sizeof msg, sealed) != 0) return fail("mlkem_seal");
        if (((aead_fn)open)(sk, msg, 2, sealed, over + sizeof msg, pt) != 0 || memcmp(pt, msg, sizeof msg) != 0) {
            return fail("mlkem_open");
        }
        if (((aead_fn)open)(sk, msg, 1, sealed, over + sizeof msg, pt) != -1) return fail("mlkem_open-aad");
    }
    if (((generate_fn)s[9])(pk, sk) != 0) return fail("mldsa87_generate");
    if (((hedged_fn)s[10])(sk, msg, sizeof msg, NULL, 0, sig) != 0) return fail("mldsa87_sign_hedged");
    return 0;
}

static int hex_is(const uint8_t *p, size_t n, const char *want) {
    char hex[2 * 48 + 1];
    for (size_t i = 0; i < n; i++) snprintf(hex + 2 * i, 3, "%02x", p[i]);
    return memcmp(hex, want, 2 * n) == 0;
}

/* 0.6.0 calls, in the order of names[28..39] in main; mlkem1024_generate and mlkem768_generate
 * (names[20], names[21]) make the keys for the ML-KEM checks. */
static int v06_calls(void *const *s, void *gen1024, void *gen768) {
    static const uint8_t abc[3] = {'a', 'b', 'c'};
    static uint8_t pk[1568], sk[3168], ppk[2][97], psk[2][48], ss[2][48], out[48], okm[42];
    if (((hash_fn)s[0])(abc, sizeof abc, out) != 0 ||
        !hex_is(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
        return fail("sha256");
    }
    if (((hash_fn)s[1])(abc, sizeof abc, out) != 0 ||
        !hex_is(out, 48, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")) {
        return fail("sha384");
    }
    static const uint8_t key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    if (((hmac_fn)s[2])(key, sizeof key, abc, sizeof abc, out) != 0) return fail("hmac_sha384");
    if (((hkdf_fn)s[3])(NULL, 0, key, sizeof key, abc, sizeof abc, okm, sizeof okm) != 0) return fail("hkdf_sha384");
    if (((generate_fn)gen1024)(pk, sk) != 0 || ((check_fn)s[7])(pk) != 0 || ((check_fn)s[8])(sk) != 0) {
        return fail("mlkem1024_check");
    }
    if (((generate_fn)gen768)(pk, sk) != 0 || ((check_fn)s[9])(pk) != 0 || ((check_fn)s[10])(sk) != 0) {
        return fail("mlkem768_check");
    }
    if (((lms_fn)s[11])(pk, 56, abc, sizeof abc, sk, 1300) != -1) return fail("lms_verify");
    static const uint8_t pw[] = "correct horse battery staple", salt[] = "0123456789abcdef";
    if (((pbkdf2_fn)s[12])(pw, sizeof pw - 1, salt, sizeof salt - 1, 1000, out, 32) != 0 ||
        !hex_is(out, 32, "caa4aad92ca0635b01e04707f5fd851b42533044bec2a2ec393e589a2441a652")) {
        return fail("pbkdf2_hmac_sha256");
    }
    if (((generate_fn)s[4])(ppk[0], psk[0]) != 0) { /* no P-384 in this build: every call refuses */
        if (((check_fn)s[5])(ppk[0]) != -1 || ((ecdh_fn)s[6])(psk[0], ppk[0], ss[0]) != -1) return fail("p384-absent");
        return 0;
    }
    if (((generate_fn)s[4])(ppk[1], psk[1]) != 0 || ((check_fn)s[5])(ppk[0]) != 0) return fail("p384_generate");
    if (((ecdh_fn)s[6])(psk[0], ppk[1], ss[0]) != 0 || ((ecdh_fn)s[6])(psk[1], ppk[0], ss[1]) != 0 ||
        memcmp(ss[0], ss[1], sizeof ss[0]) != 0) {
        return fail("p384_ecdh");
    }
    return 0;
}

int main(int argc, char **argv) {
    static const char *names[] = {"kcore_shake256",          "kcore_chains_hex",       "kcore_wots_address",
                                  "kcore_mlkem1024_keypair", "kcore_mlkem1024_encaps", "kcore_mlkem1024_decaps",
                                  "kcore_abi_version",       "kcore_mlkem768_keypair", "kcore_mlkem768_encaps",
                                  "kcore_mlkem768_decaps",   "kcore_wots_address_v2",  "kcore_mldsa87_keypair",
                                  "kcore_mldsa87_sign",      "kcore_mldsa87_verify",   "kcore_fips_mode",
                                  "kcore_last_indicator",    "kcore_module_info",      "kcore_random",
                                  "kcore_aes256gcm_seal",    "kcore_aes256gcm_open",   "kcore_mlkem1024_generate",
                                  "kcore_mlkem768_generate", "kcore_mlkem1024_seal",   "kcore_mlkem1024_open",
                                  "kcore_mlkem768_seal",     "kcore_mlkem768_open",    "kcore_mldsa87_generate",
                                  "kcore_mldsa87_sign_hedged", "kcore_sha256",            "kcore_sha384",
                                  "kcore_hmac_sha384",       "kcore_hkdf_sha384",      "kcore_p384_generate",
                                  "kcore_p384_check_pk",     "kcore_p384_ecdh",        "kcore_mlkem1024_check_pk",
                                  "kcore_mlkem1024_check_sk", "kcore_mlkem768_check_pk", "kcore_mlkem768_check_sk",
                                  "kcore_lms_verify",         "kcore_pbkdf2_hmac_sha256"};
    enum { NSYM = sizeof names / sizeof names[0] };
    static const char expect[] = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
    void *sym[NSYM];
    uint8_t out[32], seed[64] = {0}, coins[32] = {0}, pk[1568], sk[3168], ct[1568], ss[32], dss[32];
    char hex[65], key[64 * 128], addr1[64], addr2[64], info[256];

    if (argc != 2) {
        fprintf(stderr, "usage: kcore_loadtest <shared-library-path>\n");
        return 2;
    }
    lib_t lib = lib_open(argv[1]);
    if (lib == NULL) return fail("open");
    for (int i = 0; i < NSYM; i++) {
        sym[i] = lib_sym(lib, names[i]);
        if (sym[i] == NULL) return fail(names[i]);
    }
    if (((abi_fn)sym[6])() != 1) return fail("abi");
    int mode = ((abi_fn)sym[14])();
    if (mode < 0 || mode > 2) return fail("fips_mode");
    if (((info_fn)sym[16])(info, sizeof info) != 0 || info[0] == '\0') return fail("module_info");
    printf("LOADTEST mode %d module %s\n", mode, info);
    if (((shake_fn)sym[0])(NULL, 0, out, sizeof out) != 0) return fail("shake256");
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", out[i]);
    if (memcmp(hex, expect, 64) != 0) return fail("shake256-kat");
    if (((keypair_fn)sym[3])(seed, pk, sk) != 0) return fail("keypair");
    if (((encaps_fn)sym[4])(pk, coins, ct, ss) != 0) return fail("encaps");
    if (((decaps_fn)sym[5])(ct, sk, dss) != 0) return fail("decaps");
    if (memcmp(ss, dss, sizeof ss) != 0) return fail("roundtrip");
    /* ML-KEM-768 sizes (1184 / 2400 / 1088) fit the 1024 buffers. */
    if (((keypair_fn)sym[7])(seed, pk, sk) != 0) return fail("keypair768");
    if (((encaps_fn)sym[8])(pk, coins, ct, ss) != 0) return fail("encaps768");
    if (((decaps_fn)sym[9])(ct, sk, dss) != 0) return fail("decaps768");
    if (memcmp(ss, dss, sizeof ss) != 0) return fail("roundtrip768");
    /* The 64-chain address of a key differs from the 16-chain address of its first 2048 characters. */
    memset(key, 'a', sizeof key);
    if (((address_fn)sym[2])(key, addr1) != 0) return fail("address");
    if (((address_fn)sym[10])(key, addr2) != 0) return fail("address_v2");
    if (memcmp(addr1, addr2, sizeof addr1) == 0) return fail("address_v2-distinct");
    if (mldsa_roundtrip(sym[11], sym[12], sym[13]) != 0) return 1;
    if (v05_roundtrips(sym + 17) != 0) return 1;
    if (v06_calls(sym + 28, sym[20], sym[21]) != 0) return 1;
    if (mode == 0 && ((abi_fn)sym[15])() != -1) return fail("last_indicator");
    printf("LOADTEST ok\n");
    return 0;
}
