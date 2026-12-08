/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore_cli: the C lane of the cross-binding matrix (scripts/crypto-core-matrix.sh in the
 * KnishIOClientSDK monorepo). Never part of a release package.
 *
 * Every binary argument is the path of a file holding lowercase hex on one line; "-" means empty.
 * Prints one line on stdout. Exit 0 on success; 3 with "REJECTED" when kcore returns -1; 2 with
 * "BADARG" for malformed input (unknown command, bad hex, wrong length, out-of-range number).
 *
 *   version                               -> "<kcoreVersion> <fipsMode> <abiVersion>"
 *   random <n>                            -> hex
 *   shake256 <in> <outLen>                -> hex
 *   mlkem-generate <1024|768>             -> "<pk-hex> <sk-hex>"
 *   mlkem-seal <set> <pk> <pt> <aad>      -> hex
 *   mlkem-open <set> <sk> <sealed> <aad>  -> hex
 *   mldsa-generate                        -> "<pk-hex> <sk-hex>"
 *   mldsa-sign <sk> <msg> <ctx>           -> hex
 *   mldsa-verify <pk> <msg> <sig> <ctx>   -> "true" | "false"
 *   aes-seal <key> <pt> <aad>             -> hex
 *   aes-open <key> <sealed> <aad>         -> hex
 *   adv-mlkem-keypair <set> <seed>        -> "<pk-hex> <sk-hex>"
 *   adv-mlkem-decaps <set> <ct> <sk>      -> hex
 *   adv-mldsa-keypair <seed>              -> "<pk-hex> <sk-hex>"
 *   adv-mldsa-sign <sk> <msg> <rnd> <ctx> -> hex
 */
#include "kcore.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXIT_BADARG 2
#define EXIT_REJECTED 3

typedef struct {
    uint8_t *p;
    size_t n;
} buf_t;

static void badarg(void) {
    puts("BADARG");
    exit(EXIT_BADARG);
}

static void rejected(void) {
    puts("REJECTED");
    exit(EXIT_REJECTED);
}

/* malloc that never returns NULL for a zero size and never returns NULL at all. */
static uint8_t *alloc(size_t n) {
    uint8_t *p = malloc(n > 0 ? n : 1);
    if (p == NULL) {
        fputs("kcore_cli: out of memory\n", stderr);
        exit(1);
    }
    return p;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Reads a hex file ("-" = empty). Trailing whitespace is ignored; anything else not lowercase hex
 * is BADARG. */
static buf_t read_hex(const char *path) {
    buf_t b = {alloc(0), 0};
    if (strcmp(path, "-") == 0) return b;
    FILE *f = fopen(path, "rb");
    if (f == NULL) badarg();
    size_t cap = 4096, len = 0;
    char *text = (char *)alloc(cap);
    size_t got;
    while ((got = fread(text + len, 1, cap - len, f)) > 0) {
        len += got;
        if (len == cap) {
            cap *= 2;
            char *grown = realloc(text, cap);
            if (grown == NULL) {
                fputs("kcore_cli: out of memory\n", stderr);
                exit(1);
            }
            text = grown;
        }
    }
    fclose(f);
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' || text[len - 1] == ' ')) len--;
    if (len % 2 != 0) badarg();
    free(b.p);
    b.n = len / 2;
    b.p = alloc(b.n);
    for (size_t i = 0; i < b.n; i++) {
        int hi = hexval((unsigned char)text[2 * i]);
        int lo = hexval((unsigned char)text[(2 * i) + 1]);
        if (hi < 0 || lo < 0) badarg();
        b.p[i] = (uint8_t)((unsigned)hi << 4U | (unsigned)lo);
    }
    free(text);
    return b;
}

static const uint8_t *ptr(const buf_t *b) { return b->n > 0 ? b->p : NULL; }

static void put_hex(const uint8_t *p, size_t n) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        putchar(digits[p[i] >> 4U]);
        putchar(digits[p[i] & 15U]);
    }
}

static void print_hex(const uint8_t *p, size_t n) {
    put_hex(p, n);
    putchar('\n');
}

static void print_pair(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    put_hex(a, an);
    putchar(' ');
    put_hex(b, bn);
    putchar('\n');
}

static size_t number(const char *s, size_t lo, size_t hi) {
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (end == s || *end != '\0' || s[0] == '-' || v < lo || v > hi) badarg();
    return (size_t)v;
}

typedef struct {
    size_t pk, sk, ct, overhead;
    int (*generate)(uint8_t *, uint8_t *);
    int (*seal)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
    int (*open)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
    int (*keypair)(const uint8_t *, uint8_t *, uint8_t *);
    int (*decaps)(const uint8_t *, const uint8_t *, uint8_t *);
} kem_t;

static const kem_t KEM1024 = {KCORE_MLKEM1024_PK,      KCORE_MLKEM1024_SK,  KCORE_MLKEM1024_CT,
                              KCORE_MLKEM1024_SEAL_OVERHEAD, kcore_mlkem1024_generate, kcore_mlkem1024_seal,
                              kcore_mlkem1024_open,    kcore_mlkem1024_keypair, kcore_mlkem1024_decaps};
static const kem_t KEM768 = {KCORE_MLKEM768_PK,      KCORE_MLKEM768_SK,  KCORE_MLKEM768_CT,
                             KCORE_MLKEM768_SEAL_OVERHEAD, kcore_mlkem768_generate, kcore_mlkem768_seal,
                             kcore_mlkem768_open,    kcore_mlkem768_keypair, kcore_mlkem768_decaps};

static const kem_t *kem_set(const char *s) {
    if (strcmp(s, "1024") == 0) return &KEM1024;
    if (strcmp(s, "768") == 0) return &KEM768;
    badarg();
    return NULL;
}

static void need(const buf_t *b, size_t n) {
    if (b->n != n) badarg();
}

static void at_most(const buf_t *b, size_t n) {
    if (b->n > n) badarg();
}

static void expect_args(int argc, int n) {
    if (argc != n) badarg();
}

int main(int argc, char **argv) {
    if (argc < 2) badarg();
    const char *cmd = argv[1];

    if (strcmp(cmd, "version") == 0) {
        expect_args(argc, 2);
        printf("%s %d %d\n", KCORE_VERSION_STRING, kcore_fips_mode(), kcore_abi_version());
        return 0;
    }
    if (strcmp(cmd, "random") == 0) {
        expect_args(argc, 3);
        size_t n = number(argv[2], 1, KCORE_RANDOM_MAX);
        uint8_t *out = alloc(n);
        if (kcore_random(out, n) != 0) rejected();
        print_hex(out, n);
        return 0;
    }
    if (strcmp(cmd, "shake256") == 0) {
        expect_args(argc, 4);
        buf_t in = read_hex(argv[2]);
        size_t n = number(argv[3], 1, 1048576);
        uint8_t *out = alloc(n);
        if (kcore_shake256(ptr(&in), in.n, out, n) != 0) rejected();
        print_hex(out, n);
        return 0;
    }
    if (strcmp(cmd, "mlkem-generate") == 0) {
        expect_args(argc, 3);
        const kem_t *k = kem_set(argv[2]);
        uint8_t *pk = alloc(k->pk), *sk = alloc(k->sk);
        if (k->generate(pk, sk) != 0) rejected();
        print_pair(pk, k->pk, sk, k->sk);
        return 0;
    }
    if (strcmp(cmd, "mlkem-seal") == 0) {
        expect_args(argc, 6);
        const kem_t *k = kem_set(argv[2]);
        buf_t pk = read_hex(argv[3]), pt = read_hex(argv[4]), aad = read_hex(argv[5]);
        need(&pk, k->pk);
        at_most(&pt, KCORE_AEAD_MAX);
        at_most(&aad, KCORE_AEAD_MAX);
        size_t n = pt.n + k->overhead;
        uint8_t *out = alloc(n);
        if (k->seal(pk.p, ptr(&aad), aad.n, ptr(&pt), pt.n, out) != 0) rejected();
        print_hex(out, n);
        return 0;
    }
    if (strcmp(cmd, "mlkem-open") == 0) {
        expect_args(argc, 6);
        const kem_t *k = kem_set(argv[2]);
        buf_t sk = read_hex(argv[3]), sealed = read_hex(argv[4]), aad = read_hex(argv[5]);
        need(&sk, k->sk);
        if (sealed.n < k->overhead) badarg();
        at_most(&aad, KCORE_AEAD_MAX);
        size_t n = sealed.n - k->overhead;
        uint8_t *pt = alloc(n);
        if (k->open(sk.p, ptr(&aad), aad.n, sealed.p, sealed.n, pt) != 0) rejected();
        print_hex(pt, n);
        return 0;
    }
    if (strcmp(cmd, "mldsa-generate") == 0) {
        expect_args(argc, 2);
        uint8_t *pk = alloc(KCORE_MLDSA87_PK), *sk = alloc(KCORE_MLDSA87_SK);
        if (kcore_mldsa87_generate(pk, sk) != 0) rejected();
        print_pair(pk, KCORE_MLDSA87_PK, sk, KCORE_MLDSA87_SK);
        return 0;
    }
    if (strcmp(cmd, "mldsa-sign") == 0) {
        expect_args(argc, 5);
        buf_t sk = read_hex(argv[2]), msg = read_hex(argv[3]), ctx = read_hex(argv[4]);
        need(&sk, KCORE_MLDSA87_SK);
        at_most(&ctx, KCORE_MLDSA_CTX_MAX);
        uint8_t sig[KCORE_MLDSA87_SIG];
        if (kcore_mldsa87_sign_hedged(sk.p, ptr(&msg), msg.n, ptr(&ctx), ctx.n, sig) != 0) rejected();
        print_hex(sig, sizeof sig);
        return 0;
    }
    if (strcmp(cmd, "mldsa-verify") == 0) {
        expect_args(argc, 6);
        buf_t pk = read_hex(argv[2]), msg = read_hex(argv[3]), sig = read_hex(argv[4]), ctx = read_hex(argv[5]);
        at_most(&ctx, KCORE_MLDSA_CTX_MAX);
        int ok = pk.n == KCORE_MLDSA87_PK && sig.n == KCORE_MLDSA87_SIG &&
                 kcore_mldsa87_verify(pk.p, ptr(&msg), msg.n, ptr(&ctx), ctx.n, sig.p) == 0;
        puts(ok ? "true" : "false");
        return 0;
    }
    if (strcmp(cmd, "aes-seal") == 0) {
        expect_args(argc, 5);
        buf_t key = read_hex(argv[2]), pt = read_hex(argv[3]), aad = read_hex(argv[4]);
        need(&key, KCORE_AES256_KEY);
        at_most(&pt, KCORE_AEAD_MAX);
        at_most(&aad, KCORE_AEAD_MAX);
        size_t n = pt.n + KCORE_GCM_IV + KCORE_GCM_TAG;
        uint8_t *out = alloc(n);
        if (kcore_aes256gcm_seal(key.p, ptr(&aad), aad.n, ptr(&pt), pt.n, out) != 0) rejected();
        print_hex(out, n);
        return 0;
    }
    if (strcmp(cmd, "aes-open") == 0) {
        expect_args(argc, 5);
        buf_t key = read_hex(argv[2]), sealed = read_hex(argv[3]), aad = read_hex(argv[4]);
        need(&key, KCORE_AES256_KEY);
        if (sealed.n < KCORE_GCM_IV + KCORE_GCM_TAG) badarg();
        at_most(&aad, KCORE_AEAD_MAX);
        size_t n = sealed.n - KCORE_GCM_IV - KCORE_GCM_TAG;
        uint8_t *pt = alloc(n);
        if (kcore_aes256gcm_open(key.p, ptr(&aad), aad.n, sealed.p, sealed.n, pt) != 0) rejected();
        print_hex(pt, n);
        return 0;
    }
    if (strcmp(cmd, "adv-mlkem-keypair") == 0) {
        expect_args(argc, 4);
        const kem_t *k = kem_set(argv[2]);
        buf_t seed = read_hex(argv[3]);
        need(&seed, KCORE_MLKEM_SEED);
        uint8_t *pk = alloc(k->pk), *sk = alloc(k->sk);
        if (k->keypair(seed.p, pk, sk) != 0) rejected();
        print_pair(pk, k->pk, sk, k->sk);
        return 0;
    }
    if (strcmp(cmd, "adv-mlkem-decaps") == 0) {
        expect_args(argc, 5);
        const kem_t *k = kem_set(argv[2]);
        buf_t ct = read_hex(argv[3]), sk = read_hex(argv[4]);
        need(&ct, k->ct);
        need(&sk, k->sk);
        uint8_t ss[KCORE_MLKEM_SS];
        if (k->decaps(ct.p, sk.p, ss) != 0) rejected();
        print_hex(ss, sizeof ss);
        return 0;
    }
    if (strcmp(cmd, "adv-mldsa-keypair") == 0) {
        expect_args(argc, 3);
        buf_t seed = read_hex(argv[2]);
        need(&seed, KCORE_MLDSA_SEED);
        uint8_t *pk = alloc(KCORE_MLDSA87_PK), *sk = alloc(KCORE_MLDSA87_SK);
        if (kcore_mldsa87_keypair(seed.p, pk, sk) != 0) rejected();
        print_pair(pk, KCORE_MLDSA87_PK, sk, KCORE_MLDSA87_SK);
        return 0;
    }
    if (strcmp(cmd, "adv-mldsa-sign") == 0) {
        expect_args(argc, 6);
        buf_t sk = read_hex(argv[2]), msg = read_hex(argv[3]), rnd = read_hex(argv[4]), ctx = read_hex(argv[5]);
        need(&sk, KCORE_MLDSA87_SK);
        need(&rnd, KCORE_MLDSA_RND);
        at_most(&ctx, KCORE_MLDSA_CTX_MAX);
        uint8_t sig[KCORE_MLDSA87_SIG];
        if (kcore_mldsa87_sign(sk.p, ptr(&msg), msg.n, ptr(&ctx), ctx.n, rnd.p, sig) != 0) rejected();
        print_hex(sig, sizeof sig);
        return 0;
    }
    badarg();
    return EXIT_BADARG;
}
