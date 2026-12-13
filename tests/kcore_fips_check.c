/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore_fips_check <closed|fork|threads|bench|info>: checks of the FIPS build (KCORE_BACKEND=
 * openssl-fips) that the vector selftest cannot make. Linked against libkcore-fips.
 *
 *   closed   The provider did not load (the caller points KCORE_FIPS_CONF / KCORE_FIPS_MODULE_DIR at
 *            something broken): kcore_fips_mode() is -1, every operation (the 0.5.0 and 0.6.0 calls
 *            included) returns -1 with its outputs untouched, and kcore_module_info() says why.
 *   fork     After the parent has used the module's DRBG, a child and its parent each encapsulate to
 *            the same key: the ciphertexts must differ (the DRBG reseeds across fork). Mode 1 only.
 *   threads  Eight threads sign concurrently, each checking its own kcore_last_indicator(): in the
 *            test-hooks build (mode 2) odd threads sign hedged with a caller rnd (indicator 0) while
 *            even threads sign deterministically (indicator 1); in mode 1 every call reports 1.
 *   bench    Median of 51 runs: 64 chains x 16 steps (1,024 SHAKE256 calls), ML-KEM-1024
 *            decapsulation, ML-DSA-87 deterministic signing and verification, in microseconds.
 *   info     Prints the mode and the module description.
 *
 * Prints "FIPSCHECK <command> ok ..." or "FIPSCHECK <command> FAIL <step>" (exit 1).
 */
#define _POSIX_C_SOURCE 200809L
#include "kcore.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *g_cmd = "";

static int fail(const char *step) {
    printf("FIPSCHECK %s FAIL %s\n", g_cmd, step);
    return 1;
}

static int untouched(const uint8_t *p, size_t n) { return p[0] == 0xA5 && p[n - 1] == 0xA5; }

static int closed(void) {
    char info[KCORE_MODULE_INFO_MAX], chunk[129];
    static uint8_t seed[64], coins[32], rnd[32], pk[KCORE_MLDSA87_PK], sk[KCORE_MLDSA87_SK], ct[KCORE_MLKEM1024_CT],
        ss[32], sig[KCORE_MLDSA87_SIG], out[32];
    int counts[1] = {1};
    if (kcore_fips_mode() != -1) return fail("mode");
    if (kcore_module_info(info, sizeof info) != 0 || strstr(info, "provider not loaded") == NULL) return fail("info");
    memset(out, 0xA5, sizeof out);
    memset(pk, 0xA5, sizeof pk);
    memset(sk, 0xA5, sizeof sk);
    memset(ct, 0xA5, sizeof ct);
    memset(ss, 0xA5, sizeof ss);
    memset(sig, 0xA5, sizeof sig);
    memset(chunk, 'a', 128);
    chunk[128] = 0;
    if (kcore_shake256((const uint8_t *)"x", 1, out, sizeof out) != -1 || !untouched(out, sizeof out)) return fail("shake256");
    if (kcore_chains_hex(chunk, counts, 1, 1) != -1 || chunk[0] != 'a' || chunk[127] != 'a') return fail("chains");
    if (kcore_mlkem1024_keypair(seed, pk, sk) != -1 || !untouched(pk, KCORE_MLKEM1024_PK)) return fail("mlkem keypair");
    if (kcore_mlkem1024_encaps(pk, coins, ct, ss) != -1 || !untouched(ct, sizeof ct) || !untouched(ss, sizeof ss)) {
        return fail("mlkem encaps");
    }
    if (kcore_mlkem768_decaps(ct, sk, ss) != -1 || !untouched(ss, sizeof ss)) return fail("mlkem decaps");
    if (kcore_mldsa87_keypair(seed, pk, sk) != -1 || !untouched(pk, sizeof pk)) return fail("mldsa keypair");
    if (kcore_mldsa87_sign(sk, NULL, 0, NULL, 0, rnd, sig) != -1 || !untouched(sig, sizeof sig)) return fail("mldsa sign");
    if (kcore_mldsa87_verify(pk, NULL, 0, NULL, 0, sig) != -1) return fail("mldsa verify");
    /* 0.5.0: random, AES-256-GCM, generate, seal/open, hedged signing. */
    static uint8_t key[32], box[KCORE_MLKEM1024_SEAL_OVERHEAD + 4], pt[8];
    memset(box, 0xA5, sizeof box);
    memset(pt, 0xA5, sizeof pt);
    if (kcore_random(out, sizeof out) != -1 || !untouched(out, sizeof out)) return fail("random");
    if (kcore_aes256gcm_seal(key, NULL, 0, pt, 4, box) != -1 || !untouched(box, 32)) return fail("aes seal");
    if (kcore_aes256gcm_open(key, NULL, 0, box, 32, pt) != -1 || !untouched(pt, 4)) return fail("aes open");
    if (kcore_mlkem1024_generate(pk, sk) != -1 || !untouched(pk, KCORE_MLKEM1024_PK)) return fail("mlkem1024 generate");
    if (kcore_mlkem768_generate(pk, sk) != -1 || !untouched(pk, KCORE_MLKEM768_PK)) return fail("mlkem768 generate");
    if (kcore_mldsa87_generate(pk, sk) != -1 || !untouched(pk, sizeof pk)) return fail("mldsa generate");
    if (kcore_mlkem1024_seal(pk, NULL, 0, pt, 4, box) != -1 || !untouched(box, sizeof box)) return fail("mlkem1024 seal");
    if (kcore_mlkem768_seal(pk, NULL, 0, pt, 4, box) != -1 || !untouched(box, KCORE_MLKEM768_SEAL_OVERHEAD + 4)) {
        return fail("mlkem768 seal");
    }
    if (kcore_mlkem1024_open(sk, NULL, 0, box, sizeof box, pt) != -1 || !untouched(pt, 4)) return fail("mlkem1024 open");
    if (kcore_mlkem768_open(sk, NULL, 0, box, KCORE_MLKEM768_SEAL_OVERHEAD + 4, pt) != -1 || !untouched(pt, 4)) {
        return fail("mlkem768 open");
    }
    if (kcore_mldsa87_sign_hedged(sk, NULL, 0, NULL, 0, sig) != -1 || !untouched(sig, sizeof sig)) {
        return fail("mldsa sign_hedged");
    }
    /* 0.6.0: SHA-2, HMAC, HKDF, P-384, ML-KEM key checks, LMS. */
    static uint8_t p384[KCORE_P384_PK], p384sk[KCORE_P384_SK], lms[64];
    memset(sig, 0xA5, sizeof sig);
    memset(p384, 0, sizeof p384);
    p384[0] = 0x04;
    memset(p384sk, 1, sizeof p384sk);
    if (kcore_sha256(key, sizeof key, out) != -1 || !untouched(out, sizeof out)) return fail("sha256");
    if (kcore_sha384(key, sizeof key, sig) != -1 || !untouched(sig, KCORE_SHA384_LEN)) return fail("sha384");
    if (kcore_hmac_sha384(key, sizeof key, pt, 4, sig) != -1 || !untouched(sig, KCORE_SHA384_LEN)) return fail("hmac");
    if (kcore_hkdf_sha384(NULL, 0, key, sizeof key, NULL, 0, sig, 64) != -1 || !untouched(sig, 64)) return fail("hkdf");
    if (kcore_pbkdf2_hmac_sha256(key, sizeof key, key, 16, 1000, sig, 32) != -1 || !untouched(sig, 32)) {
        return fail("pbkdf2");
    }
    if (kcore_p384_generate(sig, sig + KCORE_P384_PK) != -1 || !untouched(sig, KCORE_P384_PK + KCORE_P384_SK)) {
        return fail("p384 generate");
    }
    if (kcore_p384_check_pk(p384) != -1) return fail("p384 check_pk");
    if (kcore_p384_ecdh(p384sk, p384, sig) != -1 || !untouched(sig, KCORE_P384_SS)) return fail("p384 ecdh");
    if (kcore_mlkem1024_check_pk(pk) != -1 || kcore_mlkem1024_check_sk(sk) != -1) return fail("mlkem1024 check");
    if (kcore_mlkem768_check_pk(pk) != -1 || kcore_mlkem768_check_sk(sk) != -1) return fail("mlkem768 check");
    if (kcore_lms_verify(lms, 56, pt, 4, sig, 1292) != -1) return fail("lms verify");
    printf("FIPSCHECK closed ok: %s\n", info);
    return 0;
}

static int fork_check(void) {
    static uint8_t seed[64] = {1}, coins[32], pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK];
    static uint8_t ct[KCORE_MLKEM1024_CT], child_ct[KCORE_MLKEM1024_CT], ss[32];
    int fd[2], status = 0;
    if (kcore_fips_mode() != 1) return fail("mode (fork needs the shipped build, mode 1)");
    if (kcore_mlkem1024_keypair(seed, pk, sk) != 0) return fail("keypair");
    if (kcore_mlkem1024_encaps(pk, coins, ct, ss) != 0) return fail("encaps before fork");
    if (pipe(fd) != 0) return fail("pipe");
    pid_t pid = fork();
    if (pid < 0) return fail("fork");
    if (pid == 0) {
        int rc = kcore_mlkem1024_encaps(pk, coins, child_ct, ss) == 0 &&
                 write(fd[1], child_ct, sizeof child_ct) == (ssize_t)sizeof child_ct;
        _exit(rc ? 0 : 1);
    }
    close(fd[1]);
    if (kcore_mlkem1024_encaps(pk, coins, ct, ss) != 0) return fail("encaps in parent");
    size_t got = 0;
    while (got < sizeof child_ct) {
        ssize_t n = read(fd[0], child_ct + got, sizeof child_ct - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd[0]);
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || got != sizeof child_ct) {
        return fail("child");
    }
    if (memcmp(ct, child_ct, sizeof ct) == 0) return fail("parent and child ciphertexts are equal");
    printf("FIPSCHECK fork ok\n");
    return 0;
}

struct worker {
    int id, mode, failed;
};

static void *sign_loop(void *arg) {
    struct worker *w = arg;
    uint8_t seed[32] = {0}, rnd[32] = {0}, pk[KCORE_MLDSA87_PK], sig[KCORE_MLDSA87_SIG];
    uint8_t *sk = malloc(KCORE_MLDSA87_SK);
    uint8_t msg[4] = {'m', 's', 'g', (uint8_t)w->id};
    int hedged = w->id % 2 == 1;
    int want = w->mode == 2 && hedged ? 0 : 1;
    seed[0] = (uint8_t)w->id;
    if (hedged) rnd[0] = 1;
    if (sk == NULL || kcore_mldsa87_keypair(seed, pk, sk) != 0) w->failed = 1;
    for (int i = 0; i < 200 && !w->failed; i++) {
        if (kcore_mldsa87_sign(sk, msg, sizeof msg, NULL, 0, rnd, sig) != 0 || kcore_last_indicator() != want) w->failed = 1;
        if (kcore_mldsa87_verify(pk, msg, sizeof msg, NULL, 0, sig) != 0 || kcore_last_indicator() != 1) w->failed = 1;
    }
    free(sk);
    return NULL;
}

static int threads(void) {
    enum { N = 8 };
    pthread_t t[N];
    pthread_attr_t attr;
    struct worker w[N];
    int mode = kcore_fips_mode();
    if (mode != 1 && mode != 2) return fail("mode");
    /* The ML-DSA calls need about 110 KiB of stack (include/kcore.h). */
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, 1u << 20) != 0) return fail("attr");
    for (int i = 0; i < N; i++) {
        w[i] = (struct worker){i, mode, 0};
        if (pthread_create(&t[i], &attr, sign_loop, &w[i]) != 0) return fail("create");
    }
    int bad = 0;
    for (int i = 0; i < N; i++) {
        pthread_join(t[i], NULL);
        bad |= w[i].failed;
    }
    pthread_attr_destroy(&attr);
    if (bad) return fail("a thread saw a wrong result or indicator");
    printf("FIPSCHECK threads ok mode %d\n", mode);
    return 0;
}

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

enum { RUNS = 51 };

static double median(double *t) {
    qsort(t, RUNS, sizeof t[0], cmp_double);
    return t[RUNS / 2];
}

static int bench(void) {
    static char key[64 * 128 + 1], work[64 * 128];
    static uint8_t seed[64], dseed[32], rnd[32], coins[32], pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK];
    static uint8_t ct[KCORE_MLKEM1024_CT], ss[32], dpk[KCORE_MLDSA87_PK], dsk[KCORE_MLDSA87_SK], sig[KCORE_MLDSA87_SIG];
    int counts[64];
    double t[RUNS], chains, decaps, sign, verify;
    static const uint8_t msg[] = "KnishIO kcore bench";
    for (int i = 0; i < 64; i++) counts[i] = 16;
    memset(key, 'a', sizeof key - 1);
    if (kcore_mlkem1024_keypair(seed, pk, sk) != 0 || kcore_mlkem1024_encaps(pk, coins, ct, ss) != 0) return fail("mlkem");
    if (kcore_mldsa87_keypair(dseed, dpk, dsk) != 0) return fail("mldsa");
    for (int r = 0; r < RUNS; r++) {
        memcpy(work, key, sizeof work);
        double a = now_us();
        if (kcore_chains_hex(work, counts, 64, 4) != 0) return fail("chains");
        t[r] = now_us() - a;
    }
    chains = median(t);
    for (int r = 0; r < RUNS; r++) {
        double a = now_us();
        if (kcore_mlkem1024_decaps(ct, sk, ss) != 0) return fail("decaps");
        t[r] = now_us() - a;
    }
    decaps = median(t);
    for (int r = 0; r < RUNS; r++) {
        double a = now_us();
        if (kcore_mldsa87_sign(dsk, msg, sizeof msg - 1, NULL, 0, rnd, sig) != 0) return fail("sign");
        t[r] = now_us() - a;
    }
    sign = median(t);
    for (int r = 0; r < RUNS; r++) {
        double a = now_us();
        if (kcore_mldsa87_verify(dpk, msg, sizeof msg - 1, NULL, 0, sig) != 0) return fail("verify");
        t[r] = now_us() - a;
    }
    verify = median(t);
    printf("FIPSCHECK bench ok mode %d chains1024 %.0f us decaps1024 %.0f us mldsa87-sign %.0f us mldsa87-verify %.0f us\n",
           kcore_fips_mode(), chains, decaps, sign, verify);
    return 0;
}

int main(int argc, char **argv) {
    char info[KCORE_MODULE_INFO_MAX];
    if (argc != 2) {
        fprintf(stderr, "usage: kcore_fips_check <closed|fork|threads|bench|info>\n");
        return 2;
    }
    g_cmd = argv[1];
    if (strcmp(g_cmd, "closed") == 0) return closed();
    if (strcmp(g_cmd, "fork") == 0) return fork_check();
    if (strcmp(g_cmd, "threads") == 0) return threads();
    if (strcmp(g_cmd, "bench") == 0) return bench();
    if (strcmp(g_cmd, "info") == 0) {
        if (kcore_module_info(info, sizeof info) != 0) return fail("module_info");
        printf("FIPSCHECK info ok mode %d module %s\n", kcore_fips_mode(), info);
        return 0;
    }
    fprintf(stderr, "kcore_fips_check: unknown command '%s'\n", g_cmd);
    return 2;
}
