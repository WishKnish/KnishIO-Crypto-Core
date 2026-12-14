/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore_bench: Operator latency, throughput, and wire-overhead benchmark for Knish.IO Crypto Core.
 *
 * Directly supports Aspen PQC Accelerated Migration Plan §4.2, §4.4, and §5.2 capacity and
 * performance validation before limited production waves.
 *
 * Usage:
 *   kcore_bench [--iters N] [--json]
 */
#include <kcore.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_PAYLOAD_LEN 1024u
#define BENCH_MAX_ITERS 50000

static double now_us(void) {
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) {
        return 0.0;
    }
    return ((double)ts.tv_sec * 1e6) + ((double)ts.tv_nsec / 1e3);
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct {
    const char *name;
    size_t wire_overhead_bytes;
    int iterations;
    double mean_us;
    double p50_us;
    double p95_us;
    double p99_us;
    double ops_per_sec;
    int available;
} bench_result;

static bench_result summarize(const char *name, size_t overhead, double *samples, int n, int avail) {
    bench_result r;
    memset(&r, 0, sizeof(r));
    r.name = name;
    r.wire_overhead_bytes = overhead;
    r.iterations = n;
    r.available = avail;
    if (!avail || n <= 0) {
        return r;
    }
    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += samples[i];
    }
    qsort(samples, (size_t)n, sizeof(double), cmp_double);
    r.mean_us = sum / (double)n;
    r.p50_us = samples[n / 2];
    int idx95 = (int)((double)(n - 1) * 0.95);
    int idx99 = (int)((double)(n - 1) * 0.99);
    r.p95_us = samples[idx95];
    r.p99_us = samples[idx99];
    r.ops_per_sec = r.mean_us > 0.0 ? (1e6 / r.mean_us) : 0.0;
    return r;
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (; *s != '\0'; ++s) {
        if (*s == '"' || *s == '\\') {
            putchar('\\');
        }
        putchar(*s);
    }
    putchar('"');
}

int main(int argc, char **argv) {
    int iters = 200;
    int json_mode = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) {
            json_mode = 1;
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = (int)strtol(argv[++i], NULL, 10);
            if (iters < 5) {
                iters = 5;
            }
            if (iters > BENCH_MAX_ITERS) {
                iters = BENCH_MAX_ITERS;
            }
        }
    }

    double *samples = (double *)malloc((size_t)iters * sizeof(double));
    if (samples == NULL) {
        return 1;
    }

    static uint8_t payload[BENCH_PAYLOAD_LEN];
    static uint8_t aad[32];
    static uint8_t aes_key[KCORE_AES256_KEY];
    static uint8_t aes_ct[BENCH_PAYLOAD_LEN + KCORE_GCM_IV + KCORE_GCM_TAG];
    static uint8_t aes_pt[BENCH_PAYLOAD_LEN];
    static uint8_t kem1024_pk[KCORE_MLKEM1024_PK], kem1024_sk[KCORE_MLKEM1024_SK];
    static uint8_t kem1024_ct[KCORE_MLKEM1024_CT], kem1024_ss[KCORE_MLKEM_SS], kem_coins[KCORE_MLKEM_COINS];
    static uint8_t kem1024_sealed[BENCH_PAYLOAD_LEN + KCORE_MLKEM1024_SEAL_OVERHEAD];
    static uint8_t kem768_pk[KCORE_MLKEM768_PK], kem768_sk[KCORE_MLKEM768_SK];
    static uint8_t kem768_sealed[BENCH_PAYLOAD_LEN + KCORE_MLKEM768_SEAL_OVERHEAD];
    static uint8_t dsa_pk[KCORE_MLDSA87_PK], dsa_sk[KCORE_MLDSA87_SK], dsa_sig[KCORE_MLDSA87_SIG];
    static uint8_t p384_pk1[KCORE_P384_PK], p384_sk1[KCORE_P384_SK];
    static uint8_t p384_pk2[KCORE_P384_PK], p384_sk2[KCORE_P384_SK], p384_ss[KCORE_P384_SS];
    static uint8_t digest64[64], digest48[48], hkdf_out[32];

    if (kcore_random(payload, sizeof(payload)) != 0 || kcore_random(aad, sizeof(aad)) != 0 ||
        kcore_random(aes_key, sizeof(aes_key)) != 0 || kcore_random(kem_coins, sizeof(kem_coins)) != 0) {
        free(samples);
        return 2;
    }

    bench_result results[16];
    int count = 0;

    /* 1. ML-KEM-1024 keygen / encaps / decaps / seal / open */
    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem1024_generate(kem1024_pk, kem1024_sk) != 0) return 3;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem1024_generate", KCORE_MLKEM1024_PK, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem1024_encaps(kem1024_pk, kem_coins, kem1024_ct, kem1024_ss) != 0) return 4;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem1024_encaps", KCORE_MLKEM1024_CT, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem1024_decaps(kem1024_ct, kem1024_sk, kem1024_ss) != 0) return 5;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem1024_decaps", KCORE_MLKEM1024_CT, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem1024_seal(kem1024_pk, aad, sizeof(aad), payload, sizeof(payload), kem1024_sealed) != 0) return 6;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem1024_seal_1KiB", KCORE_MLKEM1024_SEAL_OVERHEAD, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem1024_open(kem1024_sk, aad, sizeof(aad), kem1024_sealed, sizeof(kem1024_sealed), aes_pt) != 0) return 7;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem1024_open_1KiB", KCORE_MLKEM1024_SEAL_OVERHEAD, samples, iters, 1);

    /* 2. ML-KEM-768 seal / open */
    if (kcore_mlkem768_generate(kem768_pk, kem768_sk) != 0) return 8;
    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem768_seal(kem768_pk, aad, sizeof(aad), payload, sizeof(payload), kem768_sealed) != 0) return 9;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem768_seal_1KiB", KCORE_MLKEM768_SEAL_OVERHEAD, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mlkem768_open(kem768_sk, aad, sizeof(aad), kem768_sealed, sizeof(kem768_sealed), aes_pt) != 0) return 10;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mlkem768_open_1KiB", KCORE_MLKEM768_SEAL_OVERHEAD, samples, iters, 1);

    /* 3. ML-DSA-87 keygen / sign_hedged / verify */
    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mldsa87_generate(dsa_pk, dsa_sk) != 0) return 11;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mldsa87_generate", KCORE_MLDSA87_PK, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mldsa87_sign_hedged(dsa_sk, payload, sizeof(payload), aad, sizeof(aad), dsa_sig) != 0) return 12;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mldsa87_sign_hedged_1KiB", KCORE_MLDSA87_SIG, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_mldsa87_verify(dsa_pk, payload, sizeof(payload), aad, sizeof(aad), dsa_sig) != 0) return 13;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("mldsa87_verify_1KiB", KCORE_MLDSA87_SIG, samples, iters, 1);

    /* 4. AES-256-GCM 1 KiB seal / open */
    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_aes256gcm_seal(aes_key, aad, sizeof(aad), payload, sizeof(payload), aes_ct) != 0) return 14;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("aes256gcm_seal_1KiB", KCORE_GCM_IV + KCORE_GCM_TAG, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_aes256gcm_open(aes_key, aad, sizeof(aad), aes_ct, sizeof(aes_ct), aes_pt) != 0) return 15;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("aes256gcm_open_1KiB", KCORE_GCM_IV + KCORE_GCM_TAG, samples, iters, 1);

    /* 5. CNSA 2.0 hashes & KDF (SHAKE256-512, SHA-384, HKDF-SHA384) */
    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_shake256(payload, sizeof(payload), digest64, sizeof(digest64)) != 0) return 16;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("shake256_512_1KiB", 64u, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_sha384(payload, sizeof(payload), digest48) != 0) return 17;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("sha384_1KiB", KCORE_SHA384_LEN, samples, iters, 1);

    for (int i = 0; i < iters; ++i) {
        double t0 = now_us();
        if (kcore_hkdf_sha384(NULL, 0u, kem1024_ss, sizeof(kem1024_ss), aad, sizeof(aad), hkdf_out, sizeof(hkdf_out)) != 0) return 18;
        samples[i] = now_us() - t0;
    }
    results[count++] = summarize("hkdf_sha384", 32u, samples, iters, 1);

    /* 6. P-384 ECDH (hybrid classical building block; unavailable on BearSSL/WASM builds) */
    if (kcore_p384_generate(p384_pk1, p384_sk1) == 0 && kcore_p384_generate(p384_pk2, p384_sk2) == 0) {
        for (int i = 0; i < iters; ++i) {
            double t0 = now_us();
            if (kcore_p384_ecdh(p384_sk1, p384_pk2, p384_ss) != 0) return 19;
            samples[i] = now_us() - t0;
        }
        results[count++] = summarize("p384_ecdh", KCORE_P384_PK, samples, iters, 1);
    } else {
        results[count++] = summarize("p384_ecdh", KCORE_P384_PK, samples, 0, 0);
    }

    char mod_info[KCORE_MODULE_INFO_MAX];
    if (kcore_module_info(mod_info, sizeof(mod_info)) != 0) {
        snprintf(mod_info, sizeof(mod_info), "unknown");
    }

    if (json_mode) {
        printf("{\n  \"version\": \"%s\",\n  \"abiVersion\": %d,\n  \"fipsMode\": %d,\n  \"moduleInfo\": ",
               KCORE_VERSION_STRING, kcore_abi_version(), kcore_fips_mode());
        print_json_escaped(mod_info);
        printf(",\n  \"iterations\": %d,\n  \"payloadBytes\": %u,\n  \"stackNoticeBytes\": {\"mldsa87Keypair\": 74752, \"mldsa87Sign\": 112640, \"mldsa87Verify\": 69632},\n  \"benchmarks\": [\n",
               iters, (unsigned)BENCH_PAYLOAD_LEN);
        for (int i = 0; i < count; ++i) {
            const bench_result *r = &results[i];
            printf("    {\"operation\": \"%s\", \"available\": %s, \"wireBytes\": %zu, \"meanUs\": %.2f, \"p50Us\": %.2f, \"p95Us\": %.2f, \"p99Us\": %.2f, \"opsPerSec\": %.1f}%s\n",
                   r->name, r->available ? "true" : "false", r->wire_overhead_bytes,
                   r->mean_us, r->p50_us, r->p95_us, r->p99_us, r->ops_per_sec,
                   (i + 1 < count) ? "," : "");
        }
        printf("  ]\n}\n");
    } else {
        printf("Knish.IO Crypto Core %s (ABI %d, FIPS=%d)\n", KCORE_VERSION_STRING, kcore_abi_version(), kcore_fips_mode());
        printf("Module: %s\n", mod_info);
        printf("Iterations: %d | Payload: %u bytes\n\n", iters, (unsigned)BENCH_PAYLOAD_LEN);
        printf("%-26s %8s %9s %9s %9s %11s\n", "Operation", "Wire(B)", "Mean(us)", "p50(us)", "p99(us)", "Ops/sec");
        printf("----------------------------------------------------------------------------\n");
        for (int i = 0; i < count; ++i) {
            const bench_result *r = &results[i];
            if (!r->available) {
                printf("%-26s %8zu %9s %9s %9s %11s\n", r->name, r->wire_overhead_bytes, "N/A", "N/A", "N/A", "N/A");
            } else {
                printf("%-26s %8zu %9.1f %9.1f %9.1f %11.0f\n",
                       r->name, r->wire_overhead_bytes, r->mean_us, r->p50_us, r->p99_us, r->ops_per_sec);
            }
        }
    }

    free(samples);
    return 0;
}
