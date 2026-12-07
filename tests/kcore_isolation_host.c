/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore_isolation_host <libkcore-fips.so>: a stand-in for Node, which carries its own OpenSSL and
 * exports its symbols. Built with a different libcrypto linked in statically and exported
 * (--export-dynamic), it dlopens libkcore-fips and requires that the library still runs on its own
 * libcrypto and the FIPS provider: kcore_fips_mode() is 1 or 2, the module description names the
 * OpenSSL FIPS Provider, and SHAKE256("") matches the canonical vector.
 * Prints "ISOLATION ok host <host OpenSSL> module <description>" or "ISOLATION FAIL <step>".
 */
#include <dlfcn.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int (*mode_fn)(void);
typedef int (*info_fn)(char *, size_t);
typedef int (*shake_fn)(const uint8_t *, size_t, uint8_t *, size_t);

int main(int argc, char **argv) {
    static const uint8_t want[4] = {0x46, 0xb9, 0xdd, 0x2b};
    char info[256];
    uint8_t out[32];
    if (argc != 2) {
        fprintf(stderr, "usage: kcore_isolation_host <libkcore-fips.so>\n");
        return 2;
    }
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) {
        printf("ISOLATION FAIL dlopen: %s\n", dlerror());
        return 1;
    }
    mode_fn mode = (mode_fn)dlsym(h, "kcore_fips_mode");
    info_fn module = (info_fn)dlsym(h, "kcore_module_info");
    shake_fn shake = (shake_fn)dlsym(h, "kcore_shake256");
    if (mode == NULL || module == NULL || shake == NULL) {
        printf("ISOLATION FAIL symbols\n");
        return 1;
    }
    int m = mode();
    if (m != 1 && m != 2) {
        printf("ISOLATION FAIL mode %d\n", m);
        return 1;
    }
    if (module(info, sizeof info) != 0 || strstr(info, "OpenSSL FIPS Provider") == NULL) {
        printf("ISOLATION FAIL module_info\n");
        return 1;
    }
    if (shake(NULL, 0, out, sizeof out) != 0 || memcmp(out, want, sizeof want) != 0) {
        printf("ISOLATION FAIL shake256\n");
        return 1;
    }
    printf("ISOLATION ok host %s module %s\n", OpenSSL_version(OPENSSL_VERSION), info);
    return 0;
}
