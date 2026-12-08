/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * kb_random for the default build: the operating system's generator, never a weaker fallback
 * (docs/API-SPEC.md section 6). No state is kept, so it is fork-safe by construction.
 *
 *   Linux, Android   the getrandom system call (raw syscall: glibc 2.17 has no wrapper), looping on
 *                    short reads and EINTR; /dev/urandom only when the kernel lacks the call (ENOSYS).
 *   macOS            getentropy, 256 bytes per call.
 *   Windows          ProcessPrng from bcryptprimitives.dll (Windows 10+), loaded once from System32
 *                    only (LOAD_LIBRARY_SEARCH_SYSTEM32), so search-order planting cannot replace it.
 *   WebAssembly      getentropy, i.e. the single WASI import random_get.
 */
#if defined(__linux__) || defined(__ANDROID__)
#define _GNU_SOURCE /* syscall */
#endif

#include "kcore_backend.h"

#if defined(_WIN32)

typedef BOOL(WINAPI *kcore_processprng_fn)(PBYTE data, SIZE_T len);

static INIT_ONCE g_prng_once = INIT_ONCE_STATIC_INIT;
static kcore_processprng_fn g_prng;

static BOOL CALLBACK resolve_prng(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    HMODULE m = LoadLibraryExW(L"bcryptprimitives.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (m != NULL) {
        /* The double cast avoids the function-pointer conversion warning; GetProcAddress's FARPROC
         * is the documented way to obtain the export. */
        g_prng = (kcore_processprng_fn)(void (*)(void))GetProcAddress(m, "ProcessPrng");
    }
    return TRUE; /* g_prng stays NULL on failure: every call then returns -1 */
}

int kb_random(uint8_t *out, size_t len) {
    if (!InitOnceExecuteOnce(&g_prng_once, resolve_prng, NULL, NULL) || g_prng == NULL) return -1;
    /* ProcessPrng always returns TRUE (documented); checked anyway. */
    return g_prng(out, len) ? 0 : -1;
}

#elif defined(__linux__) || defined(__ANDROID__)

#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int urandom(uint8_t *out, size_t len) {
    int fd;
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    while (len > 0) {
        ssize_t n = read(fd, out, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            (void)close(fd);
            return -1;
        }
        out += n;
        len -= (size_t)n;
    }
    (void)close(fd);
    return 0;
}

int kb_random(uint8_t *out, size_t len) {
    while (len > 0) {
        long n = syscall(SYS_getrandom, out, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOSYS) return urandom(out, len);
            return -1;
        }
        if (n == 0) return -1;
        out += n;
        len -= (size_t)n;
    }
    return 0;
}

#elif defined(__APPLE__) || defined(__wasi__)

#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

int kb_random(uint8_t *out, size_t len) {
    while (len > 0) {
        size_t n = len < 256 ? len : 256;
        if (getentropy(out, n) != 0) return -1;
        out += n;
        len -= n;
    }
    return 0;
}

#else
#error "kcore_random.c: no operating-system generator for this target"
#endif
