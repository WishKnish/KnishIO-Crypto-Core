/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * mldsa-native configuration for kcore, used on every target as
 * -DMLD_CONFIG_FILE="kcore_mldsa_config.h": the upstream defaults plus the same two rules as
 * kcore_mlkem_config.h:
 *
 * 1. Runtime AVX2 dispatch on x86_64. MLD_SYS_X86_64_AVX2 is defined HERE (not on the command line,
 *    which cannot be limited to the x86_64 slice of a universal macOS build); the C code is still
 *    compiled without -mavx2, and the AVX2 assembly runs only when kcore_x86_avx2_usable() (CPUID +
 *    OSXSAVE/XGETBV) says so. The AVX-512 backend is never compiled in.
 * 2. AArch64: NEON is part of the baseline, and SHA3 keeps the upstream compile-time semantics (1
 *    whenever __ARM_FEATURE_SHA3 is compiled in, i.e. Apple arm64), so Linux arm64 and Android
 *    builds contain no v84a code.
 *
 * sys.h is included by its path relative to this file: the kcore targets also carry mlkem-native's
 * include directories, whose src/sys.h would otherwise be found first.
 */
#include "mldsa_native_config.h"

#if (defined(__x86_64__) || defined(_M_X64)) && !defined(KCORE_PORTABLE) && !(defined(_MSC_VER) && !defined(__clang__))
#define MLD_SYS_X86_64_AVX2
#endif

#define MLD_CONFIG_CUSTOM_CAPABILITY_FUNC

#if !defined(__ASSEMBLER__) && !defined(KCORE_MLD_CAP_DEFINED)
#define KCORE_MLD_CAP_DEFINED
#include <stdint.h>
#include "../external/mldsa-native/mldsa/src/sys.h"
#include "kcore_cpu_x86.h"

static MLD_INLINE int mld_sys_check_capability(mld_sys_cap cap)
{
    if (cap == MLD_SYS_CAP_X86_64_AVX2) {
#if defined(KCORE_FORCE_NO_AVX2)
        return 0; /* proof build: always take the portable fallback */
#else
        return kcore_x86_avx2_usable();
#endif
    }
    if (cap == MLD_SYS_CAP_AARCH64_NEON) {
#if defined(MLD_SYS_AARCH64_NEON)
        return 1;
#else
        return 0;
#endif
    }
    if (cap == MLD_SYS_CAP_AARCH64_SHA3) {
#if defined(__ARM_FEATURE_SHA3)
        return 1;
#else
        return 0;
#endif
    }
    return 0;
}
#endif
