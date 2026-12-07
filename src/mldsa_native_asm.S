/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * KnishIO assembly unit for mldsa-native (FIPS 204), the companion of mldsa_native_unit.c: same
 * namespace, same parameter set. Compiled only when CMake selects the native backend
 * (KCORE_NATIVE), which also defines MLD_CONFIG_USE_NATIVE_BACKEND_ARITH and
 * MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202.
 */
#ifndef MLD_CONFIG_NAMESPACE_PREFIX
#define MLD_CONFIG_NAMESPACE_PREFIX kcmld
#endif
#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#endif
#include "../external/mldsa-native/mldsa/mldsa_native_asm.S"
