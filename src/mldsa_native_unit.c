/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * KnishIO compilation unit for mldsa-native (FIPS 204), ML-DSA-87 only.
 * A single-level build: the API symbols are kcmld_keypair_internal, kcmld_signature_internal and
 * kcmld_verify (see src/kcore.c). Defining MLD_CONFIG_MULTILEVEL_BUILD would rename them to
 * kcmld87_*.
 */

/* kcore-private namespace, distinct from kcmlk (mlkem-native) and from the `mldsa87` prefix the
 * KnishIO C and C++ SDKs use for their own vendored build, so the symbols of the static
 * libkcore.a cannot collide with either. */
#ifndef MLD_CONFIG_NAMESPACE_PREFIX
#define MLD_CONFIG_NAMESPACE_PREFIX kcmld
#endif

/* kcore takes all randomness from the caller (the seed and rnd arguments), so mldsa-native needs
 * no randombytes() and exports only the deterministic internal API plus verification. */
#ifndef MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#endif

#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#endif

#include "../external/mldsa-native/mldsa/mldsa_native.c"
