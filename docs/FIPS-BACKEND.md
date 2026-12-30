# kcore FIPS build (`libkcore-fips`)

`libkcore-fips` is a second build of the kcore C ABI (`include/kcore.h`). Its SHAKE256, ML-KEM-768,
ML-KEM-1024 and ML-DSA-87 operations are performed by the **OpenSSL FIPS Provider 3.5.9, CMVP
certificate #5586**, which is loaded at run time. The default `libkcore` keeps using the vendored
mlkem-native and mldsa-native code and does not change.

This build changes which library performs those algorithms. It does not make kcore, a KnishIO SDK or
any product a validated module. A certificate also covers only the operational environments its
security policy lists (§5).

## 1. What is in the library

| Piece | Where it comes from | Inside the module boundary |
|---|---|---|
| kcore API layer (`src/kcore.c`): argument checks, buffers, hex, wiping, the WOTS+ address | this repository | no |
| Calls into the provider (`src/backend_ossl.c`) | this repository | no |
| libcrypto 3.5.x, linked statically with its symbols hidden | `fips/openssl.pin`, `LIBCRYPTO` | no |
| `fips.so` and `fipsmodule.cnf` | built and installed **on the host** from `fips/openssl.pin`, `MODULE` | yes (security policy §2.1) |

Neither mlkem-native nor mldsa-native is compiled into `libkcore-fips`, so the library has no
cryptography of its own to fall back to. At run time the provider must report the name `OpenSSL
FIPS Provider`, version and build equal to `OPENSSL_MODULE_VERSION` in `fips/openssl.pin` (compiled
in), status 1, and `security-checks`, `drbg-no-trunc-md` and `tls1-prf-ems-check` = 1 (the provider
does not expose `conditional-errors`; `scripts/build-openssl-fips.sh` and the `fips_build` test check
it in `fipsmodule.cnf`). Otherwise `kcore_fips_mode()` returns -1 and every operation returns -1,
and `kcore_module_info()` says which check failed.

## 2. Provisioning a host (Linux)

The security policy (§11.1) requires the module to be built and installed on each platform where it
is used. On the host, from a kcore source tree:

```bash
bash scripts/build-openssl-fips.sh /opt/knishio-openssl-fips          # module + static libcrypto
```

The script checks the pinned tarball's sha256. It then builds the module with
`./Configure enable-fips`, `make` and `make install_sw install_fips`, runs `openssl version -v` and
`openssl fipsinstall -pedantic`, and requires `INSTALL PASSED` and the four approved-mode settings
(`security-checks`, `conditional-errors`, `drbg-no-trunc-md`, `tls1-prf-ems-check` = 1, policy §2.4).
It writes `module/ssl/kcore-fips.cnf`, which loads only the `fips` provider, and `PROVENANCE.txt`.
`<prefix>/module` is an installation directory only and adds no build option.

## 3. Building and loading

```bash
cmake -S . -B build-fips -DKCORE_BACKEND=openssl-fips \
  -DKCORE_OPENSSL_ROOT=/opt/knishio-openssl-fips/libcrypto -DKCORE_BUILD_TESTS=ON
cmake --build build-fips && ctest --test-dir build-fips --output-on-failure
cmake --install build-fips --prefix <dir>   # libkcore-fips.so.1, kcore.h, kcore.hpp, knishio-crypto-core-fips.pc,
                                            # find_package(KnishIOCryptoCoreFips) -> KnishIO::kcore-fips
```

At run time the library reads `KCORE_FIPS_CONF` (the `kcore-fips.cnf` above) and
`KCORE_FIPS_MODULE_DIR` (the directory holding `fips.so`) from the environment. If they are not set,
it uses the paths compiled in from the CMake cache variables of the same names, which default to
`/opt/knishio-openssl-fips/module/...`. FFI bindings load `libkcore-fips.so.1` wherever they load
`libkcore` today. The library needs only the C library at run time.

The provider runs in a private library context of the statically linked libcrypto. A process that
already carries another OpenSSL, such as Python's `ssl` module or Node, therefore does not change
which code runs. The `fips_isolation_python` and `fips_isolation_host` tests check this.

## 4. Behaviour that differs from the default build

| Call | Default build | `libkcore-fips` |
|---|---|---|
| `kcore_mlkem*_encaps` | ciphertext and shared secret follow from `coins` | `coins` is ignored; the module's DRBG supplies the randomness |
| `kcore_mldsa87_sign` | `rnd` is used as given | 32 zero bytes select the FIPS 204 deterministic variant; any other `rnd` is ignored and the signature is hedged with the module's DRBG |
| `kcore_chains_hex` | `ways` = 4 uses four-lane Keccak | one provider digest per step; `ways` is ignored |
| `kcore_fips_mode()` | 0 | 1 (-1 if the provider did not load) |
| `kcore_last_indicator()` | -1 | AND of the module's `fips-indicator` over the calling thread's last call |
| `kcore_module_info()` | the build (`native`, `portable` or `wasm`), mlkem-native / mldsa-native versions and the AES-256-GCM library | provider name, version, build and module directory |
| `kcore_random` | the operating system's generator | `RAND_bytes_ex` on the module's library context; the indicator is read from its public DRBG |
| `kcore_aes256gcm_seal`, `kcore_mlkem*_seal` | IV from `kcore_random`; AES-256-GCM from libcrypto's default provider (native) or BearSSL (WebAssembly) | the module generates the IV (`EVP_EncryptInit_ex2` with no IV), which it reports as approved; the ML-KEM part encapsulates without caller coins |
| `kcore_aes256gcm_open`, `kcore_mlkem*_open` | as above, tag checked before plaintext is released | the module's AES-256-GCM, decrypted into a scratch buffer that reaches `pt` only after `EVP_DecryptFinal_ex` succeeded |
| `kcore_*_generate` | seed from `kcore_random` | `EVP_PKEY_keygen` with no seed: the module generates the key pair |
| `kcore_mldsa87_sign_hedged` | `rnd` from `kcore_random` | hedged signing with the module's DRBG |
| `kcore_sha256`, `kcore_sha384` | OpenSSL default provider (native) or BearSSL (WASM) | module `EVP_MD` (`SHA2-256`, `SHA2-384`), indicator 1 |
| `kcore_hmac_sha384`, `kcore_hkdf_sha384` | OpenSSL default provider (native) or BearSSL (WASM) | module `EVP_MAC`/`EVP_KDF` (keys ≥ 14 bytes; shorter keys refused with `-1`), indicator 1 |
| `kcore_pbkdf2_hmac_sha256` | OpenSSL default provider (native) or BearSSL (WASM) | module `EVP_KDF` `PBKDF2` over `SHA2-256` (SP 800-132 floors: iterations ≥ 1000, salt ≥ 16 bytes, outlen ≥ 14 bytes), indicator 1 |
| `kcore_p384_generate`, `kcore_p384_ecdh` | OpenSSL default provider (native); `-1` in BearSSL/WASM | module `EVP_PKEY` and module DRBG, indicator 1 |
| `kcore_p384_check_pk`, `kcore_mlkem*_check_*` | OpenSSL / mlkem-native validation | module key validation; indicator `-1` (no operation indicator) |
| `kcore_lms_verify` | `src/lms_verify.c` over `kb_sha256` | same; indicator `0` on valid signature (tree logic runs outside the module, which performs only SHA-256) |

Key generation from seeds, decapsulation, deterministic signing, verification, SHAKE256, SHA-2,
HMAC/HKDF-SHA-384 (keys ≥ 14 bytes), PBKDF2-HMAC-SHA-256 (within SP 800-132 floors), LMS
verification and the WOTS+ address are byte-identical to the default build. The selftest reads all
5,512 cases (plus the 0.6.0 contract checks) and skips
the 65 that pin an output of caller-supplied randomness: 50 ACVP encapsulations and 15 hedged ACVP
signatures. For those calls it runs property checks instead. A `-DKCORE_FIPS_TEST_HOOKS=ON` build (`libkcore-fips-testhooks`,
`kcore_fips_mode()` = 2, never installed) passes coins and `rnd` to the module through the
`ikme` and `test-entropy` parameters. That build runs every case byte for byte, and the module
reports those calls as not approved (indicator 0). In the shipped build, `kcore_last_indicator()`
read 1 after `kcore_random`, `kcore_aes256gcm_seal` and `_open` (also after a refused tag),
`kcore_mlkem768/1024_generate`, `_seal` and `_open`, `kcore_mldsa87_generate`, `_sign_hedged` and
`_verify`, `kcore_sha256`, `kcore_sha384`, `kcore_hmac_sha384`, `kcore_hkdf_sha384`,
`kcore_p384_generate`, and `kcore_p384_ecdh` (measured December 2026 in Linux arm64 containers,
which are not tested environments of the certificate).

## 5. Wording and limits

Accurate wording, on a host that matches a tested environment of the certificate:

> SHAKE-256, ML-KEM-768/1024 and ML-DSA-87 are performed by OpenSSL FIPS Provider 3.5.9, CMVP
> certificate #5586, on Ubuntu 24.04 (AMD EPYC 4124P).

Limits that stay whichever library performs the algorithms:

- **Tested environments.** For Ubuntu 24.04, #5586 lists 24.04.2 only on an AMD EPYC Raphael 4124P
  (bare metal); its other tested environments are other operating systems. Other hosts, CI runners
  included, give test evidence, not the certificate's coverage.
- **WOTS+ is not an approved signature scheme.** The module performs its SHAKE256 calls only.
- **Keys from derived seeds** (wallet keys) and standalone SHAKE256 use (IG C.C) are questions for a
  testing laboratory.
- **Entropy.** The module relies on an SP 800-90B entropy source outside its boundary, supplied by
  the calling application (here the libcrypto inside `libkcore-fips`, seeded from the operating
  system), and the certificate carries the caveat "No assurance of the minimum strength of generated
  SSPs" (policy §2.8). Since encapsulation coins and signing randomness now come from the module's
  DRBG, that caveat applies to them.
- **Other crypto in the SDKs** (AES-GCM, random numbers, their own SHAKE256 and ML-KEM fallbacks) is
  not routed through kcore by this build.
- **Cost** on the build host is printed by `kcore_fips_check bench`. ML-DSA signing imports the
  4,896-byte key on every call.
