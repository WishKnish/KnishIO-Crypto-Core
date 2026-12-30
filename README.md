<div style="text-align:center">
  <img src="https://raw.githubusercontent.com/WishKnish/KnishIO-Technical-Whitepaper/master/KnishIO-Logo.png" alt="Knish.IO: Post-Blockchain Platform" />
</div>
<div style="text-align:center">info@wishknish.com | https://wishknish.com</div>

# Knish.IO Crypto Core (kcore)

kcore is one small C library that implements the KnishIO hot cryptographic paths for every SDK
through FFI: SHAKE256, WOTS+ chain walking, the WOTS+ address, ML-KEM-1024 and ML-KEM-768 (FIPS 203) on
[mlkem-native](https://github.com/pq-code-package/mlkem-native) v1.2.0, and ML-DSA-87 (FIPS 204) on
[mldsa-native](https://github.com/pq-code-package/mldsa-native) v2.1.0, vendored as the submodules
`external/mlkem-native` and `external/mldsa-native`. Since 0.5.0 it also generates random bytes
(the operating system's generator), seals and opens messages to an ML-KEM public key, and provides
AES-256-GCM: from OpenSSL 3.5 libcrypto (linked in statically with its symbols hidden) on native
targets, and from a vendored BearSSL subset (`external/bearssl`, pinned in `external/bearssl/PIN`)
in the WebAssembly build. `docs/API-SPEC.md` is the contract of the 0.5.0 calls. `docs/QUICKSTART.md`
shows the same program in C, C++, JavaScript, Python, PHP, Rust and Java (each language has its own
binding package); `docs/MIGRATION.md` maps RSA and elliptic-curve operations to their replacements;
`docs/SECURITY-NOTES.md` lists the limits and what the library does not provide.

## API

`include/kcore.h`. Every function except `kcore_abi_version`, `kcore_fips_mode` and
`kcore_last_indicator` returns `0` on success and `-1` on invalid arguments; on `-1` no output buffer
is touched.

| Function | Contract |
|---|---|
| `int kcore_abi_version(void)` | Returns `KCORE_ABI_VERSION` (1). Bindings refuse a library whose value differs from the one they were written for. |
| `kcore_shake256(in, inlen, out, outlen)` | SHAKE256(`in`) → `outlen` bytes, `outlen` 1..1048576. `in` may be `NULL` when `inlen` is 0. |
| `kcore_chains_hex(chunks, counts, n, ways)` | Advances `n` (1..64) WOTS+ chains in place. `chunks` holds `n`×128 hex characters (no NUL); chunk *i* becomes hex(SHAKE256(chunk, 64 bytes)) applied `counts[i]` (0..64) times. `ways` is 1 (scalar) or 4 (four-lane Keccak). |
| `kcore_wots_address(key_hex2048, address_hex64)` | WOTS+ address of a 2048-hex key: 64 hex characters, no NUL. |
| `kcore_wots_address_v2(key_hex8192, address_hex64)` | WOTS+ address of an 8192-hex (64-chain) key: 64 hex characters, no NUL. Since 0.2.0. |
| `kcore_mlkem1024_keypair(seed[64], pk[1568], sk[3168])` | Deterministic ML-KEM-1024 key generation. |
| `kcore_mlkem1024_encaps(pk, coins[32], ct[1568], ss[32])` | Deterministic encapsulation. |
| `kcore_mlkem1024_decaps(ct, sk, ss[32])` | Decapsulation (implicit rejection per FIPS 203). |
| `kcore_mlkem768_keypair(seed[64], pk[1184], sk[2400])` | Deterministic ML-KEM-768 key generation (the opt-in step-back set). |
| `kcore_mlkem768_encaps(pk, coins[32], ct[1088], ss[32])` | Deterministic encapsulation. |
| `kcore_mlkem768_decaps(ct, sk, ss[32])` | Decapsulation (implicit rejection per FIPS 203). |
| `kcore_mldsa87_keypair(seed[32], pk[2592], sk[4896])` | Deterministic ML-DSA-87 key generation from the 32-byte seed ξ. Since 0.3.0. |
| `kcore_mldsa87_sign(sk, msg, msglen, ctx, ctxlen, rnd[32], sig[4627])` | Pure ML-DSA-87 signing with context `ctx` (0..255 bytes; `NULL` when `ctxlen` is 0; `msg` may be `NULL` when `msglen` is 0). Since 0.3.0. |
| `kcore_mldsa87_verify(pk, msg, msglen, ctx, ctxlen, sig[4627])` | `0` for a valid signature, `-1` for an invalid one or invalid arguments. Since 0.3.0. |
| `int kcore_fips_mode(void)` | `0` in this build: kcore's own mlkem-native and mldsa-native code performs the cryptography. Since 0.4.0. |
| `int kcore_last_indicator(void)` | The approved-service indicator of the calling thread's last call; `-1` (none) in this build. Since 0.4.0. |
| `kcore_module_info(out, cap)` | Writes a NUL-terminated description of the library that performs the cryptography. In this build it starts with `kcore native:` (assembly), `kcore portable:` (portable C) or `kcore wasm:` (WebAssembly); releases before 0.6.0 say `kcore native:` for all three. `KCORE_MODULE_INFO_MAX` (256) bytes always suffice. Since 0.4.0. |
| `kcore_random(out, len)` | `len` (1..`KCORE_RANDOM_MAX`, 1 MiB) bytes from the operating system's generator: `getrandom` (Linux, Android), `getentropy` (macOS, WebAssembly), `ProcessPrng` (Windows). Never a weaker fallback. Since 0.5.0. |
| `kcore_aes256gcm_seal(key[32], aad, aadlen, pt, ptlen, out)` | AES-256-GCM with a 96-bit IV generated inside kcore: writes IV ‖ ciphertext ‖ tag (`ptlen` + 28 bytes). One key may seal at most 2^32 messages (SP 800-38D §8.3); kcore keeps no count. Since 0.5.0. |
| `kcore_aes256gcm_open(key[32], aad, aadlen, in, inlen, pt)` | Opens IV ‖ ciphertext ‖ tag into `inlen` − 28 bytes; the tag is checked before any plaintext reaches `pt`. May allocate `inlen` bytes of scratch. Since 0.5.0. |
| `kcore_mlkem1024_generate(pk, sk)`, `kcore_mlkem768_generate(pk, sk)`, `kcore_mldsa87_generate(pk, sk)` | Key pairs from fresh randomness; the seed never leaves kcore. Since 0.5.0. |
| `kcore_mlkem1024_seal(pk, aad, aadlen, pt, ptlen, out)`, `kcore_mlkem768_seal(…)` | Sealed message: KEM ciphertext ‖ IV ‖ AES-256-GCM ciphertext ‖ tag, the shared secret as the AES key, `aad` authenticated; `ptlen` + 1596 (1024) or + 1116 (768) bytes. With empty `aad` the bytes equal the KnishIO SDK wallet envelope. Since 0.5.0. |
| `kcore_mlkem1024_open(sk, aad, aadlen, in, inlen, pt)`, `kcore_mlkem768_open(…)` | Opens a sealed message into `inlen` − overhead bytes; `-1` with `pt` untouched when the key, the `aad` or any byte does not match. Since 0.5.0. |
| `kcore_mldsa87_sign_hedged(sk, msg, msglen, ctx, ctxlen, sig[4627])` | Hedged ML-DSA-87 signing with `rnd` drawn inside kcore. Since 0.5.0. |
| `kcore_sha256(in, inlen, out[32])`, `kcore_sha384(in, inlen, out[48])` | SHA-256 / SHA-384. Since 0.6.0. |
| `kcore_hmac_sha384(key, keylen, msg, msglen, out[48])` | HMAC-SHA-384. Since 0.6.0. |
| `kcore_hkdf_sha384(salt, saltlen, ikm, ikmlen, info, infolen, out, outlen)` | RFC 5869 HKDF-SHA-384, `outlen` 1..12240, `infolen` at most 32768; `saltlen` 0 means 48 zero bytes. Since 0.6.0. |
| `kcore_pbkdf2_hmac_sha256(password, passlen, salt, saltlen, iterations, out, outlen)` | RFC 2898 / SP 800-132 PBKDF2-HMAC-SHA-256, `iterations` 1..10000000, `outlen` 1..1024 (`libkcore-fips` enforces SP 800-132 floors: iterations ≥ 1000, salt ≥ 16, out ≥ 14). Since 0.6.0. |
| `kcore_p384_generate(pk[97], sk[48])`, `kcore_p384_check_pk(pk[97])`, `kcore_p384_ecdh(sk[48], peer_pk[97], ss[48])` | P-384: uncompressed public keys (0x04 ‖ X ‖ Y), big-endian scalars, full public-key validation (SP 800-56A Rev. 3 §5.6.2.3.3), the shared secret is the x-coordinate. Native and FIPS builds only; `-1` in the WebAssembly and BearSSL builds. Since 0.6.0. |
| `kcore_mlkem1024_check_pk(pk)`, `kcore_mlkem1024_check_sk(sk)`, `kcore_mlkem768_check_pk(pk)`, `kcore_mlkem768_check_sk(sk)` | FIPS 203 §7.2 modulus check and §7.3 hash check: `0` when the key passes. Since 0.6.0. |
| `kcore_lms_verify(pk, pklen, msg, msglen, sig, siglen)` | `0` only for a valid single-tree RFC 8554 LMS signature (SHA-256 and SHA-256/192 sets; no HSS). Since 0.6.0. |

`coins` must be fresh random bytes on every encapsulation (e.g. `os.urandom(32)`); repeating them
against the same public key repeats the ciphertext and the shared secret. `rnd` must be fresh random
bytes for hedged ML-DSA signing, or 32 zero bytes for the FIPS 204 deterministic variant. The ML-DSA
calls use about 73 KiB (keypair), 110 KiB (sign) and 68 KiB (verify) of stack.

`include/kcore.hpp` (since 0.5.0) is a header-only C++17 interface over the same library:
`kcore::mlkem1024::generate/seal/open`, `kcore::mlkem768::…`, `kcore::mldsa87::generate/sign/verify`,
`kcore::aes256gcm::seal/open`, `kcore::random`, `kcore::shake256` and the seeded calls under
`kcore::advanced`, on `std::vector<std::uint8_t>`. Failures throw `kcore::error`
(`errc::bad_argument` for a refused argument, `errc::rejected` when kcore returns -1); `verify`
returns `false` for an invalid signature. `examples/quickstart.c` and `examples/quickstart.cpp` show
both interfaces.

## Build and test

```bash
git submodule update --init
cmake -S . -B build -DKCORE_BUILD_TESTS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure   # selftest, selftest_hooks, loadtest, exports, quick starts, hpp_test (+ selftest_noavx2 on x86_64)
cmake --build build --target lint             # clang-tidy, when found
```

`./run-selftest.sh` runs the same build and tests. The installed package provides
`KnishIO::kcore` / `KnishIO::kcore-static` through `find_package(KnishIOCryptoCore)` and
`knishio-crypto-core.pc`; `packaging/check-release-package.sh <stage> <version>` checks a
relocated install through all three consumer paths.

| CMake option | Default | Meaning |
|---|---|---|
| `KCORE_BUILD_TESTS` | `OFF` | Selftest, the test-hooks selftest (`kcore_selftest_hooks`: fixed seeds, coins and IVs injected into the 0.5.0 calls for known answers; never installed or packaged), loadtest, export check and the vector generator (needs Python 3). |
| `KCORE_PORTABLE` | `OFF` | mlkem-native and mldsa-native as portable C, no assembly. MSVC always builds this way. |
| `KCORE_BUILD_LOADTEST` | `ON` | The dlopen/LoadLibrary loader test. The musl toolchains turn it off (static musl executables cannot `dlopen`). |
| `KCORE_BACKEND` | `native` | `openssl-fips` builds `libkcore-fips` instead: the same ABI with every operation performed by the OpenSSL FIPS Provider (Linux; see `docs/FIPS-BACKEND.md`). |
| `KCORE_AES_BACKEND` | `openssl` | AES-256-GCM implementation of the default build: `openssl` needs `-DKCORE_OPENSSL_ROOT=<prefix>` from `scripts/build-openssl-default.sh <target> <prefix>` (a trimmed static libcrypto 3.5.9 from the tarball pinned in `fips/openssl.pin`); `bearssl` uses `external/bearssl` (forced for WebAssembly, selectable on a host for testing). |

The static `libkcore.a` holds one prelinked object that already contains the libcrypto code kcore
calls, with every symbol except the kcore ABI made local (`scripts/prelink-static.sh`), so static
consumers need no OpenSSL and cannot collide with their own.

## Distribution targets (tier 1)

`scripts/build-dist.sh <target> <version> <outdir>` builds a package
(`knishio-crypto-core-<version>-<target>.tar.gz`, with a `SHAKE256SUMS` manifest) and, where the
target can run tests, a test bundle (`kcore-tests-<version>-<target>.tar.gz`) that
`scripts/run-dist-tests.sh` executes.

| Target | Toolchain | Floor / baseline |
|---|---|---|
| `linux-x64-gnu` | zig 0.16.0 `x86_64-linux-gnu.2.17` | glibc 2.17, baseline x86-64, runtime AVX2 |
| `linux-arm64-gnu` | zig 0.16.0 `aarch64-linux-gnu.2.17` | glibc 2.17, Cortex-A72 |
| `linux-x64-musl` | zig 0.16.0 `x86_64-linux-musl` | musl, baseline x86-64, runtime AVX2 |
| `linux-arm64-musl` | zig 0.16.0 `aarch64-linux-musl` | musl, Cortex-A72 |
| `darwin-universal` | Xcode clang, `arm64;x86_64` | macOS 11.0; arm64 uses the SHA3 Keccak backend, x86_64 runtime AVX2 |
| `windows-x64` | zig 0.16.0 `x86_64-windows-gnu` | baseline x86-64, runtime AVX2; imports KERNEL32 + the UCRT (`api-ms-win-crt-*`, in Windows 10+), and since 0.5.0 ADVAPI32 and USER32 from the linked libcrypto (`no-sock no-winstore`; API-SPEC §9); `ProcessPrng` is loaded at run time from System32's `bcryptprimitives.dll`; `kcore.dll` + `kcore.dll.a` |
| `android-arm64-v8a` | NDK r27d, `android-31`, `-march=armv8-a+crc+crypto` | API 31, 16 KiB page-aligned `LOAD` segments, unversioned `libkcore.so` |
| `wasm32` | wasi-sdk-34, `wasm32-wasip1` reactor | WASI preview 1; exports the forty-one functions plus `malloc`/`free`; imports exactly one function, `wasi_snapshot_preview1.random_get` (the host supplies it, e.g. from `crypto.getRandomValues`); 1 MiB stack |

The NDK and wasi-sdk downloads are pinned by sha256 in `scripts/build-dist.sh`.

## Exports and dispatch

- Shared libraries export exactly the forty-one API functions: `src/kcore.map` (ELF, symbol
  versions `KCORE_1`, `KCORE_1.1` for `kcore_wots_address_v2`, `KCORE_1.2` for the ML-DSA functions,
  `KCORE_1.3` for the introspection functions, `KCORE_1.4` for the 0.5.0 functions and `KCORE_1.5`
  for the 0.6.0 functions),
  `src/kcore.exp` (Mach-O), `dllexport` (PE). `scripts/check-exports.sh` requires the export set to
  equal `scripts/exports.txt`.
- Native packages ship `LICENSE-openssl.txt` (Apache-2.0) for the statically linked libcrypto; the
  WebAssembly package ships `LICENSE-bearssl` (MIT).
- mlkem-native is compiled under the kcore-private namespace `kcmlk` (`kcmlk_*`, `kcmlk768_*`,
  `kcmlk1024_*`), not upstream's `mlkem` that the KnishIO C and C++ SDKs use, so `libkcore.a`
  defines no symbol that either SDK's static library defines (with `mlkem` they shared 84).
  mldsa-native is compiled under `kcmld` (`src/mldsa_native_unit.c`), distinct from the `mldsa87`
  prefix of the SDKs' own builds.
- `src/kcore_mlkem_config.h` and `src/kcore_mldsa_config.h` configure the two libraries for every
  target. On x86_64 they enable the AVX2 assembly while the C code stays baseline x86-64;
  the capability functions run it only when CPUID reports AVX2 **and** the OS saves the YMM state
  (OSXSAVE + XGETBV). The define lives in the config files, not on the command line, so a universal
  macOS build enables it for the x86_64 slice only. The SHA3 capability keeps upstream's
  compile-time meaning: available whenever `__ARM_FEATURE_SHA3` is compiled in.
- `kcore_selftest_noavx2` (x86_64 only) forces the portable fallback, so both paths are tested on
  AVX2 hardware. The selftest pins ML-KEM output bytes with the fixture's `mlkem1024.keygen` and
  `mlkem768.keygen` vectors (the public keys every KnishIO SDK derives from the same seed), so each
  backend is checked against the other SDKs, not only against itself.
- CI also checks what each package links against (`scripts/check-needed.sh`, one allow-list per
  target; the glibc packages may need `libpthread.so.0` for the libcrypto inside) and, because the
  arm64 CI runners have SHA3 in hardware, that the Linux arm64 and Android archives contain the
  scalar Keccak backend, no SHA3 (`v84a`) code and no instruction a Cortex-A72 lacks outside a
  reviewed list of OpenSSL functions that OpenSSL runs only on CPUs that have the extension
  (`scripts/check-arm64-baseline.sh`). The Windows DLL may import only KERNEL32, the UCRT
  `api-ms-win-crt-*` sets, ADVAPI32 and USER32 (`scripts/check-pe-imports.sh`).

## Background

The design, the bake-off that chose it and the cross-build proof are in
`docs/kcore-ffi-distribution-2026-09-27.md` in the KnishIOClientSDK workspace.

## License

GPL-3.0-or-later; see `LICENSE`. A commercial licence for proprietary products is in preparation
from WishKnish Corp.; see `NOTICE`.
