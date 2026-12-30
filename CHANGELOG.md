# Changelog

All notable changes to KnishIO Crypto Core (kcore) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
kcore has **no package registry**: a release is a git tag (`CMakeLists.txt`
`project(... VERSION ...)` is the version of record) and a GitHub Release carrying the
per-target packages and the source tarball.
Conventions for tags, commits, and these entries: `docs/SDK-RELEASE-CONVENTIONS.md`
in the KnishIOClientSDK monorepo.

## [0.6.0] — Unreleased

### Added

- Thirteen functions (ELF version node `KCORE_1.5`; `KCORE_ABI_VERSION` stays 1; 41 exports in total;
  contract in `docs/API-SPEC.md` section 10):
  - `kcore_sha256`, `kcore_sha384`;
  - `kcore_hmac_sha384`, `kcore_hkdf_sha384` (RFC 5869; an empty salt is 48 zero bytes; `info` up
    to `KCORE_HKDF_SHA384_INFO_MAX` = 32,768 bytes in every build; up to 12,240 output bytes). In
    `libkcore-fips` the module refuses keys shorter than 112 bits (14 bytes), so both return -1
    there;
  - `kcore_pbkdf2_hmac_sha256` (RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA-256 for secret wrapping
    at rest; `iterations` 1..10,000,000, `outlen` 1..1,024; in `libkcore-fips` the module enforces
    SP 800-132 floors: iterations ≥ 1,000, salt ≥ 16 bytes, outlen ≥ 14 bytes, passlen ≥ 1);
  - `kcore_p384_generate`, `kcore_p384_check_pk` (full public-key validation, NIST SP 800-56A
    Rev. 3 section 5.6.2.3.3), `kcore_p384_ecdh` (the shared secret is the 48-byte x-coordinate);
    not available in the WebAssembly and BearSSL builds, where they return -1;
  - `kcore_mlkem1024_check_pk`, `kcore_mlkem1024_check_sk`, `kcore_mlkem768_check_pk`,
    `kcore_mlkem768_check_sk` (the FIPS 203 section 7.2 modulus check and 7.3 hash check);
  - `kcore_lms_verify`: RFC 8554 single-tree LMS verification for the SHA-256 and SHA-256/192
    parameter sets (no HSS, no signing). In `libkcore-fips` a verified signature reports
    indicator 0: the LMS logic runs outside the module, which performs only its SHA-256 calls.
- `include/kcore.hpp`: `kcore::sha256`, `kcore::sha384`, `kcore::hmac_sha384`, `kcore::hkdf_sha384`,
  `kcore::pbkdf2_hmac_sha256`, `kcore::p384::generate/check_public_key/ecdh`, `kcore::lms::verify`, and
  `check_public_key`/`check_secret_key` in `kcore::mlkem1024` and `kcore::mlkem768`.
- `scripts/cbom.py`: updated for all 0.6.0 algorithms and adds `--profile fips` to emit a FIPS
  build CBOM referencing the host-installed OpenSSL FIPS Provider; `cmake/KcoreFips.cmake` now
  installs `include/kcore.hpp` alongside `include/kcore.h` and `packaging/check-fips-package.sh`
  verifies both headers; `publish.yml` attaches the Linux `libkcore-fips` package (never shipping
  `fips.so` or `fipsmodule.cnf`) and its CBOM to GitHub Releases.
- Tests: Project Wycheproof `hmac_sha384_test.json`, `hkdf_sha384_test.json` and
  `ecdh_secp384r1_ecpoint_test.json` (added to `tests/convert_wycheproof.py`); the NIST ACVP
  LMS sigVer sample and RFC 8554 Appendix F test cases 1 and 2, split into single trees, with
  tampered signatures, messages and `q` (`tests/convert_lms_vectors.py`,
  `tests/fixtures/lms-kcore-vectors.json`); SHA-2 and HMAC known answers, P-384 agreement and
  refused points, and the ML-KEM key checks on corrupted keys in the selftest.

### Changed

- The default build's libcrypto (`scripts/build-openssl-default.sh`) keeps elliptic-curve code
  (`no-ec` removed; X25519/X448 and SM2 stay out), so the native packages provide P-384.
  `kcore_p384_generate` draws its key from that libcrypto's default-provider DRBG.
- The WebAssembly package additionally compiles BearSSL's `sha2small`, `sha2big`, `hmac` and four
  codec files (pinned in `external/bearssl/PIN`).
- `tests/gen_vectors.py` takes the LMS fixture as a fourth input.

### Fixed

- `kcore_module_info()` names the build that is running: `kcore native:` for the assembly build,
  `kcore portable:` for the portable C build and `kcore wasm:` for WebAssembly. All three used to say
  `kcore native:`. The rest of the text and `libkcore-fips` are unchanged.

## [0.5.0] — 2026-12-08

### Added

- Eleven functions whose randomness comes from inside kcore (ELF version node `KCORE_1.4`;
  `KCORE_ABI_VERSION` stays 1; 28 exports in total; contract in `docs/API-SPEC.md`):
  `kcore_random`; `kcore_aes256gcm_seal` / `kcore_aes256gcm_open` (AES-256-GCM, 96-bit IV generated
  inside kcore, output IV ‖ ciphertext ‖ tag); `kcore_mlkem1024_generate`,
  `kcore_mlkem768_generate` and `kcore_mldsa87_generate`; `kcore_mlkem1024_seal` / `_open` and
  `kcore_mlkem768_seal` / `_open` (KEM ciphertext ‖ IV ‖ ciphertext ‖ tag, the shared secret as the
  AES-256 key, optional associated data; with empty associated data the bytes equal the KnishIO SDK
  wallet envelope); `kcore_mldsa87_sign_hedged`. `open` releases no plaintext unless the tag
  verified; on -1 the output is untouched.
- Randomness in the default build comes from the operating system only: `getrandom` (Linux,
  Android; `/dev/urandom` only when the kernel lacks the call), `getentropy` (macOS, WebAssembly),
  `ProcessPrng` from System32's `bcryptprimitives.dll` (Windows). There is no weaker fallback.
- AES-256-GCM in the default build: OpenSSL 3.5.9 libcrypto on native targets (a trimmed static
  build from the tarball pinned in `fips/openssl.pin`, `scripts/build-openssl-default.sh`, linked in
  with its symbols hidden, `-DKCORE_AES_BACKEND=openssl`, `-DKCORE_OPENSSL_ROOT=<prefix>`); BearSSL's
  constant-time `aes_ct` and `ghash_ctmul32` in the WebAssembly build (a pinned source subset in
  `external/bearssl`, `external/bearssl/PIN`). Native packages ship `LICENSE-openssl.txt`, the
  WebAssembly package `LICENSE-bearssl`.
- Tests: NIST CAVP AES-256-GCM vectors (96-bit IV, 128-bit tag, tag failures included) in
  `acvp-kcore-vectors.json`; Project Wycheproof `aes_gcm_test.json`, `mlkem_768_test.json`,
  `mlkem_1024_test.json` and `mldsa_87_verify_test.json` (converted by `tests/convert_wycheproof.py`
  into `tests/fixtures/wycheproof-kcore.json`); the two frozen SDK envelopes as `open` known answers;
  tamper and truncation cases; `kcore_random` across `fork()`; and a test-hooks build
  (`kcore_selftest_hooks`, never packaged) that injects seeds, coins and IVs so `generate`, `seal`
  and `sign_hedged` have known answers.
- `include/kcore.hpp`, a header-only C++17 interface installed next to `kcore.h` (namespaces
  `kcore::mlkem1024`, `kcore::mlkem768`, `kcore::mldsa87`, `kcore::aes256gcm`, `kcore::advanced`;
  failures throw `kcore::error` with `errc::bad_argument` or `errc::rejected`). Tests in
  `tests/kcore_hpp_test.cpp`; quick starts in `examples/quickstart.c` and `examples/quickstart.cpp`,
  run by ctest. The C++ targets are built in host builds only; the packaging check compiles
  `kcore.hpp` alone as C++17.
- `tests/kcore_cli.c` and `tests/kcore_cli.cpp`, the C and C++ lanes of the cross-language matrix
  (never packaged).
- A cryptographic bill of materials with every release, `knishio-crypto-core-<version>.cbom.cdx.json`
  (CycloneDX 1.6, `scripts/cbom.py`): ML-KEM-1024, ML-KEM-768, ML-DSA-87, SHAKE256, AES-256-GCM and
  WOTS+ as `cryptographic-asset` components with their OIDs, functions and security levels, the
  libraries that implement them, and which depends on which. It is validated offline against the
  vendored CycloneDX 1.6 schemas (`tests/cbom/`, sha256-pinned) in the gate job and before upload.

### Changed

- The WebAssembly module imports one function, `wasi_snapshot_preview1.random_get`; hosts must
  supply it (0.4.0 imported nothing).
- The static `libkcore.a` is one prelinked object with libcrypto folded in and only the kcore ABI
  global (`scripts/prelink-static.sh`). PE/COFF has no relocatable link, so in the Windows
  `libkcore_static.a` every other global of kcore and libcrypto is renamed `__kcore_i_<name>`.
- The Linux glibc packages' `libkcore.so` also needs `libpthread.so.0` (libcrypto's threads, glibc
  2.17 floor); the Windows `kcore.dll` also imports `ADVAPI32` and `USER32` (libcrypto). CI checks
  both against per-target allow-lists (`scripts/check-needed.sh`, `scripts/check-pe-imports.sh`).

## [0.4.0] — 2026-12-07

Not released on its own: 0.4.0 was never tagged, and these changes ship in 0.5.0.

### Added

- `kcore_fips_mode()`, `kcore_last_indicator()` and `kcore_module_info(out, cap)` (ELF version node
  `KCORE_1.3`; `KCORE_ABI_VERSION` stays 1) report which library performs the cryptography. In the
  default build `kcore_fips_mode()` is 0, `kcore_last_indicator()` is -1 and the module description
  names mlkem-native 1.2.0 and mldsa-native 2.1.0.
- `libkcore-fips`, a second build of the same C ABI (`-DKCORE_BACKEND=openssl-fips`, Linux) in which
  SHAKE256, ML-KEM-768/1024 and ML-DSA-87 are performed by the OpenSSL FIPS Provider 3.5.9 (CMVP
  certificate #5586), loaded at run time from a host installation made with
  `scripts/build-openssl-fips.sh` (sources pinned in `fips/openssl.pin`). libcrypto 3.5.x is linked
  in statically with its symbols hidden, so processes that carry their own OpenSSL (Python, Node)
  do not change which code runs. The library contains no other cryptography: if the provider does
  not load, is not the OpenSSL FIPS Provider of the pinned version (3.5.9) or its approved-mode
  settings are not set, every call returns -1. In this build
  encapsulation `coins` are ignored and ML-DSA `rnd` is honoured only when it is 32 zero bytes;
  the module's DRBG supplies the randomness. `docs/FIPS-BACKEND.md` covers provisioning, behaviour
  and wording. This does not make kcore a validated module. A new CI job builds and tests it on
  Ubuntu 24.04 x86-64; its package is a CI artifact and is not released.
- `NOTICE` (copyright, licence and third-party components) ships in every release package and in
  the `libkcore-fips` package. `SECURITY.md` (private vulnerability reporting, response times,
  supported versions), `SUPPORT.md` (support policy and platforms) and `CONTRIBUTING.md`
  (contributor licence agreement before merge) are new.

### Changed

- The cryptography moved behind a private backend interface (`src/kcore_backend.h`);
  `src/backend_native.c` holds the mlkem-native and mldsa-native calls, and `src/kcore.c` keeps the
  argument checks, the temporary output buffers, wiping and the WOTS+ address. Outputs, the existing
  symbols and their contracts are unchanged in the default build.
- The licence is stated as GPL-3.0-or-later in the README, matching `LICENSE`; our source files
  carry an SPDX identifier and a copyright line. No code changed.

## [0.3.0] — 2026-12-05

### Added

- ML-DSA-87 (FIPS 204, pure variant) on [mldsa-native](https://github.com/pq-code-package/mldsa-native)
  v2.1.0 (commit `c9999d77`), vendored as the submodule `external/mldsa-native` and compiled under
  the kcore-private namespace `kcmld`: `kcore_mldsa87_keypair(seed[32], pk, sk)`,
  `kcore_mldsa87_sign(sk, msg, msglen, ctx, ctxlen, rnd[32], sig)` and
  `kcore_mldsa87_verify(pk, msg, msglen, ctx, ctxlen, sig)`. As for ML-KEM, the caller supplies all
  randomness: `rnd` is 32 fresh random bytes (hedged) or 32 zero bytes (FIPS 204 deterministic). The
  three symbols are a new ELF version node `KCORE_1.2`; `KCORE_ABI_VERSION` stays 1, so bindings
  written for 0.2.x keep loading this library. The ML-DSA calls need about 110 KiB of stack; the
  wasm32 build reserves a 1 MiB stack.
- Release packages carry `LICENSE-mlkem-native` and `LICENSE-mldsa-native`.
- The selftest and the WASM check run NIST's published ACVP sample vectors
  (`tests/fixtures/acvp-kcore-vectors.json`, vendored from the monorepo master): ML-KEM-768 and
  ML-KEM-1024 key generation (both keys), encapsulation, decapsulation including modified-ciphertext
  implicit rejection, and the FIPS 203 encapsulation- and decapsulation-key checks (an invalid key
  returns -1 and leaves the outputs untouched), plus byte-aligned SHAKE-256 cases, and ML-DSA-87 key
  generation (both keys), deterministic and hedged signing (pure, external interface, with context)
  and verification. Passing these sample vectors is not a CAVP validation. `tests/gen_vectors.py`
  takes the fixture as a new second argument; the 40 seeded ML-DSA cases are drawn after every
  earlier case, so the existing seeded cases are unchanged.

### Fixed

- `hex_encode` (`src/kcore.c`) and the tests' `vr_tohex` (`tests/vecread.h`) shift and mask with
  unsigned operands, so the lint gate stays clean under clang-tidy 23, whose `bugprone-*` set now
  includes `bugprone-signed-bitwise`. Output is unchanged.

### Notes

- Not released. 0.3.0 was committed (`d652862`) but never tagged or packaged; its changes first
  ship in 0.4.0.

## [0.2.1] — 2026-11-12

### Added

- CI generates a CycloneDX SBOM listing the mlkem-native submodule (checked against the gitlink), and OSV
  scans its pinned commit on every push and weekly. Each GitHub Release attaches it as
  `knishio-crypto-core-<version>.cdx.json`.

### Security

- ML-KEM secret keys and shared secrets, and the WOTS+ chain preimages and Keccak state used while
  hashing them, are zeroed on the stack before every `kcore_*` call returns, including error returns
  (previously they stayed on native thread stacks and in the WASM shadow stack). Outputs and the ABI
  are unchanged.

## [0.2.0] — 2026-10-13

### Added

- `kcore_wots_address_v2`: the WOTS+ address of a 64-chain (8192-hex) key. ABI version unchanged
  (1); the new symbol is in the `KCORE_1.1` ELF version node, which inherits `KCORE_1`.

## [0.1.0] — 2026-09-30

### Added

- Ten-function C ABI (`kcore_abi_version`, `kcore_shake256`, `kcore_chains_hex`,
  `kcore_wots_address`, and `kcore_mlkem1024_*` / `kcore_mlkem768_*` `keypair`, `encaps`,
  `decaps`) on mlkem-native v1.2.0, with the `KCORE_1` ELF symbol version and
  `KCORE_ABI_VERSION` 1 for bindings to check. ML-KEM-1024 is the default set; ML-KEM-768 is the
  opt-in step-back.
- Shared libraries export only the ten API functions (ELF version script, Mach-O exported
  symbols list, PE `dllexport`); no mlkem-native symbol leaks. mlkem-native is built under the
  private `kcmlk` namespace, so the static library shares no defined symbol with the KnishIO
  C/C++ SDKs' own `mlkem`-prefixed build.
- Runtime AVX2 dispatch (CPUID plus the OSXSAVE/XGETBV OS-support check) on every x86_64
  target, with the C code compiled for baseline x86-64.
- The SHA3 (v8.4-A) Keccak backends on Apple arm64.
- A Cortex-A72-safe Linux arm64 baseline (`-mcpu=cortex_a72`).
- A glibc 2.17 floor for the Linux gnu packages.
- Eight distribution targets: linux-x64-gnu, linux-arm64-gnu, linux-x64-musl,
  linux-arm64-musl, darwin-universal, windows-x64, android-arm64-v8a (16 KiB pages) and
  wasm32 (WASI reactor).
- Selftest over the cross-platform test vectors plus seeded differential cases, including the
  byte-frozen cross-SDK ML-KEM-1024 and ML-KEM-768 keygen vectors; a dlopen/LoadLibrary loader
  test; and a WASM check.
- Release packages are gated on their DT_NEEDED set and, for Linux arm64 and Android, on the
  absence of SHA3 (ARMv8.4) Keccak code.
- CI on real runners (Linux x64/arm64, macOS arm64/x86_64, Windows x64) and a tag-triggered
  GitHub Release workflow.

[0.6.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.5.0...HEAD
[0.5.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.2.1...0.5.0
[0.4.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/commit/2b9b0bc
[0.3.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/commit/d652862
[0.2.1]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.2.0...0.2.1
[0.2.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/releases/tag/0.1.0
