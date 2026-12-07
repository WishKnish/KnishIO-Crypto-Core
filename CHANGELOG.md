# Changelog

All notable changes to KnishIO Crypto Core (kcore) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
kcore has **no package registry**: a release is a git tag (`CMakeLists.txt`
`project(... VERSION ...)` is the version of record) and a GitHub Release carrying the
per-target packages and the source tarball.
Conventions for tags, commits, and these entries: `docs/SDK-RELEASE-CONVENTIONS.md`
in the KnishIOClientSDK monorepo.

## [Unreleased]

## [0.4.0] — 2026-12-07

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

[Unreleased]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.4.0...HEAD
[0.4.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.2.1...0.4.0
[0.3.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/commit/d652862
[0.2.1]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.2.0...0.2.1
[0.2.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/WishKnish/KnishIO-Crypto-Core/releases/tag/0.1.0
