# Knish.IO Crypto Core 0.6.0: API specification

**Status:** §1–§9 are implemented in kcore 0.5.0; §10 adds the 0.6.0 calls (unreleased). This
document fixes the C interface, the byte formats, the limits, the error contract, where randomness
comes from on each platform, and the one API every language binding exposes. A change to the code
that changes any of these is a change to this document first.

## 1. Goals and non-goals

Goals: a developer can generate keys, seal and open a message, sign and verify, hash and get
random bytes, in any supported language, with no ledger, no network client and no Node helper,
and every language produces and accepts the same bytes.

Non-goals: TLS, certificates, key storage, streaming encryption, incremental SHAKE,
ML-KEM-512, ML-DSA-44/65, SLH-DSA, LMS/HSS signing. The building blocks of a hybrid (classical +
post-quantum) key establishment and passphrase-based secret wrapping at rest are available since
0.6.0 (§10); a combined hybrid scheme is not.

## 2. Principles

1. **One implementation of every byte format, in C.** Bindings marshal arguments; they never
   build or parse a sealed message, never generate randomness and never fall back to another
   library.
2. **Randomness comes from inside kcore.** New calls take no IV, coins or seed. In the default
   build kcore reads the operating system's generator (§6); in `libkcore-fips` the module's DRBG
   supplies it. The OpenSSL FIPS Provider reports an approved AES-GCM encryption only when it
   generates the IV itself (measured; see §9).
3. **Existing calls keep their contracts.** The seventeen 0.4.0 functions are unchanged: same
   arguments, same outputs, same refusals. The new calls are additions in ELF version node
   `KCORE_1.4`; `KCORE_ABI_VERSION` stays 1, as it did for 0.2.0, 0.3.0 and 0.4.0.
4. **Fail closed, release nothing.** Every new call returns 0 or -1. On -1 no output is written
   (§5), and `open` never releases plaintext whose tag did not verify.

## 3. New functions (ELF node `KCORE_1.4`)

Sizes use the existing macros (`KCORE_MLKEM1024_PK` …) plus:

```c
#define KCORE_AES256_KEY 32
#define KCORE_GCM_IV 12
#define KCORE_GCM_TAG 16
#define KCORE_AEAD_MAX 1073741824u   /* 1 GiB: plaintext, ciphertext and aad limit, each */
#define KCORE_RANDOM_MAX 1048576u    /* 1 MiB per kcore_random call */
#define KCORE_MLKEM1024_SEAL_OVERHEAD (1568 + 12 + 16)   /* 1596 */
#define KCORE_MLKEM768_SEAL_OVERHEAD  (1088 + 12 + 16)   /* 1116 */
```

| Function | Purpose |
|---|---|
| `int kcore_random(uint8_t *out, size_t len)` | `len` 1..`KCORE_RANDOM_MAX` random bytes |
| `int kcore_aes256gcm_seal(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t *out)` | Writes `IV ‖ ciphertext ‖ tag` (`ptlen + 28` bytes) to `out`; the IV is generated inside kcore |
| `int kcore_aes256gcm_open(const uint8_t key[32], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *pt)` | Reads `IV ‖ ciphertext ‖ tag`, writes `inlen - 28` bytes of plaintext; `inlen` ≥ 28 |
| `int kcore_mlkem1024_generate(uint8_t pk[1568], uint8_t sk[3168])` | Key pair from fresh randomness |
| `int kcore_mlkem768_generate(uint8_t pk[1184], uint8_t sk[2400])` | Same, ML-KEM-768 |
| `int kcore_mlkem1024_seal(const uint8_t pk[1568], const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t *out)` | Sealed message (§4), `ptlen + 1596` bytes |
| `int kcore_mlkem1024_open(const uint8_t sk[3168], const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *pt)` | Opens it, `inlen - 1596` bytes |
| `int kcore_mlkem768_seal(…pk[1184]…)`, `int kcore_mlkem768_open(…sk[2400]…)` | Same for ML-KEM-768; overhead 1116 |
| `int kcore_mldsa87_generate(uint8_t pk[2592], uint8_t sk[4896])` | Key pair from fresh randomness |
| `int kcore_mldsa87_sign_hedged(const uint8_t sk[4896], const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen, uint8_t sig[4627])` | Hedged signing with `rnd` from inside kcore |

Eleven functions, 28 exports in total. Argument rules follow the existing calls: a pointer may be
NULL only when its length is 0; `ctxlen` 0..255; lengths above the limits are refused.

**Key-usage bound for `kcore_aes256gcm_seal`.** The IV is 96 random bits, so NIST SP 800-38D
(§8.3) limits one key to at most 2^32 seal calls. kcore does not count calls (it holds no state);
the limit is the caller's, and every binding's documentation states it next to `aes256gcm.seal`.
The ML-KEM `seal` calls are not affected: each message is encrypted under a fresh shared secret
used once.

What each build does:

| Call | Default build | `libkcore-fips` |
|---|---|---|
| `kcore_random` | operating-system generator (§6) | `RAND_bytes_ex` on the module's library context |
| AES-256-GCM | Native targets: OpenSSL 3.5 libcrypto (same pinned source as `fips/openssl.pin`, trimmed), linked statically with its symbols hidden, `EVP_CIPHER` "AES-256-GCM" on a private library context with the default provider, IV always from `kcore_random`. WebAssembly: BearSSL `aes_ct` + `ghash_ctmul32` (constant-time, portable C) | `EVP_CIPHER` "AES-256-GCM", IV generated by the module |
| `*_generate` | 64- or 32-byte seed from `kcore_random`, then the existing keypair code; seed wiped | `EVP_PKEY_keygen` inside the module |
| `*_seal` | coins from `kcore_random`, encapsulate, AES-256-GCM | module encapsulation and AES-GCM |
| `kcore_mldsa87_sign_hedged` | `rnd` from `kcore_random` | module-generated randomness |

The existing calls with caller-supplied `coins` and `rnd` stay as they are; in `libkcore-fips`
they keep their 0.4.0 behaviour (coins ignored, `rnd` honoured only when all zero).

## 4. Sealed-message format

For ML-KEM-1024 (ML-KEM-768 the same with its sizes):

```
offset 0        1568 bytes   KEM ciphertext c          (ML-KEM-1024.Encaps(pk) -> c, ss)
offset 1568       12 bytes   IV                         (random)
offset 1580    ptlen bytes   AES-256-GCM ciphertext     key = ss, associated data = aad
offset 1580+ptlen 16 bytes   GCM tag
```

- The 32-byte shared secret is used directly as the AES-256 key, as in the existing SDK
  envelope; FIPS 203 permits using the shared secret as a symmetric key. A key-derivation step is
  optional hardening and not part of 0.5.0.
- With empty associated data, bytes 0..1567 are the SDK envelope's `cipherText` and the rest is
  its `encryptedMessage` (`sdks/shared-test-results/cross-platform-test-vectors.json`, `mlkem768`
  and `mlkem1024`, before base64). So the two frozen envelope vectors are known answers for
  `open`, and the ledger SDKs can later call kcore for their envelope without changing a byte.
  The SDK envelope JSON-encodes its plaintext before sealing; kcore seals bytes as given.
- No version byte or header. A format change gets new function names; the format of these
  functions never changes. Associated data is the caller's way to bind context (message type,
  recipient, protocol version).
- `open` checks lengths first (`inlen` ≥ overhead, `inlen - overhead` ≤ `KCORE_AEAD_MAX`), then
  decapsulates. ML-KEM decapsulation never fails on a well-formed ciphertext (implicit
  rejection); a tampered KEM ciphertext yields a different key and the GCM tag check fails.

## 5. Error contract for variable-length output

- `seal`: on refused arguments, or when randomness, the key or the cipher cannot be set up, `out`
  is untouched. With OpenSSL, an internal library failure after encryption started (possible only
  on allocation failure, never with valid input) zero-fills `out` before -1 is returned, instead
  of staging the result in a scratch buffer of up to 1 GiB.
- `open`, WebAssembly (BearSSL): compute GHASH over `aad` and the ciphertext, compare the tag in
  constant time, and only then CTR-decrypt into `pt`. On -1 `pt` is untouched; nothing is allocated.
- `open`, native default build and `libkcore-fips` (OpenSSL): the EVP interface writes plaintext before the final tag check, so the
  backend decrypts into a buffer it allocates, copies to `pt` only after `EVP_DecryptFinal_ex`
  succeeds, and wipes and frees the buffer either way. On -1 `pt` is untouched.
- Overlapping `in`/`out`/`pt` buffers are refused only where detectable cheaply (identical
  pointers); otherwise undefined, as documented.
- Allocation: `open` allocates up to `inlen` bytes for that buffer, and OpenSSL allocates its own
  contexts. This is a deliberate departure from kcore's otherwise allocation-free API layer;
  allocation failure returns -1.

## 6. Randomness per platform (default build)

| Target | Source | Probe 2026-12-07 (zig 0.16.0, Xcode clang) |
|---|---|---|
| linux-x64/arm64-gnu (glibc 2.17 floor) | `syscall(SYS_getrandom, …, 0)`, looping on short reads and `EINTR`; on `ENOSYS`, `/dev/urandom` | `getrandom()` wrapper does not even declare against glibc 2.17; the raw syscall builds for x64 and arm64 and needs only GLIBC_2.2.5/2.4 symbols |
| linux-*-musl | same code path | builds (musl also has the wrapper) |
| android-arm64-v8a (API 31) | same code path (`getrandom` exists from API 28) | not probed: no NDK run |
| darwin-universal (macOS 11) | `getentropy` from `<sys/random.h>`, 256 bytes per call | builds and runs, universal, `-mmacosx-version-min=11.0` |
| windows-x64 | `ProcessPrng` from `bcryptprimitives.dll` (Windows 10+), resolved once (thread-safe) with `LoadLibraryExW(L"bcryptprimitives.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)` and `GetProcAddress`, so DLL search-order planting cannot substitute it; if loading or resolution fails, `kcore_random` returns -1 (no fallback) | not yet probed; a PE import allow-list gate (none exists today) checks the imports, including anything libcrypto adds |
| wasm32-wasip1 | `getentropy`, i.e. one import, `wasi_snapshot_preview1.random_get` | a test program imports `random_get` and `proc_exit` (from `main`); the reactor build has no `main`, so only `random_get` is expected; Kcore-JS instantiates `kcore.wasm` with no imports today (`index.cjs:61`) and 0.5.0 supplies this one import from `crypto.getRandomValues`; `tests/wasm_check.mjs` and an import allow-list check it is the only one |

`kcore_random` never falls back to a weaker source: if the source fails it returns -1. It holds
no state, so it is fork-safe by construction.

## 7. Language API

Every binding exposes the same operations with the language's naming convention (shown here in
camelCase). Binary data is the language's byte type (`Uint8Array`, `bytes`, binary `string` in
PHP, `ByteArray`, `&[u8]`/`Vec<u8>`, `std::vector<uint8_t>`).

| Operation | Signature (conceptual) |
|---|---|
| `random(n)` | → bytes |
| `mlkem1024.generate()` | → `{publicKey, secretKey}` |
| `mlkem1024.seal(publicKey, plaintext, aad = empty)` | → sealed bytes |
| `mlkem1024.open(secretKey, sealed, aad = empty)` | → plaintext |
| `mlkem768.*` | same |
| `mldsa87.generate()` | → `{publicKey, secretKey}` |
| `mldsa87.sign(secretKey, message, context = empty)` | → signature (hedged) |
| `mldsa87.verify(publicKey, message, signature, context = empty)` | → boolean |
| `shake256(data, outLen)` | → bytes |
| `aes256gcm.seal(key, plaintext, aad)` / `.open(key, sealed, aad)` | → bytes |
| `fipsMode()`, `lastIndicator()`, `moduleInfo()`, `version`, `abiVersion` | introspection |

Rules:
- Failure raises the language's error type with a code (`BadArgument`, `Rejected`,
  `Unavailable`); nothing returns null for failure. `verify` returns false for a bad signature
  and raises only for malformed arguments (wrong key length).
- Deterministic and seeded calls (`keypairFromSeed`, `signDeterministic`, `encapsulate(pk, coins)`)
  are exposed under an `advanced` (or `unsafe`) namespace for test vectors and interoperability,
  with a warning in the docs.
- The binding's version equals the kcore version it bundles; a gate in each binding ties the
  manifest, the in-code constant and the pin file (as Kcore-JS's `check-version.sh` does since
  2026-12-07).
- Each package ships `LICENSE`, `NOTICE` and the third-party licence files of what it bundles
  (now including OpenSSL's licence in every default-build package).
- Delivery: every binding bundles or links the prebuilt, hash-pinned kcore release packages;
  nothing compiles kcore from source at install time. JVM and Android use JNI with a small C shim
  (Java 17, Android minSdk 31). Rust links a prebuilt package found through `KNISHIO_KCORE_DIR`.
  PHP ships the prebuilt libraries in the package.
- `lastIndicator()` returns -1 when the module reports no indicator for an operation: kcore never
  reports an approval the module did not report.

## 8. Tests that define done

1. NIST CAVP AES-GCM test vectors with a 256-bit key, 96-bit IV and 128-bit tag (encrypt with a
   fixed IV through the test-hooks build, decrypt, and the tag-failure cases), added to
   `tests/fixtures/acvp-kcore-vectors.json` by its generator.
2. Project Wycheproof `aes_gcm_test.json` (256-bit key, 96-bit IV cases), `mlkem_768_test.json`,
   `mlkem_1024_test.json`, `mldsa_87_verify_test.json` (C2SP/wycheproof `testvectors_v1`).
3. The two frozen SDK envelope vectors as `open` known answers (§4).
4. Tamper: one flipped bit in each of KEM ciphertext, IV, ciphertext, tag and aad, and every
   truncation length 0..overhead, each returns -1 with `pt` untouched.
5. `kcore_random`: two calls differ; values across `fork()` differ in parent and child; the
   wasm build calls only `random_get`.
6. `libkcore-fips`: `kcore_fips_check closed` covers every new call; the indicator after
   `seal`, `open`, `generate` and `sign_hedged` is recorded; pinned selftest case counts updated.
7. The export set equals `scripts/exports.txt` on all targets; the twelve places that list
   exports are updated together.
8. A test-only build option (like `KCORE_FIPS_TEST_HOOKS`) injects a fixed IV and coins so that
   `seal` has known-answer vectors; it is never part of a release package.

## 9. Design decisions and measurements

Decisions:
- AES-256-GCM comes from OpenSSL 3.5 libcrypto (a trimmed static build containing only what kcore
  calls) in the FIPS build and in the default build on the seven native targets, and from
  BearSSL's constant-time code (`aes_ct` + `ghash_ctmul32`) in the WebAssembly build, where
  OpenSSL has no assembly and its portable AES and GHASH use lookup tables. Both are checked
  against the same vectors.
- Windows randomness comes from `ProcessPrng`; the WebAssembly build imports only
  `wasi_snapshot_preview1.random_get`.
- Packaging gates: glibc packages may need `libpthread.so.0` (`check-needed.sh`); `kcore.dll` may
  import KERNEL32, the UCRT sets, ADVAPI32 and USER32 (`check-pe-imports.sh`), with Windows
  libcrypto configured `no-sock no-winstore`; libcrypto's run-time-selected Arm code (SHA3, EOR3,
  SM3/SM4, SVE) is excused by a reviewed list of 15 OpenSSL functions in
  `check-arm64-baseline.sh`, which disassembles every instruction and excuses one only inside a
  listed function that the linked `libcrypto.a` defines.
- Platform limit: on x86 CPUs without AES-NI, OpenSSL falls back to table-based AES, which is not
  constant-time; on Arm CPUs without the crypto extensions it uses its constant-time vector-permute
  code.
- libcrypto's own random generator is linked on every native target; kcore always passes an
  explicit IV from `kcore_random` in the default build, so no call falls back to it.

Measured approved-service indicators of the OpenSSL FIPS Provider 3.5.9 (December 2026, Ubuntu
24.04 arm64 in a container, which is not a tested environment of CMVP certificate #5586):
- 1 (approved): `RAND_bytes_ex`; ML-KEM-768/1024 and ML-DSA-87 key generation with or without a
  seed (the provider reports key generation as approved in both cases, so it cannot tell them
  apart); AES-256-GCM encryption with a module-generated IV; AES-256-GCM decryption; ML-KEM
  encapsulation without caller coins.
- 0 (not approved): AES-256-GCM encryption with a caller IV; encapsulation with caller coins.
- So every new 0.5.0 call reports approved in `libkcore-fips`. This is not a FIPS 140-3
  validation of kcore.

## 10. Additions in 0.6.0 (ELF node `KCORE_1.5`)

Thirteen functions, 41 exports in total. `KCORE_ABI_VERSION` stays 1: additions only. The language
bindings do not expose these calls yet.

```c
#define KCORE_SHA256_LEN 32
#define KCORE_SHA384_LEN 48
#define KCORE_HKDF_SHA384_MAX (255u * 48u)   /* 12240 */
#define KCORE_HKDF_SHA384_INFO_MAX 32768u
#define KCORE_PBKDF2_MAX_OUT 1024u
#define KCORE_PBKDF2_MAX_ITER 10000000u
#define KCORE_P384_PK 97                     /* 0x04 || X || Y */
#define KCORE_P384_SK 48                     /* big-endian scalar */
#define KCORE_P384_SS 48                     /* x-coordinate of the shared point */
```

| Function | Purpose |
|---|---|
| `int kcore_sha256(const uint8_t *in, size_t inlen, uint8_t out[32])` | SHA-256 |
| `int kcore_sha384(const uint8_t *in, size_t inlen, uint8_t out[48])` | SHA-384 |
| `int kcore_hmac_sha384(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[48])` | HMAC-SHA-384 |
| `int kcore_hkdf_sha384(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info, size_t infolen, uint8_t *out, size_t outlen)` | RFC 5869 HKDF with SHA-384 |
| `int kcore_pbkdf2_hmac_sha256(const uint8_t *password, size_t passlen, const uint8_t *salt, size_t saltlen, uint32_t iterations, uint8_t *out, size_t outlen)` | RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA-256 |
| `int kcore_p384_generate(uint8_t pk[97], uint8_t sk[48])` | P-384 key pair from fresh randomness |
| `int kcore_p384_check_pk(const uint8_t pk[97])` | 0 when `pk` passes full public-key validation |
| `int kcore_p384_ecdh(const uint8_t sk[48], const uint8_t peer_pk[97], uint8_t ss[48])` | ECDH shared secret |
| `int kcore_mlkem1024_check_pk(const uint8_t pk[1568])`, `int kcore_mlkem768_check_pk(const uint8_t pk[1184])` | FIPS 203 §7.2 modulus check |
| `int kcore_mlkem1024_check_sk(const uint8_t sk[3168])`, `int kcore_mlkem768_check_sk(const uint8_t sk[2400])` | FIPS 203 §7.3 hash check |
| `int kcore_lms_verify(const uint8_t *pk, size_t pklen, const uint8_t *msg, size_t msglen, const uint8_t *sig, size_t siglen)` | Single-tree LMS verification (RFC 8554) |

Rules:
- Every call returns 0 or -1 and touches no output on -1. A pointer may be NULL only when its
  length is 0; every input length is at most `KCORE_AEAD_MAX`; an output pointer equal to an input
  pointer is refused.
- HKDF: `saltlen` 0 means the RFC 5869 default salt of 48 zero bytes; `infolen` is at most
  `KCORE_HKDF_SHA384_INFO_MAX` (OpenSSL's limit, applied in every build so all builds refuse the
  same inputs); `outlen` is 1..`KCORE_HKDF_SHA384_MAX`.
- PBKDF2: `iterations` is 1..`KCORE_PBKDF2_MAX_ITER` (10,000,000) and `outlen` is
  1..`KCORE_PBKDF2_MAX_OUT` (1,024). In `libkcore-fips` the OpenSSL FIPS provider enforces NIST
  SP 800-132 floors (`iterations` ≥ 1,000, `saltlen` ≥ 16, `outlen` ≥ 14, `passlen` ≥ 1) and
  returns -1 for weaker inputs; the default build computes RFC 6070 / RFC 7914 vectors as well.
- P-384: public keys are uncompressed only. `kcore_p384_check_pk` and `kcore_p384_ecdh` refuse a
  first byte other than `0x04`, then run full public-key validation (NIST SP 800-56A Rev. 3
  §5.6.2.3.3: coordinates in range, on the curve, not the point at infinity). `kcore_p384_ecdh`
  refuses a scalar of 0 or at least the group order (checked without branching on the secret
  bytes). `ss` is the x-coordinate of the shared point, 48 bytes big-endian.
- `kcore_lms_verify` accepts the SHA-256 parameter sets (LMS typecodes `0x05`–`0x09`, LM-OTS
  `0x01`–`0x04`) and the SHA-256/192 sets (LMS `0x0A`–`0x0E`, LM-OTS `0x05`–`0x08`, from the IANA
  LMS registry), with the LMS and LM-OTS hash of the same family. Lengths must match the parameter
  set exactly; `q` must be below 2^h; the root is compared in constant time. SHAKE parameter sets
  and HSS are refused. There is no LMS signing.

What each build does:

| Call | Default build, native | Default build, WebAssembly | `libkcore-fips` |
|---|---|---|---|
| SHA-2, HMAC, HKDF, PBKDF2 | OpenSSL 3.5 libcrypto, private default-provider context | BearSSL `sha2small`/`sha2big`/`hmac`, HKDF and PBKDF2 written over that HMAC | module `EVP_MD`/`EVP_MAC`/`EVP_KDF` |
| P-384 | OpenSSL libcrypto (`no-ec` removed from the trimmed build); key generation draws from libcrypto's default-provider DRBG, which the operating-system generator seeds, not from `kcore_random` (an exception to §2 principle 2) | not available: -1 | module `EVP_PKEY`, module DRBG |
| ML-KEM checks | mlkem-native `check_pk`/`check_sk` | same | module key import, which runs the same checks |
| LMS | `src/lms_verify.c` over `kb_sha256` | same | same; only the SHA-256 calls run in the module |

Limits of `libkcore-fips`: the module refuses HMAC keys and HKDF input keys shorter than 112 bits
(14 bytes): `kcore_hmac_sha384` and `kcore_hkdf_sha384` return -1 there, while the default build
computes them. RFC 4231 test case 2 (a 4-byte key) is therefore a known answer only in the default
build.

Measured indicators of the OpenSSL FIPS Provider 3.5.9 after each call (December 2026, Debian
trixie arm64 in a container, which is not a tested environment of CMVP certificate #5586):
- 1: `kcore_sha256`, `kcore_sha384`, `kcore_hmac_sha384` and `kcore_hkdf_sha384` (keys of at
  least 14 bytes), `kcore_p384_generate`, `kcore_p384_ecdh`.
- -1 (no indicator): `kcore_p384_check_pk` and the four ML-KEM checks, which are key validations
  with no operation indicator.
- 0: `kcore_lms_verify` after a valid signature, set by kcore: the LMS logic runs outside the
  module. This is not a FIPS 140-3 validation of kcore.

Tests: Wycheproof `hmac_sha384_test.json`, `hkdf_sha384_test.json` and
`ecdh_secp384r1_ecpoint_test.json` (uncompressed points only; other encodings are counted as
skipped); NIST ACVP LMS sigVer (M24/N24) and RFC 8554 Appendix F split into single trees, each
valid case with a flipped signature, a flipped message and `q` = 2^h as negatives; and
`check_v06` in `tests/kcore_selftest.c` for the known answers and refusals above.
