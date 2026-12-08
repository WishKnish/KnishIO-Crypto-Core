# Security notes for Knish.IO Crypto Core

What the library does for you, what it does not, and the limits to respect. The exact contract of
every call is in `API-SPEC.md`.

## Keys

- Secret keys are returned to you as bytes. Store them the way you store other secret keys: in a
  key store, hardware security module or secrets manager, encrypted at rest, and never in logs.
  The library has no key storage of its own.
- Use a key for one purpose. An ML-KEM key pair receives sealed messages; an ML-DSA key pair signs.
  When one ML-DSA key signs several kinds of data, give each kind its own context string.
- The bindings wipe the temporary buffers they use for secrets. Buffers returned to your code are
  yours to clear when you no longer need them; garbage-collected languages may keep copies.

## Limits

- **AES-256-GCM: at most 2^32 `seal` calls per key.** The 96-bit IV is random, and NIST SP 800-38D
  (section 8.3) limits one key to 2^32 random IVs. The library keeps no count; rotate the key before
  that number. `mlkem*.seal` is not affected: every sealed message uses a fresh key.
- **1 GiB per message.** Plaintext, sealed input and associated data are each limited to 2^30
  bytes. Larger data needs to be split into messages, each sealed separately and bound to its
  position through associated data.
- **`random` returns at most 1 MiB per call.**
- **ML-DSA contexts are at most 255 bytes.**

## Randomness

The default build reads the operating system's generator: `getrandom` on Linux and Android,
`getentropy` on macOS and WebAssembly (supplied by the host through one WASI import), `ProcessPrng`
on Windows. If the source fails, the call fails; there is no weaker fallback. The library keeps no
random state, so a forked process does not repeat its parent's values.

The calls under `advanced` take seeds, coins or `rnd` from you. Reusing a seed reproduces a key;
reusing encapsulation coins against the same public key reproduces the shared secret. Use them only
for test vectors and for interoperating with keys and signatures that already exist.

## Platforms

- On native targets, AES-256-GCM comes from OpenSSL 3.5 libcrypto, linked into the library. On x86
  processors without AES-NI, that code uses table-based AES, which is not constant-time; prefer
  hardware with AES-NI for AES-256-GCM. Arm processors without the cryptography extensions use
  OpenSSL's constant-time vector-permute code.
- In the WebAssembly build, and in the Rust crate `knishio-kcore` when it is built from its vendored
  source (the default; `KNISHIO_KCORE_DIR` links a release package instead), AES-256-GCM comes from
  BearSSL's constant-time `aes_ct` and `ghash_ctmul32` code, which does not use the CPU's AES
  instructions.
- ML-KEM and ML-DSA come from the mlkem-native and mldsa-native projects in every default build
  (native and WebAssembly); in `libkcore-fips` the OpenSSL FIPS Provider performs every operation.

## The FIPS build

`libkcore-fips` is the same interface with every operation performed by the OpenSSL FIPS Provider
3.5.9, which holds CMVP certificate #5586. That certificate covers the provider, not this library,
and applies only on the operating environments it lists. WishKnish holds no FIPS 140-3 validation.
`fipsMode()`, `lastIndicator()` and `moduleInfo()` report which library performed the last call
and whether the provider reported it as an approved service.

## What is not provided

- Hybrid (classical plus post-quantum) key establishment.
- TLS, certificates, certificate validation or revocation.
- Key storage, key rotation or key escrow.
- Sender authentication for sealed messages: combine sealing with an ML-DSA-87 signature where the
  recipient must know the sender (see `MIGRATION.md`).
- Protection against an attacker who can read the memory of the process that holds the keys.

## Reporting a vulnerability

See `SECURITY.md`.
