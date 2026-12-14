# Moving from RSA and elliptic-curve cryptography to Knish.IO Crypto Core

This guide maps the classical operations most applications use to their post-quantum
replacements in Knish.IO Crypto Core: ML-KEM (FIPS 203) for key transport and encryption to a
public key, ML-DSA-87 (FIPS 204) for signatures. Code for each language is in `QUICKSTART.md`;
the exact contract of every call is in `API-SPEC.md`.

## What maps to what

| You use today | Replace with | Notes |
|---|---|---|
| RSA-OAEP key transport, or ECDH / ECIES to encrypt to a public key | `mlkem1024.seal(publicKey, plaintext, aad)` and `mlkem1024.open(secretKey, sealed, aad)` | One call each way. The sealed message carries the KEM ciphertext, the IV and the AES-256-GCM ciphertext and tag. No interactive key agreement is needed. |
| An ephemeral ECDH handshake that ends in a shared AES key | `mlkem1024.seal` of the data, or of a fresh 32-byte key you then use with `aes256gcm` | Use `aes256gcm.seal/open` directly when both sides already share a key. |
| RSA-PSS, RSA PKCS#1 v1.5, ECDSA or Ed25519 signatures | `mldsa87.sign(secretKey, message, context)` and `mldsa87.verify(publicKey, message, signature, context)` | Signing is hedged: two signatures of the same message differ, and both verify. |
| AES-GCM with your own nonce handling | `aes256gcm.seal(key, plaintext, aad)` | The 96-bit IV is generated inside the library and written in front of the ciphertext. |
| Secrets or keys wrapped at rest (passphrase or asymmetric) | `mlkem1024.seal(escrowPk, secret, aad)` or `pbkdf2_hmac_sha256` (0.6.0 C/C++) + `aes256gcm.seal` | See **Wrapping secrets at rest** below. Both paths run inside `libkcore-fips` on Linux with approved-service indicator 1. |
| SHA-3 / SHAKE from another library | `shake256(data, outLen)` | FIPS 202 SHAKE256, any output length from 1 byte to 1 MiB. |

ML-KEM-768 (`mlkem768.*`) has the same interface with smaller keys. ML-KEM-1024 is the default;
use 768 only where key or message size is the binding constraint.

## Sizes change

| Object | Classical example | Knish.IO Crypto Core |
|---|---|---|
| Public key for encryption | RSA-3072: 384-byte modulus; X25519: 32 bytes | ML-KEM-1024: 1,568 bytes; ML-KEM-768: 1,184 bytes |
| Secret key for decryption | — | ML-KEM-1024: 3,168 bytes; ML-KEM-768: 2,400 bytes |
| Added to each encrypted message | RSA-OAEP-3072: 384 bytes | ML-KEM-1024: 1,596 bytes; ML-KEM-768: 1,116 bytes (KEM ciphertext, 12-byte IV, 16-byte tag) |
| Signature public key | Ed25519: 32 bytes; ECDSA P-256: 65 bytes | ML-DSA-87: 2,592 bytes |
| Signature secret key | Ed25519: 32 bytes | ML-DSA-87: 4,896 bytes |
| Signature | Ed25519: 64 bytes; ECDSA P-256: about 72 bytes | ML-DSA-87: 4,627 bytes |

Check database columns, message size limits, certificate or token formats, QR codes and any
transport with a small maximum message size before switching.

## Behaviour that differs

- **Errors are exceptions.** Every binding raises a typed error (`BadArgument` for a malformed
  argument, `Rejected` when a message does not open or a key is refused); no call returns null.
  `verify` returns false for an invalid signature.
- **A failed `open` releases nothing.** The authentication tag is checked before any plaintext is
  returned, so there is no partial output to clean up.
- **Associated data is bound, not encrypted.** Pass the message type, the recipient's identity, or
  a protocol version as `aad` when sealing; `open` fails unless the same bytes are given.
- **A sealed message does not identify its sender.** Anyone with the public key can seal to it.
  When the recipient must know who sent a message, the sender also signs it with ML-DSA-87 (for
  example, signs the sealed bytes) and the recipient verifies the signature before opening.
- **Contexts separate signature uses.** `mldsa87` takes an optional context string of up to 255
  bytes (FIPS 204). A signature made under one context does not verify under another, so the same
  key can sign several kinds of document without one being accepted as another.
- **Randomness is internal.** Key generation, sealing and signing draw from the operating system's
  generator inside the library. Nothing to seed, nothing to pass in. The seeded and deterministic
  calls exist only under `advanced`, for test vectors and interoperability.

## Wrapping secrets at rest

Crypto Core does not store keys for you, so you keep full control of where wrapped blobs live
(database, vault, file, or KMS). Two FIPS-capable patterns cover almost every application:

1. **Post-quantum asymmetric key wrapping (recommended for service/escrow secrets).** Generate an
   ML-KEM-1024 key pair (`mlkem1024.generate()`), hold the secret key in your vault or HSM boundary,
   and wrap each application secret, API credential or data-encryption key (DEK) with
   `mlkem1024.seal(escrowPublicKey, secretBytes, aad)`. Bind the tenant, record ID and version in
   `aad` (for example `secret-wrap:v1:<tenant>:<key-id>`). Every wrap uses a fresh shared secret and
   IV, so there is no per-key message limit.
2. **Passphrase-based wrapping at rest (0.6.0 C/C++).** Draw a fresh 16-byte salt with
   `kcore_random(salt, 16)`, derive a 32-byte wrapping key with
   `kcore_pbkdf2_hmac_sha256(passphrase, passlen, salt, 16, iterations, kek, 32)` (use at least
   600,000 iterations for new human passphrases, or 100,000 for compatibility with existing
   Knish.IO SDK secret envelopes; in `libkcore-fips` the OpenSSL FIPS provider enforces the
   SP 800-132 floor of ≥ 1,000 iterations and ≥ 16-byte salt), seal the secret with
   `kcore_aes256gcm_seal(kek, aad, aadlen, secret, secretlen, sealed)`, store
   `{salt, iterations, aad, sealed}`, and wipe `kek` immediately.

## A safe order of work

1. Inventory where your code encrypts to a public key, agrees keys, signs and verifies, and which
   data has to stay confidential for years (that data is exposed to "harvest now, decrypt later").
2. Replace encryption to a public key first; data recorded today is what a future quantum computer
   could read.
3. Replace signatures where a forged signature would be accepted for a long time: firmware and
   software updates, long-lived documents and credentials.
4. Keep both formats readable during the transition: tag stored data with the algorithm that
   protects it, and re-encrypt or re-sign it in place.

Knish.IO Crypto Core does not bundle a single-call hybrid C ABI function yet (`SECURITY-NOTES.md`),
but since **0.6.0** it ships every building block required for a FIPS-compatible hybrid envelope
(`kcore_p384_*`, `kcore_mlkem1024_*`, `kcore_hkdf_sha384`, and `kcore_aes256gcm_*`).

## Hybrid classical + post-quantum composition (Aspen §4.2 approved hybrid path)

Organizations executing an accelerated migration often require a **hybrid classical-plus-PQC**
transition wave (for example, to retain classical FIPS 140-3 assurance while adding ML-KEM-1024
protection against Harvest-Now-Decrypt-Later). See the compiled, tested reference implementation in
`examples/hybrid_p384_mlkem1024.c`:

1. Validate both recipient public keys (`kcore_p384_check_pk` and `kcore_mlkem1024_check_pk`).
2. Perform ephemeral **P-384 ECDH** (`kcore_p384_generate` + `kcore_p384_ecdh` → 48-byte `ss_p384`)
   and **ML-KEM-1024** encapsulation (`kcore_mlkem1024_encaps` → 32-byte `ss_mlkem1024`).
3. Combine both shared secrets and bind the full public transcript through **`kcore_hkdf_sha384`**:
   - `ikm = ss_mlkem1024 || ss_p384` (80 bytes)
   - `info = "knishio:hybrid-p384-mlkem1024:v1" || eph_p384_pk || recipient_p384_pk || mlkem1024_ct || aad`
   - `cek = HKDF-SHA384(salt=0, ikm, info, 32)`
4. Prefix a rollback-safe version/algorithm header (`0x01 || 0x01 || eph_p384_pk || mlkem1024_ct`)
   and seal the plaintext with `kcore_aes256gcm_seal(cek, header || aad, pt)`. Tagging every stored
   envelope with its version/algorithm byte lets you roll forward to pure `ML-KEM-1024` or safely
   open prior-wave records without downgrade ambiguity.

## Performance and capacity benchmarking (`kcore_bench`)

Before launching a limited production wave (Aspen §4.2 / §4.4 / §5.2), capture local p50/p99 latency,
throughput, wire overhead, and stack requirements with:

```bash
./scripts/run-bench.sh --iters 200 --json
```

The JSON report records `version`, `abiVersion`, `fipsMode`, `moduleInfo`, per-operation `meanUs`,
`p50Us`, `p95Us`, `p99Us`, `opsPerSec`, and `wireBytes` across `ML-KEM-1024`, `ML-KEM-768`,
`ML-DSA-87`, `AES-256-GCM`, `SHAKE256-512`, `SHA-384`, `HKDF-SHA384`, and `P-384 ECDH`.
