# Knish.IO Crypto Core quick start

Every language does the same two things: seal a message to an ML-KEM-1024 public key and open it
with the secret key, then sign the message with ML-DSA-87 and verify the signature. Each example is
a file in its package's repository, run by that package's tests; it prints `ok`.

All packages share one API (see `API-SPEC.md` section 7): `mlkem1024`, `mlkem768`, `mldsa87`,
`aes256gcm`, `random`, `shake256`, the introspection calls `fipsMode`, `lastIndicator` and
`moduleInfo`, and the seeded calls under `advanced`. Errors raise a typed exception (`BadArgument`
or `Rejected`); `verify` returns false for an invalid signature. Every package's version is the
kcore version it bundles.

## C

Download `knishio-crypto-core-<version>-<target>.tar.gz` from the GitHub release for your target
(each package lists the SHAKE-256 digest of every file it contains in `SHAKE256SUMS`), and build
with `-I<pkg>/include -L<pkg>/lib -lkcore`, with `pkg-config knishio-crypto-core`, or with CMake:
`find_package(KnishIOCryptoCore 0.5 CONFIG REQUIRED)` and `target_link_libraries(app PRIVATE KnishIO::kcore)`
(`KnishIO::kcore-static` for the static library).

<!-- example: KnishIO-Crypto-Core/examples/quickstart.c -->
```c
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 WishKnish Corp. */
/* Knish.IO Crypto Core quick start in C: seal and open a message with ML-KEM-1024, then sign and
 * verify it with ML-DSA-87. Build: cc quickstart.c -I<pkg>/include -L<pkg>/lib -lkcore */
#include <kcore.h>

#include <stdio.h>
#include <string.h>

int main(void) {
    static uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK];
    static uint8_t dpk[KCORE_MLDSA87_PK], dsk[KCORE_MLDSA87_SK], sig[KCORE_MLDSA87_SIG];
    const uint8_t msg[] = "hello, post-quantum world";
    const uint8_t aad[] = "message-type: greeting";
    uint8_t sealed[sizeof msg + KCORE_MLKEM1024_SEAL_OVERHEAD];
    uint8_t opened[sizeof msg];

    /* Recipient: a key pair. Sender: seal to the public key. Recipient: open with the secret key. */
    if (kcore_mlkem1024_generate(pk, sk) != 0) return 1;
    if (kcore_mlkem1024_seal(pk, aad, sizeof aad, msg, sizeof msg, sealed) != 0) return 1;
    if (kcore_mlkem1024_open(sk, aad, sizeof aad, sealed, sizeof sealed, opened) != 0) return 1;
    if (memcmp(opened, msg, sizeof msg) != 0) return 1;

    /* Signer: a key pair and a signature. Anyone with the public key: verify. */
    if (kcore_mldsa87_generate(dpk, dsk) != 0) return 1;
    if (kcore_mldsa87_sign_hedged(dsk, msg, sizeof msg, NULL, 0, sig) != 0) return 1;
    if (kcore_mldsa87_verify(dpk, msg, sizeof msg, NULL, 0, sig) != 0) return 1;

    puts("ok");
    return 0;
}
```

## C++

The same package; `#include <kcore.hpp>` (C++17, header-only) and link as for C.

<!-- example: KnishIO-Crypto-Core/examples/quickstart.cpp -->
```cpp
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// Knish.IO Crypto Core quick start in C++ (kcore.hpp, C++17): seal and open a message with
// ML-KEM-1024, then sign and verify it with ML-DSA-87. Errors are thrown as kcore::error.
#include <kcore.hpp>

#include <iostream>
#include <string>

int main() {
    try {
        const std::string text = "hello, post-quantum world";
        const kcore::bytes message(text.begin(), text.end());

        // Recipient: a key pair. Sender: seal to the public key. Recipient: open with the secret key.
        const kcore::key_pair recipient = kcore::mlkem1024::generate();
        const kcore::bytes sealed = kcore::mlkem1024::seal(recipient.public_key, message);
        const kcore::bytes opened = kcore::mlkem1024::open(recipient.secret_key, sealed);

        // Signer: a key pair and a signature. Anyone with the public key: verify.
        const kcore::key_pair signer = kcore::mldsa87::generate();
        const kcore::bytes signature = kcore::mldsa87::sign(signer.secret_key, message);
        const bool valid = kcore::mldsa87::verify(signer.public_key, message, signature);

        if (opened != message || !valid) return 1;
        std::cout << "ok\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
```

## JavaScript and TypeScript

`npm install @wishknish/knishio-kcore`. Node.js loads a Node-API build on Linux (glibc and musl,
x64 and arm64), macOS and Windows x64, and the WebAssembly build elsewhere. Type definitions are
included.

<!-- example: KnishIO-Kcore-JS/examples/quickstart.mjs -->
```js
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// Quick start: seal a message to an ML-KEM-1024 public key and open it, then sign it with ML-DSA-87
// and verify the signature. Prints "ok".
import { mlkem1024, mldsa87 } from '@wishknish/knishio-kcore'

const message = new TextEncoder().encode('hello, post-quantum world')

// Encryption: the recipient publishes publicKey and keeps secretKey.
const recipient = mlkem1024.generate()
const sealed = mlkem1024.seal(recipient.publicKey, message)
const opened = mlkem1024.open(recipient.secretKey, sealed)
if (Buffer.compare(opened, message) !== 0) throw new Error('open returned other bytes')

// Signatures: the signer publishes publicKey and keeps secretKey.
const signer = mldsa87.generate()
const signature = mldsa87.sign(signer.secretKey, message)
if (!mldsa87.verify(signer.publicKey, message, signature)) throw new Error('signature did not verify')

console.log('ok')
```

## Python

`pip install knishio-kcore` (Python 3.11 or later; wheels for Linux glibc and musl on x86-64 and
arm64, macOS 11 or later, and Windows x64).

<!-- example: KnishIO-Kcore-Python/examples/quickstart.py -->
```python
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
from knishio_kcore import mldsa87, mlkem1024

# Seal a message to a public key, open it with the secret key.
keys = mlkem1024.generate()
sealed = mlkem1024.seal(keys.public_key, b'hello, post-quantum world', aad=b'header')
assert mlkem1024.open(keys.secret_key, sealed, aad=b'header') == b'hello, post-quantum world'

# Sign a message, verify the signature.
signer = mldsa87.generate()
signature = mldsa87.sign(signer.secret_key, b'a message to sign')
assert mldsa87.verify(signer.public_key, b'a message to sign', signature)
assert not mldsa87.verify(signer.public_key, b'another message', signature)

print('ok')
```

## PHP

`composer require wishknish/knishio-kcore` (PHP 8.2 or later with the FFI extension; under
php-fpm, enable FFI with `ffi.enable=true` or preload the library).

<!-- example: KnishIO-Kcore-PHP/examples/quickstart.php -->
```php
<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

require __DIR__ . '/../vendor/autoload.php';

use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;

// Seal a message to a recipient's ML-KEM-1024 public key; only the secret key opens it.
$recipient = MlKem1024::generate();
$sealed = MlKem1024::seal( $recipient->publicKey, 'hello, post-quantum world', 'greeting-v1' );
$opened = MlKem1024::open( $recipient->secretKey, $sealed, 'greeting-v1' );

// Sign it with ML-DSA-87 and verify the signature.
$signer = MlDsa87::generate();
$signature = MlDsa87::sign( $signer->secretKey, $opened );
$valid = MlDsa87::verify( $signer->publicKey, $opened, $signature );

if ( $opened !== 'hello, post-quantum world' || !$valid ) {
  fwrite( STDERR, "quickstart failed\n" );
  exit( 1 );
}
echo "ok\n";
```

## Rust

`cargo add knishio-kcore`. The crate compiles the kcore source it vendors (a C compiler is
needed), with BearSSL's constant-time AES-256-GCM in place of OpenSSL. To
link an official release package instead, set `KNISHIO_KCORE_DIR` to the extracted package for
your target.

<!-- example: KnishIO-Client-Rust/kcore/examples/quickstart.rs -->
```rust
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! Knish.IO Crypto Core quick start in Rust: seal and open a message with ML-KEM-1024, then sign
//! and verify it with ML-DSA-87. Run: cargo run --example quickstart
use knishio_kcore::{mldsa87, mlkem1024, Error};

fn main() -> Result<(), Error> {
    let message = b"hello, post-quantum world";
    let aad = b"message-type: greeting";

    // Recipient: a key pair. Sender: seal to the public key. Recipient: open with the secret key.
    let recipient = mlkem1024::generate()?;
    let sealed = mlkem1024::seal(&recipient.public_key, message, aad)?;
    let opened = mlkem1024::open(&recipient.secret_key, &sealed, aad)?;
    assert_eq!(opened, message);

    // Signer: a key pair and a signature. Anyone with the public key: verify.
    let signer = mldsa87::generate()?;
    let signature = mldsa87::sign(&signer.secret_key, message, b"")?;
    assert!(mldsa87::verify(
        &signer.public_key,
        message,
        &signature,
        b""
    )?);

    println!("ok");
    Ok(())
}
```

## Java and Android

Maven `io.knish:knishio-kcore:<version>` (Java 17 or later; Linux glibc and musl on x86-64 and arm64,
macOS, Windows x64). On Android use `io.knish:knishio-kcore-android:<version>` (arm64-v8a, minSdk 31);
the API is the same.

<!-- example: KnishIO-Kcore-JVM/examples/Quickstart.java -->
```java
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//
// Quick start: seal a message to an ML-KEM-1024 key and open it, then sign and verify with
// ML-DSA-87. Prints "ok".
//   java -cp knishio-kcore-0.5.0.jar examples/Quickstart.java
import io.knish.kcore.KeyPair;
import io.knish.kcore.MlDsa87;
import io.knish.kcore.MlKem1024;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class Quickstart {
  public static void main(String[] args) {
    byte[] message = "hello, post-quantum world".getBytes(StandardCharsets.UTF_8);
    byte[] aad = "message-type: greeting".getBytes(StandardCharsets.UTF_8);

    // The recipient generates a key pair and publishes the public key.
    KeyPair recipient = MlKem1024.generate();
    // Anyone with the public key seals a message to it.
    byte[] sealed = MlKem1024.seal(recipient.publicKey(), message, aad);
    // Only the secret key opens it; a changed byte or different aad throws KcoreException (REJECTED).
    byte[] opened = MlKem1024.open(recipient.secretKey(), sealed, aad);

    KeyPair signer = MlDsa87.generate();
    byte[] signature = MlDsa87.sign(signer.secretKey(), message);
    boolean valid = MlDsa87.verify(signer.publicKey(), message, signature);

    if (!Arrays.equals(opened, message) || !valid) {
      throw new AssertionError("quick start failed");
    }
    System.out.println("ok");
  }
}
```

## Next

- `MIGRATION.md`: replacing RSA and elliptic-curve operations, sizes, behaviour that differs.
- `SECURITY-NOTES.md`: keys, limits, randomness, platforms and what is not provided.
- `API-SPEC.md`: the contract of every call and the sealed-message format.
