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
