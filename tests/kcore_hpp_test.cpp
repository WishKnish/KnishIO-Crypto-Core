// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//
// kcore_hpp_test: kcore.hpp against the C library. Round trips (both ML-KEM sets, AES-256-GCM,
// ML-DSA-87; empty and non-empty associated data; empty and 1 MiB plaintexts), tampering (one bit
// in the KEM ciphertext, IV, body and tag, the wrong aad, a truncated message), argument errors,
// randomness and introspection; since 0.6.0 SHA-2, HMAC/HKDF-SHA-384, the ML-KEM key checks, LMS
// refusal and P-384 (an agreement, or a refusal in a build without P-384). Prints "HPPTEST ok <n>"
// (exit 0) or "HPPTEST FAIL <what>" (exit 1).
#include "kcore.hpp"

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>

namespace {

int checks = 0;

void expect(bool ok, const std::string &what) {
    checks++;
    if (!ok) {
        std::printf("HPPTEST FAIL %s\n", what.c_str());
        std::exit(1);
    }
}

void expect_error(kcore::errc want, const std::function<void()> &fn, const std::string &what) {
    checks++;
    try {
        fn();
    } catch (const kcore::error &e) {
        if (e.code() == want) return;
        std::printf("HPPTEST FAIL %s (wrong error code)\n", what.c_str());
        std::exit(1);
    }
    std::printf("HPPTEST FAIL %s (no error)\n", what.c_str());
    std::exit(1);
}

kcore::bytes text(const std::string &s) { return kcore::bytes(s.begin(), s.end()); }

using generate_fn = kcore::key_pair (*)();
using seal_fn = kcore::bytes (*)(const kcore::bytes &, const kcore::bytes &, const kcore::bytes &);
using open_fn = kcore::bytes (*)(const kcore::bytes &, const kcore::bytes &, const kcore::bytes &);

void kem(const std::string &name, generate_fn generate, seal_fn seal, open_fn open, std::size_t pk_len,
         std::size_t sk_len, std::size_t ct_len, std::size_t overhead) {
    const kcore::key_pair kp = generate();
    expect(kp.public_key.size() == pk_len && kp.secret_key.size() == sk_len, name + " key sizes");
    const kcore::bytes msg = text("kcore.hpp round trip");
    const kcore::bytes aad = text("kcore.hpp aad");

    for (const kcore::bytes &a : {kcore::bytes{}, aad}) {
        const kcore::bytes sealed = seal(kp.public_key, msg, a);
        expect(sealed.size() == msg.size() + overhead, name + " sealed length");
        expect(open(kp.secret_key, sealed, a) == msg, name + " round trip");
    }
    const kcore::bytes empty_sealed = seal(kp.public_key, {}, {});
    expect(empty_sealed.size() == overhead && open(kp.secret_key, empty_sealed, {}).empty(), name + " empty");
    const kcore::bytes big(std::size_t{1} << 20U, 0x5a);
    expect(open(kp.secret_key, seal(kp.public_key, big, aad), aad) == big, name + " 1 MiB");

    const kcore::bytes sealed = seal(kp.public_key, msg, aad);
    expect(sealed != seal(kp.public_key, msg, aad), name + " two seals differ");
    const std::size_t positions[] = {0, ct_len, ct_len + 12, sealed.size() - 1};
    const char *parts[] = {"KEM ciphertext", "IV", "body", "tag"};
    for (int i = 0; i < 4; i++) {
        kcore::bytes bad = sealed;
        bad[positions[i]] ^= 1U;
        expect_error(kcore::errc::rejected, [&] { open(kp.secret_key, bad, aad); },
                     name + " tampered " + parts[i]);
    }
    expect_error(kcore::errc::rejected, [&] { open(kp.secret_key, sealed, text("other aad")); }, name + " wrong aad");
    kcore::bytes cut(sealed.begin(), sealed.end() - 1);
    expect_error(kcore::errc::rejected, [&] { open(kp.secret_key, cut, aad); }, name + " truncated");
    const kcore::key_pair other = generate();
    expect_error(kcore::errc::rejected, [&] { open(other.secret_key, sealed, aad); }, name + " wrong key");

    expect_error(kcore::errc::bad_argument, [&] { seal(kcore::bytes(pk_len - 1), msg, {}); }, name + " short pk");
    expect_error(kcore::errc::bad_argument, [&] { open(kcore::bytes(sk_len + 1), sealed, aad); }, name + " long sk");
    expect_error(kcore::errc::bad_argument, [&] { open(kp.secret_key, kcore::bytes(overhead - 1), {}); },
                 name + " shorter than overhead");
}

int run() {
    // T6 introspection.
    expect(kcore::version() == "0.6.0", "version");
    expect(kcore::abi_version() == 1, "abi version");
    expect(kcore::fips_mode() == 0, "fips mode");
    (void)kcore::shake256({}, 32);
    expect(kcore::last_indicator() == -1, "last indicator");
    // KCORE_EXPECT_BUILD is the build CMake chose (native or portable).
    expect(kcore::module_info().rfind("kcore " KCORE_EXPECT_BUILD ": mlkem-native ", 0) == 0, "module info");

    // SHAKE-256 known answer (SHAKE256(""), 32 bytes) and limits.
    const kcore::bytes empty32 = kcore::shake256({}, 32);
    static const char want[] = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
    std::string got;
    for (const std::uint8_t v : empty32) {
        char two[3];
        std::snprintf(two, sizeof two, "%02x", v);
        got += two;
    }
    expect(got == want, "shake256 empty");
    expect_error(kcore::errc::bad_argument, [] { kcore::shake256({}, 0); }, "shake256 outLen 0");

    // T2-T4 for both ML-KEM sets.
    kem("mlkem1024", kcore::mlkem1024::generate, kcore::mlkem1024::seal, kcore::mlkem1024::open, KCORE_MLKEM1024_PK,
        KCORE_MLKEM1024_SK, KCORE_MLKEM1024_CT, KCORE_MLKEM1024_SEAL_OVERHEAD);
    kem("mlkem768", kcore::mlkem768::generate, kcore::mlkem768::seal, kcore::mlkem768::open, KCORE_MLKEM768_PK,
        KCORE_MLKEM768_SK, KCORE_MLKEM768_CT, KCORE_MLKEM768_SEAL_OVERHEAD);

    // AES-256-GCM.
    const kcore::bytes key = kcore::random(32);
    const kcore::bytes msg = text("aes round trip");
    const kcore::bytes aad = text("aes aad");
    const kcore::bytes sealed = kcore::aes256gcm::seal(key, msg, aad);
    expect(sealed.size() == msg.size() + 28, "aes sealed length");
    expect(kcore::aes256gcm::open(key, sealed, aad) == msg, "aes round trip");
    expect(kcore::aes256gcm::open(key, kcore::aes256gcm::seal(key, {}), {}).empty(), "aes empty");
    expect(sealed != kcore::aes256gcm::seal(key, msg, aad), "aes two seals differ");
    for (const std::size_t at : {std::size_t{0}, std::size_t{12}, sealed.size() - 1}) {
        kcore::bytes bad = sealed;
        bad[at] ^= 1U;
        expect_error(kcore::errc::rejected, [&] { kcore::aes256gcm::open(key, bad, aad); }, "aes tampered");
    }
    expect_error(kcore::errc::rejected, [&] { kcore::aes256gcm::open(key, sealed, {}); }, "aes wrong aad");
    expect_error(kcore::errc::bad_argument, [&] { kcore::aes256gcm::seal(kcore::bytes(31), msg); }, "aes key 31");
    expect_error(kcore::errc::bad_argument, [&] { kcore::aes256gcm::open(key, kcore::bytes(27)); }, "aes input 27");

    // ML-DSA-87.
    const kcore::key_pair kp = kcore::mldsa87::generate();
    expect(kp.public_key.size() == KCORE_MLDSA87_PK && kp.secret_key.size() == KCORE_MLDSA87_SK, "mldsa sizes");
    const kcore::bytes ctx = text("kcore.hpp context");
    const kcore::bytes sig = kcore::mldsa87::sign(kp.secret_key, msg, ctx);
    expect(sig.size() == KCORE_MLDSA87_SIG, "mldsa signature size");
    expect(kcore::mldsa87::verify(kp.public_key, msg, sig, ctx), "mldsa verify");
    expect(!kcore::mldsa87::verify(kp.public_key, text("other"), sig, ctx), "mldsa changed message");
    expect(!kcore::mldsa87::verify(kp.public_key, msg, sig), "mldsa wrong context");
    expect(!kcore::mldsa87::verify(kp.public_key, msg, kcore::bytes(sig.begin(), sig.end() - 1), ctx),
           "mldsa short signature is false");
    expect(!kcore::mldsa87::verify(kcore::bytes(10), msg, sig, ctx), "mldsa short key is false");
    expect(sig != kcore::mldsa87::sign(kp.secret_key, msg, ctx), "mldsa hedged signatures differ");
    const kcore::bytes empty_sig = kcore::mldsa87::sign(kp.secret_key, {});
    expect(kcore::mldsa87::verify(kp.public_key, {}, empty_sig), "mldsa empty message");
    expect_error(kcore::errc::bad_argument, [&] { kcore::mldsa87::sign(kp.secret_key, msg, kcore::bytes(256)); },
                 "mldsa context 256");
    expect_error(kcore::errc::bad_argument, [&] { kcore::mldsa87::verify(kp.public_key, msg, sig, kcore::bytes(256)); },
                 "mldsa verify context 256");

    // T4/T5 randomness.
    expect(kcore::random(32) != kcore::random(32), "random differs");
    expect_error(kcore::errc::bad_argument, [] { kcore::random(0); }, "random 0");
    expect_error(kcore::errc::bad_argument, [] { kcore::random(KCORE_RANDOM_MAX + 1); }, "random max+1");

    // advanced: a deterministic signature is reproducible and verifies.
    const kcore::bytes seed(32, 7);
    const kcore::key_pair dkp = kcore::advanced::mldsa87_keypair(seed);
    expect(dkp.public_key == kcore::advanced::mldsa87_keypair(seed).public_key, "advanced keypair reproducible");
    const kcore::bytes zero(32, 0);
    const kcore::bytes d1 = kcore::advanced::mldsa87_sign(dkp.secret_key, msg, zero);
    expect(d1 == kcore::advanced::mldsa87_sign(dkp.secret_key, msg, zero), "advanced deterministic signature");
    expect(kcore::mldsa87::verify(dkp.public_key, msg, d1), "advanced signature verifies");
    expect_error(kcore::errc::bad_argument, [] { kcore::advanced::mlkem_keypair(512, kcore::bytes(64)); },
                 "advanced bad set");
    const kcore::key_pair kk = kcore::advanced::mlkem_keypair(1024, kcore::bytes(64, 1));
    const auto enc = kcore::advanced::mlkem_encaps(1024, kk.public_key, kcore::bytes(32, 2));
    expect(kcore::advanced::mlkem_decaps(1024, enc.cipher_text, kk.secret_key) == enc.shared_secret,
           "advanced encaps/decaps");

    // 0.6.0: SHA-2, HMAC, HKDF, ML-KEM key checks, LMS, P-384.
    const kcore::bytes abc = text("abc");
    expect(kcore::sha256(abc).size() == 32 && kcore::sha384(abc).size() == 48, "sha2 sizes");
    expect(kcore::sha384(abc)[0] == 0xcb && kcore::sha256(abc)[0] == 0xba, "sha2 known answers");
    expect(kcore::hmac_sha384(kcore::bytes(16, 1), abc).size() == 48, "hmac size");
    expect(kcore::hkdf_sha384(kcore::bytes(16, 1), 42) == kcore::hkdf_sha384(kcore::bytes(16, 1), 42, kcore::bytes(48, 0)),
           "hkdf default salt");
    expect_error(kcore::errc::bad_argument, [] { kcore::hkdf_sha384(kcore::bytes(16), 0); }, "hkdf length 0");
    expect_error(kcore::errc::bad_argument, [] { kcore::hkdf_sha384(kcore::bytes(16), KCORE_HKDF_SHA384_MAX + 1); },
                 "hkdf length max+1");
    const kcore::bytes dk = kcore::pbkdf2_hmac_sha256(text("correct horse battery staple"), text("0123456789abcdef"),
                                                      1000, 32);
    expect(dk.size() == 32 && dk[0] == 0xca && dk[31] == 0x52, "pbkdf2 known answer");
    expect_error(kcore::errc::bad_argument,
                 [] { kcore::pbkdf2_hmac_sha256(text("pw"), text("0123456789abcdef"), 0, 32); }, "pbkdf2 iter 0");
    expect_error(kcore::errc::bad_argument,
                 [] { kcore::pbkdf2_hmac_sha256(text("pw"), text("0123456789abcdef"), 1000, 0); }, "pbkdf2 out 0");
    expect_error(kcore::errc::bad_argument,
                 [] {
                     kcore::pbkdf2_hmac_sha256(text("pw"), text("0123456789abcdef"), 1000, KCORE_PBKDF2_MAX_OUT + 1);
                 },
                 "pbkdf2 out max+1");
    const kcore::key_pair k1024 = kcore::mlkem1024::generate();
    const kcore::key_pair k768 = kcore::mlkem768::generate();
    expect(kcore::mlkem1024::check_public_key(k1024.public_key) && kcore::mlkem1024::check_secret_key(k1024.secret_key),
           "mlkem1024 key checks");
    expect(kcore::mlkem768::check_public_key(k768.public_key) && kcore::mlkem768::check_secret_key(k768.secret_key),
           "mlkem768 key checks");
    expect(!kcore::mlkem1024::check_public_key(k768.public_key), "mlkem1024 check of a 768 key is false");
    expect(!kcore::lms::verify(kcore::bytes(56), abc, kcore::bytes(1292)), "lms garbage is false");
    bool have_p384 = true;
    kcore::key_pair p1, p2;
    try {
        p1 = kcore::p384::generate();
        p2 = kcore::p384::generate();
    } catch (const kcore::error &e) {
        expect(e.code() == kcore::errc::rejected, "p384 absent is rejected");
        have_p384 = false;
    }
    if (have_p384) {
        expect(kcore::p384::check_public_key(p1.public_key), "p384 check");
        expect(kcore::p384::ecdh(p1.secret_key, p2.public_key) == kcore::p384::ecdh(p2.secret_key, p1.public_key),
               "p384 agreement");
    }
    expect(!kcore::p384::check_public_key(kcore::bytes(97, 0)), "p384 zero point is false");

    std::printf("HPPTEST ok %d\n", checks);
    return 0;
}

} // namespace

int main() {
    try {
        return run();
    } catch (const std::exception &e) {
        std::printf("HPPTEST FAIL unexpected exception: %s\n", e.what());
        return 1;
    } catch (...) {
        std::printf("HPPTEST FAIL unexpected exception\n");
        return 1;
    }
}
