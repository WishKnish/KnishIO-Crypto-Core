/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 WishKnish Corp. */
/*
 * kcore.hpp: header-only C++17 interface to kcore (since 0.5.0). Link the C library as usual
 * (KnishIO::kcore or KnishIO::kcore-static, or -lkcore); this header adds no symbols of its own.
 *
 * Every function either returns its result or throws kcore::error:
 *   errc::bad_argument  the arguments were checked here and refused (wrong length, out of range);
 *   errc::rejected      kcore returned -1 (a message that does not open, a refused key, a failed
 *                       random source).
 * mldsa87::verify returns false for a bad signature and for a public key or signature of the wrong
 * length; it throws only for a context longer than 255 bytes. Randomness always comes from inside
 * kcore; the deterministic and seeded calls live in kcore::advanced (test vectors, interoperability).
 * Buffers this header allocates for secrets it does not return are wiped before they are freed.
 */
#ifndef KCORE_HPP
#define KCORE_HPP

#include "kcore.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace kcore {

using bytes = std::vector<std::uint8_t>;

enum class errc : std::uint8_t { bad_argument, rejected };

class error : public std::runtime_error {
public:
    error(errc code, const std::string &what) : std::runtime_error(what), code_(code) {}
    errc code() const noexcept { return code_; }

private:
    errc code_;
};

struct key_pair {
    bytes public_key;
    bytes secret_key;
};

namespace detail {

inline void wipe(void *p, std::size_t n) noexcept {
    volatile std::uint8_t *v = static_cast<volatile std::uint8_t *>(p);
    for (std::size_t i = 0; i < n; i++) v[i] = 0;
}

inline void wipe(bytes &b) noexcept {
    if (!b.empty()) wipe(b.data(), b.size());
}

[[noreturn]] inline void bad_argument(const std::string &what) { throw error(errc::bad_argument, what); }

inline void check(int rc, const char *fn) {
    if (rc != 0) throw error(errc::rejected, std::string(fn) + " rejected its arguments");
}

inline void need(const bytes &b, std::size_t n, const char *name) {
    if (b.size() != n) bad_argument(std::string(name) + " must be " + std::to_string(n) + " bytes");
}

inline void at_most(const bytes &b, std::size_t n, const char *name) {
    if (b.size() > n) bad_argument(std::string(name) + " must be at most " + std::to_string(n) + " bytes");
}

/* NULL for an empty buffer, so kcore's "a pointer may be NULL only when its length is 0" holds. */
inline const std::uint8_t *ptr(const bytes &b) noexcept { return b.empty() ? nullptr : b.data(); }

inline void context(const bytes &ctx) { at_most(ctx, KCORE_MLDSA_CTX_MAX, "context"); }

struct kem {
    std::size_t pk, sk, ct, overhead;
    int (*generate)(std::uint8_t *, std::uint8_t *);
    int (*seal)(const std::uint8_t *, const std::uint8_t *, std::size_t, const std::uint8_t *, std::size_t,
                std::uint8_t *);
    int (*open)(const std::uint8_t *, const std::uint8_t *, std::size_t, const std::uint8_t *, std::size_t,
                std::uint8_t *);
    int (*keypair)(const std::uint8_t *, std::uint8_t *, std::uint8_t *);
    int (*encaps)(const std::uint8_t *, const std::uint8_t *, std::uint8_t *, std::uint8_t *);
    int (*decaps)(const std::uint8_t *, const std::uint8_t *, std::uint8_t *);
};

inline const kem &kem1024() {
    static const kem k{KCORE_MLKEM1024_PK,   KCORE_MLKEM1024_SK,   KCORE_MLKEM1024_CT,
                       KCORE_MLKEM1024_SEAL_OVERHEAD,
                       kcore_mlkem1024_generate, kcore_mlkem1024_seal, kcore_mlkem1024_open,
                       kcore_mlkem1024_keypair, kcore_mlkem1024_encaps, kcore_mlkem1024_decaps};
    return k;
}

inline const kem &kem768() {
    static const kem k{KCORE_MLKEM768_PK,   KCORE_MLKEM768_SK,   KCORE_MLKEM768_CT,
                       KCORE_MLKEM768_SEAL_OVERHEAD,
                       kcore_mlkem768_generate, kcore_mlkem768_seal, kcore_mlkem768_open,
                       kcore_mlkem768_keypair, kcore_mlkem768_encaps, kcore_mlkem768_decaps};
    return k;
}

inline const kem &kem_set(int set) {
    if (set == 1024) return kem1024();
    if (set == 768) return kem768();
    bad_argument("parameter set must be 1024 or 768");
}

inline key_pair generate(const kem &k) {
    key_pair kp{bytes(k.pk), bytes(k.sk)};
    const int rc = k.generate(kp.public_key.data(), kp.secret_key.data());
    if (rc != 0) wipe(kp.secret_key);
    check(rc, "kcore_mlkem_generate");
    return kp;
}

inline bytes seal(const kem &k, const bytes &public_key, const bytes &plaintext, const bytes &aad) {
    need(public_key, k.pk, "public_key");
    at_most(plaintext, KCORE_AEAD_MAX, "plaintext");
    at_most(aad, KCORE_AEAD_MAX, "aad");
    bytes out(plaintext.size() + k.overhead);
    check(k.seal(public_key.data(), ptr(aad), aad.size(), ptr(plaintext), plaintext.size(), out.data()),
          "kcore_mlkem_seal");
    return out;
}

inline bytes open(const kem &k, const bytes &secret_key, const bytes &sealed, const bytes &aad) {
    need(secret_key, k.sk, "secret_key");
    if (sealed.size() < k.overhead) bad_argument("sealed is shorter than the sealed-message overhead");
    at_most(sealed, KCORE_AEAD_MAX + k.overhead, "sealed");
    at_most(aad, KCORE_AEAD_MAX, "aad");
    bytes pt(sealed.size() - k.overhead);
    /* kcore_*_open never writes a byte to pt on failure; an empty plaintext still needs a pointer. */
    std::uint8_t one = 0;
    const int rc = k.open(secret_key.data(), ptr(aad), aad.size(), sealed.data(), sealed.size(),
                          pt.empty() ? &one : pt.data());
    check(rc, "kcore_mlkem_open");
    return pt;
}

} // namespace detail

/* len 1..KCORE_RANDOM_MAX bytes from kcore's random source. */
inline bytes random(std::size_t n) {
    if (n < 1 || n > KCORE_RANDOM_MAX) detail::bad_argument("n must be in 1..1048576");
    bytes out(n);
    detail::check(kcore_random(out.data(), n), "kcore_random");
    return out;
}

/* SHAKE256(data) truncated to out_len bytes (1..1048576). */
inline bytes shake256(const bytes &data, std::size_t out_len) {
    if (out_len < 1 || out_len > 1048576u) detail::bad_argument("out_len must be in 1..1048576");
    bytes out(out_len);
    detail::check(kcore_shake256(detail::ptr(data), data.size(), out.data(), out_len), "kcore_shake256");
    return out;
}

/* ML-KEM-1024 sealed messages: KEM ciphertext || IV || AES-256-GCM ciphertext || tag. */
namespace mlkem1024 {
inline key_pair generate() { return detail::generate(detail::kem1024()); }
inline bytes seal(const bytes &public_key, const bytes &plaintext, const bytes &aad = {}) {
    return detail::seal(detail::kem1024(), public_key, plaintext, aad);
}
inline bytes open(const bytes &secret_key, const bytes &sealed, const bytes &aad = {}) {
    return detail::open(detail::kem1024(), secret_key, sealed, aad);
}
} // namespace mlkem1024

/* ML-KEM-768, the step-back parameter set; same format with its sizes. */
namespace mlkem768 {
inline key_pair generate() { return detail::generate(detail::kem768()); }
inline bytes seal(const bytes &public_key, const bytes &plaintext, const bytes &aad = {}) {
    return detail::seal(detail::kem768(), public_key, plaintext, aad);
}
inline bytes open(const bytes &secret_key, const bytes &sealed, const bytes &aad = {}) {
    return detail::open(detail::kem768(), secret_key, sealed, aad);
}
} // namespace mlkem768

/* ML-DSA-87 (FIPS 204), pure variant; sign is hedged with randomness from inside kcore. */
namespace mldsa87 {
inline key_pair generate() {
    key_pair kp{bytes(KCORE_MLDSA87_PK), bytes(KCORE_MLDSA87_SK)};
    const int rc = kcore_mldsa87_generate(kp.public_key.data(), kp.secret_key.data());
    if (rc != 0) detail::wipe(kp.secret_key);
    detail::check(rc, "kcore_mldsa87_generate");
    return kp;
}
inline bytes sign(const bytes &secret_key, const bytes &message, const bytes &context = {}) {
    detail::need(secret_key, KCORE_MLDSA87_SK, "secret_key");
    detail::context(context);
    bytes sig(KCORE_MLDSA87_SIG);
    detail::check(kcore_mldsa87_sign_hedged(secret_key.data(), detail::ptr(message), message.size(),
                                            detail::ptr(context), context.size(), sig.data()),
                  "kcore_mldsa87_sign_hedged");
    return sig;
}
inline bool verify(const bytes &public_key, const bytes &message, const bytes &signature,
                   const bytes &context = {}) {
    detail::context(context);
    if (public_key.size() != KCORE_MLDSA87_PK || signature.size() != KCORE_MLDSA87_SIG) return false;
    return kcore_mldsa87_verify(public_key.data(), detail::ptr(message), message.size(), detail::ptr(context),
                                context.size(), signature.data()) == 0;
}
} // namespace mldsa87

/* AES-256-GCM with a random 96-bit IV generated inside kcore: IV || ciphertext || tag. Because the
 * IV is random, NIST SP 800-38D section 8.3 limits one key to 2^32 seal calls; the caller counts. */
namespace aes256gcm {
inline bytes seal(const bytes &key, const bytes &plaintext, const bytes &aad = {}) {
    detail::need(key, KCORE_AES256_KEY, "key");
    detail::at_most(plaintext, KCORE_AEAD_MAX, "plaintext");
    detail::at_most(aad, KCORE_AEAD_MAX, "aad");
    bytes out(plaintext.size() + KCORE_GCM_IV + KCORE_GCM_TAG);
    detail::check(kcore_aes256gcm_seal(key.data(), detail::ptr(aad), aad.size(), detail::ptr(plaintext),
                                       plaintext.size(), out.data()),
                  "kcore_aes256gcm_seal");
    return out;
}
inline bytes open(const bytes &key, const bytes &sealed, const bytes &aad = {}) {
    constexpr std::size_t overhead = KCORE_GCM_IV + KCORE_GCM_TAG;
    detail::need(key, KCORE_AES256_KEY, "key");
    if (sealed.size() < overhead) detail::bad_argument("sealed must be at least 28 bytes");
    detail::at_most(sealed, KCORE_AEAD_MAX + overhead, "sealed");
    detail::at_most(aad, KCORE_AEAD_MAX, "aad");
    bytes pt(sealed.size() - overhead);
    std::uint8_t one = 0;
    detail::check(kcore_aes256gcm_open(key.data(), detail::ptr(aad), aad.size(), sealed.data(), sealed.size(),
                                       pt.empty() ? &one : pt.data()),
                  "kcore_aes256gcm_open");
    return pt;
}
} // namespace aes256gcm

/* 0 default build, 1 FIPS build, -1 FIPS build without its provider. */
inline int fips_mode() noexcept { return kcore_fips_mode(); }
/* Approved-service indicator of this thread's last kcore call: 1, 0, or -1 (no indicator). */
inline int last_indicator() noexcept { return kcore_last_indicator(); }
inline std::string module_info() {
    std::array<char, KCORE_MODULE_INFO_MAX> buf{};
    detail::check(kcore_module_info(buf.data(), buf.size()), "kcore_module_info");
    return std::string(buf.data());
}
/* The kcore version this header was written for (KCORE_VERSION_STRING). */
inline std::string version() { return KCORE_VERSION_STRING; }
inline int abi_version() noexcept { return kcore_abi_version(); }

/* Seeded and deterministic calls: known-answer tests, interoperability with existing keys and
 * signatures, and the WOTS+ functions of the Knish.IO ledger. Reusing a seed, coins or rnd value
 * breaks the security of these schemes; use the functions above for anything else. */
namespace advanced {
struct encaps_result {
    bytes cipher_text;
    bytes shared_secret;
};

inline key_pair mlkem_keypair(int set, const bytes &seed) {
    const detail::kem &k = detail::kem_set(set);
    detail::need(seed, KCORE_MLKEM_SEED, "seed");
    key_pair kp{bytes(k.pk), bytes(k.sk)};
    const int rc = k.keypair(seed.data(), kp.public_key.data(), kp.secret_key.data());
    if (rc != 0) detail::wipe(kp.secret_key);
    detail::check(rc, "kcore_mlkem_keypair");
    return kp;
}

inline encaps_result mlkem_encaps(int set, const bytes &public_key, const bytes &coins) {
    const detail::kem &k = detail::kem_set(set);
    detail::need(public_key, k.pk, "public_key");
    detail::need(coins, KCORE_MLKEM_COINS, "coins");
    encaps_result r{bytes(k.ct), bytes(KCORE_MLKEM_SS)};
    const int rc = k.encaps(public_key.data(), coins.data(), r.cipher_text.data(), r.shared_secret.data());
    if (rc != 0) detail::wipe(r.shared_secret);
    detail::check(rc, "kcore_mlkem_encaps");
    return r;
}

inline bytes mlkem_decaps(int set, const bytes &cipher_text, const bytes &secret_key) {
    const detail::kem &k = detail::kem_set(set);
    detail::need(cipher_text, k.ct, "cipher_text");
    detail::need(secret_key, k.sk, "secret_key");
    bytes ss(KCORE_MLKEM_SS);
    detail::check(k.decaps(cipher_text.data(), secret_key.data(), ss.data()), "kcore_mlkem_decaps");
    return ss;
}

inline key_pair mldsa87_keypair(const bytes &seed) {
    detail::need(seed, KCORE_MLDSA_SEED, "seed");
    key_pair kp{bytes(KCORE_MLDSA87_PK), bytes(KCORE_MLDSA87_SK)};
    const int rc = kcore_mldsa87_keypair(seed.data(), kp.public_key.data(), kp.secret_key.data());
    if (rc != 0) detail::wipe(kp.secret_key);
    detail::check(rc, "kcore_mldsa87_keypair");
    return kp;
}

/* rnd: 32 fresh random bytes (hedged) or 32 zero bytes (the FIPS 204 deterministic variant). */
inline bytes mldsa87_sign(const bytes &secret_key, const bytes &message, const bytes &rnd,
                          const bytes &context = {}) {
    detail::need(secret_key, KCORE_MLDSA87_SK, "secret_key");
    detail::need(rnd, KCORE_MLDSA_RND, "rnd");
    detail::context(context);
    bytes sig(KCORE_MLDSA87_SIG);
    detail::check(kcore_mldsa87_sign(secret_key.data(), detail::ptr(message), message.size(),
                                     detail::ptr(context), context.size(), rnd.data(), sig.data()),
                  "kcore_mldsa87_sign");
    return sig;
}

/* Advances counts.size() WOTS+ chains of 128 hex characters each; counts 0..64, 1..64 chains. */
inline std::string chains_hex(const std::string &chunks, const std::vector<int> &counts) {
    if (counts.empty() || counts.size() > 64 || chunks.size() != 128 * counts.size()) {
        detail::bad_argument("chunks must hold 128 characters per count (1..64 chains)");
    }
    std::string work = chunks;
    detail::check(kcore_chains_hex(&work[0], counts.data(), counts.size(), 4), "kcore_chains_hex");
    return work;
}

inline std::string wots_address(const std::string &key_hex2048) {
    if (key_hex2048.size() != 2048) detail::bad_argument("key must be 2048 hex characters");
    std::string address(64, '\0');
    detail::check(kcore_wots_address(key_hex2048.data(), &address[0]), "kcore_wots_address");
    return address;
}

inline std::string wots_address_v2(const std::string &key_hex8192) {
    if (key_hex8192.size() != 8192) detail::bad_argument("key must be 8192 hex characters");
    std::string address(64, '\0');
    detail::check(kcore_wots_address_v2(key_hex8192.data(), &address[0]), "kcore_wots_address_v2");
    return address;
}
} // namespace advanced

} // namespace kcore

#endif /* KCORE_HPP */
