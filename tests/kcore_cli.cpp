// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//
// kcore_cli_cpp: the C++ lane of the cross-binding matrix, through kcore.hpp only (no kcore_* call
// appears here). Same commands, files and exit codes as tests/kcore_cli.c: binary arguments are
// paths of files holding lowercase hex ("-" = empty); one output line; exit 0, 3 "REJECTED"
// (kcore::errc::rejected) or 2 "BADARG" (kcore::errc::bad_argument or malformed input).
// Never part of a release package.
#include "kcore.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace {

[[noreturn]] void badarg() {
    std::cout << "BADARG\n";
    std::exit(2);
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

kcore::bytes read_hex(const std::string &path) {
    if (path == "-") return {};
    std::ifstream f(path, std::ios::binary);
    if (!f) badarg();
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
    if (text.size() % 2 != 0) badarg();
    kcore::bytes out(text.size() / 2);
    for (std::size_t i = 0; i < out.size(); i++) {
        const int hi = hexval(text[2 * i]);
        const int lo = hexval(text[(2 * i) + 1]);
        if (hi < 0 || lo < 0) badarg();
        out[i] = static_cast<std::uint8_t>((static_cast<unsigned>(hi) << 4U) | static_cast<unsigned>(lo));
    }
    return out;
}

std::string hex(const kcore::bytes &b) {
    static const char digits[] = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (const std::uint8_t v : b) {
        s.push_back(digits[v >> 4U]);
        s.push_back(digits[v & 15U]);
    }
    return s;
}

std::size_t number(const std::string &s, std::size_t lo, std::size_t hi) {
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos || s.size() > 12) badarg();
    const std::size_t v = std::stoull(s);
    if (v < lo || v > hi) badarg();
    return v;
}

int kem_set(const std::string &s) {
    if (s == "1024") return 1024;
    if (s == "768") return 768;
    badarg();
}

void expect_args(int argc, int n) {
    if (argc != n) badarg();
}

int run(int argc, char **argv) {
    if (argc < 2) badarg();
    const std::string cmd = argv[1];
    auto arg = [&](int i) { return std::string(argv[i]); };

    if (cmd == "version") {
        expect_args(argc, 2);
        std::cout << kcore::version() << ' ' << kcore::fips_mode() << ' ' << kcore::abi_version() << '\n';
    } else if (cmd == "random") {
        expect_args(argc, 3);
        std::cout << hex(kcore::random(number(arg(2), 0, 1U << 30U))) << '\n';
    } else if (cmd == "shake256") {
        expect_args(argc, 4);
        std::cout << hex(kcore::shake256(read_hex(arg(2)), number(arg(3), 0, 1U << 30U))) << '\n';
    } else if (cmd == "mlkem-generate") {
        expect_args(argc, 3);
        const kcore::key_pair kp =
            kem_set(arg(2)) == 1024 ? kcore::mlkem1024::generate() : kcore::mlkem768::generate();
        std::cout << hex(kp.public_key) << ' ' << hex(kp.secret_key) << '\n';
    } else if (cmd == "mlkem-seal") {
        expect_args(argc, 6);
        const int set = kem_set(arg(2));
        const kcore::bytes pk = read_hex(arg(3)), pt = read_hex(arg(4)), aad = read_hex(arg(5));
        std::cout << hex(set == 1024 ? kcore::mlkem1024::seal(pk, pt, aad) : kcore::mlkem768::seal(pk, pt, aad))
                  << '\n';
    } else if (cmd == "mlkem-open") {
        expect_args(argc, 6);
        const int set = kem_set(arg(2));
        const kcore::bytes sk = read_hex(arg(3)), sealed = read_hex(arg(4)), aad = read_hex(arg(5));
        std::cout << hex(set == 1024 ? kcore::mlkem1024::open(sk, sealed, aad)
                                     : kcore::mlkem768::open(sk, sealed, aad))
                  << '\n';
    } else if (cmd == "mldsa-generate") {
        expect_args(argc, 2);
        const kcore::key_pair kp = kcore::mldsa87::generate();
        std::cout << hex(kp.public_key) << ' ' << hex(kp.secret_key) << '\n';
    } else if (cmd == "mldsa-sign") {
        expect_args(argc, 5);
        std::cout << hex(kcore::mldsa87::sign(read_hex(arg(2)), read_hex(arg(3)), read_hex(arg(4)))) << '\n';
    } else if (cmd == "mldsa-verify") {
        expect_args(argc, 6);
        const bool ok = kcore::mldsa87::verify(read_hex(arg(2)), read_hex(arg(3)), read_hex(arg(4)),
                                               read_hex(arg(5)));
        std::cout << (ok ? "true" : "false") << '\n';
    } else if (cmd == "aes-seal") {
        expect_args(argc, 5);
        std::cout << hex(kcore::aes256gcm::seal(read_hex(arg(2)), read_hex(arg(3)), read_hex(arg(4)))) << '\n';
    } else if (cmd == "aes-open") {
        expect_args(argc, 5);
        std::cout << hex(kcore::aes256gcm::open(read_hex(arg(2)), read_hex(arg(3)), read_hex(arg(4)))) << '\n';
    } else if (cmd == "adv-mlkem-keypair") {
        expect_args(argc, 4);
        const kcore::key_pair kp = kcore::advanced::mlkem_keypair(kem_set(arg(2)), read_hex(arg(3)));
        std::cout << hex(kp.public_key) << ' ' << hex(kp.secret_key) << '\n';
    } else if (cmd == "adv-mlkem-decaps") {
        expect_args(argc, 5);
        std::cout << hex(kcore::advanced::mlkem_decaps(kem_set(arg(2)), read_hex(arg(3)), read_hex(arg(4))))
                  << '\n';
    } else if (cmd == "adv-mldsa-keypair") {
        expect_args(argc, 3);
        const kcore::key_pair kp = kcore::advanced::mldsa87_keypair(read_hex(arg(2)));
        std::cout << hex(kp.public_key) << ' ' << hex(kp.secret_key) << '\n';
    } else if (cmd == "adv-mldsa-sign") {
        expect_args(argc, 6);
        std::cout << hex(kcore::advanced::mldsa87_sign(read_hex(arg(2)), read_hex(arg(3)), read_hex(arg(4)),
                                                       read_hex(arg(5))))
                  << '\n';
    } else {
        badarg();
    }
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    try {
        return run(argc, argv);
    } catch (const kcore::error &e) {
        if (e.code() == kcore::errc::rejected) {
            std::cout << "REJECTED\n";
            return 3;
        }
        std::cout << "BADARG\n";
        return 2;
    } catch (...) {
        std::fputs("kcore_cli_cpp: unexpected exception\n", stderr);
        return 1;
    }
}
