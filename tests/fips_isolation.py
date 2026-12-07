# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""fips_isolation.py <libkcore-fips.so>

Loads libkcore-fips into a Python process that has already loaded its own OpenSSL (the ssl module)
and requires that the library still runs on its own libcrypto and the FIPS provider:
kcore_fips_mode() is 1 or 2, the module description names the OpenSSL FIPS Provider, and
SHAKE256("") matches the canonical vector. Prints "ISOLATION ok ..." or "ISOLATION FAIL <step>".
"""
import ctypes
import ssl
import sys

EMPTY_32 = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: fips_isolation.py <libkcore-fips.so>", file=sys.stderr)
        return 2
    lib = ctypes.CDLL(sys.argv[1])
    mode = lib.kcore_fips_mode()
    if mode not in (1, 2):
        print(f"ISOLATION FAIL mode {mode}")
        return 1
    info = ctypes.create_string_buffer(256)
    if lib.kcore_module_info(info, ctypes.c_size_t(256)) != 0 or b"OpenSSL FIPS Provider" not in info.value:
        print("ISOLATION FAIL module_info")
        return 1
    out = ctypes.create_string_buffer(32)
    if lib.kcore_shake256(None, ctypes.c_size_t(0), out, ctypes.c_size_t(32)) != 0 or out.raw.hex() != EMPTY_32:
        print("ISOLATION FAIL shake256")
        return 1
    print(f"ISOLATION ok host {ssl.OPENSSL_VERSION} module {info.value.decode()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
