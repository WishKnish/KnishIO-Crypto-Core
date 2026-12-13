#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Cryptographic bill of materials (CBOM) of a kcore release, CycloneDX 1.6 JSON.

usage: scripts/cbom.py [--profile default|fips] <version> <out.json>

Lists the algorithms kcore implements as `cryptographic-asset` components (assetType
`algorithm`), the libraries that perform them (from .github/sbom-components.json), and which
library each algorithm depends on. The output is reproducible: the serial number is a UUIDv5 of
the profile and version and there is no timestamp, so the same inputs always give the same bytes.

certificationLevel is "none" for every kcore cryptographic-asset in both profiles: WishKnish holds
no FIPS 140-3 validation. In `--profile fips`, every approved primitive depends on the host-installed
OpenSSL FIPS Provider 3.5.9 (CMVP certificate #5586, which covers only the provider on its listed
tested environments, not kcore); WOTS+ and LMS verification note explicitly that their scheme logic
runs outside the FIPS module.

Validate with tests/cbom/validate.py <out.json>.
"""
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPONENTS = ROOT / ".github" / "sbom-components.json"
FIPS_PIN = ROOT / "fips" / "openssl.pin"

# bom-ref of each library in .github/sbom-components.json, by component name.
LIB_REFS = {
    "mlkem-native": "lib:mlkem-native",
    "mldsa-native": "lib:mldsa-native",
    "BearSSL": "lib:bearssl",
    "openssl": "lib:openssl",
}

# (bom-ref, name, oid, algorithmProperties, default implemented-by, fips implemented-by, default note, fips note)
ALGORITHMS = [
    ("alg:ml-kem-1024", "ML-KEM-1024", "2.16.840.1.101.3.4.4.3",
     {"primitive": "kem", "parameterSetIdentifier": "1024",
      "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"], "nistQuantumSecurityLevel": 5},
     ["lib:mlkem-native"], ["lib:openssl-fips-provider"],
     "FIPS 203; the default parameter set",
     "FIPS 203; delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586) on tested environments"),
    ("alg:ml-kem-768", "ML-KEM-768", "2.16.840.1.101.3.4.4.2",
     {"primitive": "kem", "parameterSetIdentifier": "768",
      "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"], "nistQuantumSecurityLevel": 3},
     ["lib:mlkem-native"], ["lib:openssl-fips-provider"],
     "FIPS 203",
     "FIPS 203; opt-in step-back set, delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:ml-dsa-87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19",
     {"primitive": "signature", "parameterSetIdentifier": "87",
      "cryptoFunctions": ["keygen", "sign", "verify"], "nistQuantumSecurityLevel": 5},
     ["lib:mldsa-native"], ["lib:openssl-fips-provider"],
     "FIPS 204, pure variant, hedged and deterministic signing, context strings",
     "FIPS 204, pure variant; delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:shake256", "SHAKE256", "2.16.840.1.101.3.4.2.12",
     {"primitive": "xof", "cryptoFunctions": ["digest"]},
     ["lib:mlkem-native"], ["lib:openssl-fips-provider"],
     "FIPS 202; Keccak-f[1600] from mlkem-native",
     "FIPS 202; delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:aes-256-gcm", "AES-256-GCM", "2.16.840.1.101.3.4.1.46",
     {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm",
      "cryptoFunctions": ["encrypt", "decrypt"], "classicalSecurityLevel": 256},
     ["lib:openssl", "lib:bearssl"], ["lib:openssl-fips-provider"],
     "SP 800-38D, 96-bit IV generated inside kcore, 128-bit tag; OpenSSL libcrypto on native "
     "targets, BearSSL aes_ct/ghash_ctmul32 in the WebAssembly build",
     "SP 800-38D, 96-bit IV generated inside the module, 128-bit tag; delegated to host OpenSSL "
     "FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:sha-256", "SHA-256", "2.16.840.1.101.3.4.2.1",
     {"primitive": "hash", "parameterSetIdentifier": "256",
      "cryptoFunctions": ["digest"], "classicalSecurityLevel": 256},
     ["lib:openssl", "lib:bearssl"], ["lib:openssl-fips-provider"],
     "FIPS 180-4; OpenSSL libcrypto on native targets, BearSSL sha2small in WebAssembly",
     "FIPS 180-4; delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:sha-384", "SHA-384", "2.16.840.1.101.3.4.2.2",
     {"primitive": "hash", "parameterSetIdentifier": "384",
      "cryptoFunctions": ["digest"], "classicalSecurityLevel": 384},
     ["lib:openssl", "lib:bearssl"], ["lib:openssl-fips-provider"],
     "FIPS 180-4; OpenSSL libcrypto on native targets, BearSSL sha2big in WebAssembly",
     "FIPS 180-4; delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:hmac-sha-384", "HMAC-SHA-384", "1.2.840.113549.2.10",
     {"primitive": "mac", "parameterSetIdentifier": "384",
      "cryptoFunctions": ["tag"], "classicalSecurityLevel": 384},
     ["lib:openssl", "lib:bearssl"], ["lib:openssl-fips-provider"],
     "FIPS 198-1 / RFC 2104 over SHA-384; OpenSSL libcrypto natively, BearSSL in WebAssembly",
     "FIPS 198-1 over SHA-384; delegated to host OpenSSL FIPS Provider 3.5.9 (keys >= 112 bits)"),
    ("alg:hkdf-sha-384", "HKDF-SHA-384", "1.2.840.113549.1.9.16.3.29",
     {"primitive": "kdf", "parameterSetIdentifier": "384",
      "cryptoFunctions": ["keyderive"], "classicalSecurityLevel": 384},
     ["lib:openssl", "lib:bearssl"], ["lib:openssl-fips-provider"],
     "RFC 5869 HKDF over SHA-384; OpenSSL libcrypto natively, BearSSL in WebAssembly",
     "RFC 5869 HKDF over SHA-384; delegated to host OpenSSL FIPS Provider 3.5.9 (IKM >= 112 bits)"),
    ("alg:pbkdf2-hmac-sha-256", "PBKDF2-HMAC-SHA-256", "1.2.840.113549.1.5.12",
     {"primitive": "kdf", "parameterSetIdentifier": "256",
      "cryptoFunctions": ["keyderive"], "classicalSecurityLevel": 256},
     ["lib:openssl", "lib:bearssl"], ["lib:openssl-fips-provider"],
     "RFC 2898 / SP 800-132 PBKDF2 with HMAC-SHA-256 for secret wrapping at rest; OpenSSL natively, "
     "BearSSL in WebAssembly",
     "SP 800-132 PBKDF2-HMAC-SHA-256; delegated to host OpenSSL FIPS Provider 3.5.9 (iterations >= "
     "1000, salt >= 16 bytes, outlen >= 14 bytes)"),
    ("alg:ecdh-p384", "ECDH P-384", "1.3.132.0.34",
     {"primitive": "key-agree", "curve": "secp384r1",
      "cryptoFunctions": ["keygen", "keyderive"], "classicalSecurityLevel": 192},
     ["lib:openssl"], ["lib:openssl-fips-provider"],
     "SP 800-56A Rev. 3 P-384 key agreement with full public-key validation; native OpenSSL builds "
     "only (unavailable in WebAssembly/BearSSL)",
     "SP 800-56A Rev. 3 P-384 key agreement; delegated to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"),
    ("alg:lms-sha256-verify", "LMS (SHA-256, verify only)", None,
     {"primitive": "signature", "cryptoFunctions": ["verify"]},
     ["alg:sha-256"], ["alg:sha-256"],
     "RFC 8554 / SP 800-208 single-tree LMS verification (SHA-256 and SHA-256/192 sets; no HSS, no signing)",
     "RFC 8554 single-tree LMS verification; tree logic runs outside the FIPS module (indicator 0), "
     "which performs only the SHA-256 calls"),
    ("alg:wots-plus-shake256", "WOTS+ (SHAKE256)", None,
     {"primitive": "signature", "cryptoFunctions": ["sign", "verify"]},
     ["alg:shake256"], ["alg:shake256"],
     "Winternitz one-time signature chains of the Knish.IO ledger, built on SHAKE256",
     "Winternitz one-time signature chains (not a FIPS-approved signature scheme); only the "
     "underlying SHAKE256 calls run in the FIPS module"),
]


def read_fips_module_version():
    for line in FIPS_PIN.read_text(encoding="utf-8").splitlines():
        if line.startswith("OPENSSL_MODULE_VERSION="):
            return line.split("=", 1)[1].strip()
    return "3.5.9"


def main(argv):
    args = argv[1:]
    profile = "default"
    if len(args) >= 2 and args[0] == "--profile":
        profile = args[1]
        args = args[2:]
    if profile not in ("default", "fips") or len(args) != 2:
        print("usage: scripts/cbom.py [--profile default|fips] <version> <out.json>", file=sys.stderr)
        return 2
    version, out = args[0], Path(args[1])

    libraries = []
    if profile == "default":
        for comp in json.loads(COMPONENTS.read_text(encoding="utf-8"))["components"]:
            ref = LIB_REFS.get(comp["name"])
            if ref is None:
                print(f"cbom: no bom-ref for component {comp['name']!r} in {COMPONENTS.name}", file=sys.stderr)
                return 1
            libraries.append({"bom-ref": ref, **comp})
    else:
        for comp in json.loads(COMPONENTS.read_text(encoding="utf-8"))["components"]:
            if comp["name"] == "openssl":
                libraries.append({"bom-ref": "lib:openssl", **comp})
        mod_ver = read_fips_module_version()
        libraries.append({
            "bom-ref": "lib:openssl-fips-provider",
            "type": "library",
            "name": "openssl-fips-provider",
            "version": mod_ver,
            "description": (
                f"Host-installed OpenSSL FIPS Provider {mod_ver} (CMVP certificate #5586; "
                "built on target host per security policy section 11.1, never shipped in kcore)"
            ),
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        })
    known = {lib["bom-ref"] for lib in libraries}

    components = []
    dependencies = []
    for ref, name, oid, props, def_deps, fips_deps, def_note, fips_note in ALGORITHMS:
        implemented_by = def_deps if profile == "default" else fips_deps
        note = def_note if profile == "default" else fips_note
        for dep in implemented_by:
            if not dep.startswith("alg:") and dep not in known:
                print(f"cbom: {name} depends on {dep}, which is not listed in libraries", file=sys.stderr)
                return 1
        algorithm = {
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "certificationLevel": ["none"],
            **props,
        }
        crypto = {"assetType": "algorithm", "algorithmProperties": algorithm}
        if oid:
            crypto["oid"] = oid
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto,
            "properties": [{"name": "knishio:note", "value": note}],
        })
        dependencies.append({"ref": ref, "dependsOn": implemented_by})

    if profile == "fips":
        kcore_name = "knishio-crypto-core-fips"
        kcore_ref = f"pkg:github/WishKnish/KnishIO-Crypto-Core@{version}?profile=fips"
        serial_seed = "https://github.com/WishKnish/KnishIO-Crypto-Core/cbom-fips/" + version
        description = (
            "Knish.IO Crypto Core FIPS build (libkcore-fips): delegates SHAKE-256, ML-KEM-768/1024, "
            "ML-DSA-87, AES-256-GCM, SHA-256/384, HMAC/HKDF-SHA-384, PBKDF2-HMAC-SHA-256 and P-384 "
            "to host OpenSSL FIPS Provider 3.5.9 (CMVP #5586); kcore itself holds no FIPS validation"
        )
        root_deps = [c["bom-ref"] for c in components] + ["lib:openssl"]
    else:
        kcore_name = "knishio-crypto-core"
        kcore_ref = f"pkg:github/WishKnish/KnishIO-Crypto-Core@{version}"
        serial_seed = "https://github.com/WishKnish/KnishIO-Crypto-Core/cbom/" + version
        description = (
            "Knish.IO Crypto Core (kcore): SHAKE-256, ML-KEM-768/1024, ML-DSA-87, AES-256-GCM, "
            "SHA-256/384, HMAC/HKDF-SHA-384, PBKDF2-HMAC-SHA-256, P-384 ECDH, LMS verify and WOTS+"
        )
        root_deps = [c["bom-ref"] for c in components]

    dependencies.insert(0, {"ref": kcore_ref, "dependsOn": root_deps})
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "library",
                "bom-ref": kcore_ref,
                "name": kcore_name,
                "version": version,
                "description": description,
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
                "purl": kcore_ref,
            },
        },
        "components": components + libraries,
        "dependencies": dependencies,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"CBOM ok {out} profile={profile} algorithms={len(components)} libraries={len(libraries)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
