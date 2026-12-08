#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Cryptographic bill of materials (CBOM) of a kcore release, CycloneDX 1.6 JSON.

usage: scripts/cbom.py <version> <out.json>

Lists the algorithms kcore implements as `cryptographic-asset` components (assetType
`algorithm`), the libraries that perform them (from .github/sbom-components.json), and which
library each algorithm depends on. The output is reproducible: the serial number is a UUIDv5 of
the version and there is no timestamp, so the same version always gives the same bytes.

certificationLevel is "none" for every algorithm: this describes the default build, which holds
no FIPS 140-3 validation. (`libkcore-fips` delegates to the OpenSSL FIPS Provider; its CMVP
certificate covers the provider, not kcore.)

Validate with tests/cbom/validate.py <out.json>.
"""
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPONENTS = ROOT / ".github" / "sbom-components.json"

# bom-ref of each library in .github/sbom-components.json, by component name.
LIB_REFS = {
    "mlkem-native": "lib:mlkem-native",
    "mldsa-native": "lib:mldsa-native",
    "BearSSL": "lib:bearssl",
    "openssl": "lib:openssl",
}

# (bom-ref, name, oid, algorithmProperties, implemented-by bom-refs, note)
ALGORITHMS = [
    ("alg:ml-kem-1024", "ML-KEM-1024", "2.16.840.1.101.3.4.4.3",
     {"primitive": "kem", "parameterSetIdentifier": "1024",
      "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"], "nistQuantumSecurityLevel": 5},
     ["lib:mlkem-native"], "FIPS 203; the default parameter set"),
    ("alg:ml-kem-768", "ML-KEM-768", "2.16.840.1.101.3.4.4.2",
     {"primitive": "kem", "parameterSetIdentifier": "768",
      "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"], "nistQuantumSecurityLevel": 3},
     ["lib:mlkem-native"], "FIPS 203"),
    ("alg:ml-dsa-87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19",
     {"primitive": "signature", "parameterSetIdentifier": "87",
      "cryptoFunctions": ["keygen", "sign", "verify"], "nistQuantumSecurityLevel": 5},
     ["lib:mldsa-native"], "FIPS 204, pure variant, hedged and deterministic signing, context strings"),
    ("alg:shake256", "SHAKE256", "2.16.840.1.101.3.4.2.12",
     {"primitive": "xof", "cryptoFunctions": ["digest"]},
     ["lib:mlkem-native"], "FIPS 202; Keccak-f[1600] from mlkem-native"),
    ("alg:aes-256-gcm", "AES-256-GCM", "2.16.840.1.101.3.4.1.46",
     {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm",
      "cryptoFunctions": ["encrypt", "decrypt"], "classicalSecurityLevel": 256},
     ["lib:openssl", "lib:bearssl"],
     "SP 800-38D, 96-bit IV generated inside kcore, 128-bit tag; OpenSSL libcrypto on native "
     "targets, BearSSL aes_ct/ghash_ctmul32 in the WebAssembly build"),
    ("alg:wots-plus-shake256", "WOTS+ (SHAKE256)", None,
     {"primitive": "signature", "cryptoFunctions": ["sign", "verify"]},
     ["alg:shake256"],
     "Winternitz one-time signature chains of the Knish.IO ledger, built on SHAKE256"),
]


def main(argv):
    if len(argv) != 3:
        print("usage: scripts/cbom.py <version> <out.json>", file=sys.stderr)
        return 2
    version, out = argv[1], Path(argv[2])

    libraries = []
    for comp in json.loads(COMPONENTS.read_text(encoding="utf-8"))["components"]:
        ref = LIB_REFS.get(comp["name"])
        if ref is None:
            print(f"cbom: no bom-ref for component {comp['name']!r} in {COMPONENTS.name}", file=sys.stderr)
            return 1
        libraries.append({"bom-ref": ref, **comp})
    known = {lib["bom-ref"] for lib in libraries}

    components = []
    dependencies = []
    for ref, name, oid, props, implemented_by, note in ALGORITHMS:
        for dep in implemented_by:
            if not dep.startswith("alg:") and dep not in known:
                print(f"cbom: {name} depends on {dep}, which {COMPONENTS.name} does not list", file=sys.stderr)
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

    kcore_ref = f"pkg:github/WishKnish/KnishIO-Crypto-Core@{version}"
    dependencies.insert(0, {"ref": kcore_ref, "dependsOn": [c["bom-ref"] for c in components]})
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'https://github.com/WishKnish/KnishIO-Crypto-Core/cbom/' + version)}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "library",
                "bom-ref": kcore_ref,
                "name": "knishio-crypto-core",
                "version": version,
                "description": "Knish.IO Crypto Core (kcore): SHAKE-256, ML-KEM-768/1024, ML-DSA-87, AES-256-GCM",
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
                "purl": kcore_ref,
            },
        },
        "components": components + libraries,
        "dependencies": dependencies,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"CBOM ok {out} algorithms={len(components)} libraries={len(libraries)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
