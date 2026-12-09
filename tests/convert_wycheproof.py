#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Converts the Project Wycheproof files kcore tests against into tests/fixtures/wycheproof-kcore.json.

usage: convert_wycheproof.py [<dir with the seven files>]   (default: download them at COMMIT)

Sources: C2SP/wycheproof testvectors_v1 at COMMIT; the sha256 of every file is pinned below and
recorded in the output. Selection (kcore's fixed parameters and fixed-size C API):
  aes_gcm_test.json          groups with a 256-bit key, 96-bit IV and 128-bit tag, all results.
  mlkem_768/1024_test.json   cases with a 64-byte seed, a full-size ek and ciphertext: keygen from the
                             seed must give ek, decapsulation of c must give K (the valid ones; the
                             invalid ones in these files all have a wrong seed or ciphertext length,
                             which kcore's fixed-size API cannot express, and are counted as skipped).
  mldsa_87_verify_test.json  every case; wrong-size keys or signatures and 256-byte contexts must be
                             refused, which kcore_selftest checks.
  hmac_sha384_test.json      (since 0.6.0) groups with keySize > 0, every case: the first tagSize/8
                             bytes of the 48-byte HMAC must equal tag exactly when the case is valid.
  hkdf_sha384_test.json      (since 0.6.0) every case; size > 12240 (more than 255 blocks) must be
                             refused.
  ecdh_secp384r1_ecpoint_test.json  (since 0.6.0) cases whose public key is a 97-byte uncompressed
                             point (194 hex characters starting 04), the private key padded or
                             stripped of leading zero bytes to 48. Other encodings and "acceptable"
                             results are counted as skipped; kcore's API takes uncompressed points
                             only, so a valid case it cannot express is skipped, not a failure.
"""
import hashlib
import json
import os
import sys
import urllib.request

COMMIT = "d5f724a21e449bbf8f142e032a6bf86884f2851c"  # 2026-11-09 "Add HPKE test vectors (#273)"
BASE = "https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/" % COMMIT
FILES = {
    "aes_gcm_test.json": "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
    "mlkem_768_test.json": "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    "mlkem_1024_test.json": "17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a",
    "mldsa_87_verify_test.json": "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14",
    "hmac_sha384_test.json": "28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0",
    "hkdf_sha384_test.json": "69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678",
    "ecdh_secp384r1_ecpoint_test.json": "ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3",
}
MLKEM = {"mlkem_768_test.json": (768, 1184, 1088), "mlkem_1024_test.json": (1024, 1568, 1568)}


def load(src, name):
    if src is None:
        with urllib.request.urlopen(BASE + name) as r:
            data = r.read()
    else:
        with open(os.path.join(src, name), "rb") as f:
            data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != FILES[name]:
        sys.exit("FAIL %s: sha256 %s, pinned %s" % (name, digest, FILES[name]))
    return json.loads(data)


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else None
    out = {"description": "Project Wycheproof vectors selected for kcore by tests/convert_wycheproof.py",
           "source": {"repository": "https://github.com/C2SP/wycheproof", "commit": COMMIT,
                      "files": dict(sorted(FILES.items()))},
           "aesgcm": [], "mlkem": [], "mldsa87_verify": [], "hmac_sha384": [], "hkdf_sha384": [], "ecdh_p384": [],
           "skipped": {}, "skip_reasons": {}}

    doc = load(src, "aes_gcm_test.json")
    skipped = 0
    for g in doc["testGroups"]:
        for t in g["tests"]:
            if (g["keySize"], g["ivSize"], g["tagSize"]) != (256, 96, 128):
                skipped += 1
                continue
            out["aesgcm"].append({"tcId": t["tcId"], "key": t["key"], "iv": t["iv"], "aad": t["aad"],
                                  "msg": t["msg"], "ct": t["ct"], "tag": t["tag"], "result": t["result"]})
    out["skipped"]["aes_gcm_test.json"] = skipped

    for name, (pset, eklen, ctlen) in MLKEM.items():
        doc = load(src, name)
        skipped = 0
        for g in doc["testGroups"]:
            for t in g["tests"]:
                full = (len(t["seed"]) == 128 and len(t.get("ek", "")) == 2 * eklen and len(t["c"]) == 2 * ctlen)
                if not full:
                    if t["result"] == "valid":
                        sys.exit("FAIL %s tcId %d: a valid case kcore cannot express" % (name, t["tcId"]))
                    skipped += 1
                    continue
                if t["result"] != "valid":
                    sys.exit("FAIL %s tcId %d: an invalid full-size case; extend the selftest" % (name, t["tcId"]))
                out["mlkem"].append({"set": pset, "tcId": t["tcId"], "seed": t["seed"], "ek": t["ek"],
                                     "c": t["c"], "K": t["K"]})
        out["skipped"][name] = skipped

    doc = load(src, "mldsa_87_verify_test.json")
    for g in doc["testGroups"]:
        for t in g["tests"]:
            out["mldsa87_verify"].append({"tcId": t["tcId"], "pk": g["publicKey"], "msg": t["msg"],
                                          "ctx": t.get("ctx", ""), "sig": t["sig"], "result": t["result"]})

    doc = load(src, "hmac_sha384_test.json")
    for g in doc["testGroups"]:
        if g["keySize"] <= 0:
            continue
        for t in g["tests"]:
            out["hmac_sha384"].append({"tcId": t["tcId"], "key": t["key"], "msg": t["msg"], "tag": t["tag"],
                                       "tagSize": g["tagSize"], "result": t["result"]})

    doc = load(src, "hkdf_sha384_test.json")
    for g in doc["testGroups"]:
        for t in g["tests"]:
            if (t["size"] > 12240) != (t["result"] == "invalid"):
                sys.exit("FAIL hkdf_sha384_test.json tcId %d: an invalid case other than size > 12240" % t["tcId"])
            out["hkdf_sha384"].append({"tcId": t["tcId"], "ikm": t["ikm"], "salt": t["salt"], "info": t["info"],
                                       "size": t["size"], "okm": t["okm"], "result": t["result"]})

    name = "ecdh_secp384r1_ecpoint_test.json"
    doc = load(src, name)
    skipped = 0
    for g in doc["testGroups"]:
        for t in g["tests"]:
            pub = t["public"]
            if len(pub) != 194 or not pub.startswith("04") or t["result"] == "acceptable":
                skipped += 1
                continue
            priv = int(t["private"], 16) if t["private"] else 0
            out["ecdh_p384"].append({"tcId": t["tcId"], "public": pub, "private": priv.to_bytes(48, "big").hex(),
                                     "shared": t["shared"], "result": t["result"]})
    out["skipped"][name] = skipped
    out["skip_reasons"][name] = "compressed or non-97-byte point, or an acceptable result"

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "wycheproof-kcore.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(out, indent=1) + "\n")
    print("wycheproof-kcore: aesgcm=%d mlkem=%d mldsa87_verify=%d hmac_sha384=%d hkdf_sha384=%d ecdh_p384=%d "
          "skipped=%s" % (len(out["aesgcm"]), len(out["mlkem"]), len(out["mldsa87_verify"]), len(out["hmac_sha384"]),
                          len(out["hkdf_sha384"]), len(out["ecdh_p384"]), out["skipped"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
