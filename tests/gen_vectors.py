#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""kcore selftest vectors (stdlib only).

Writes <out-dir>/differential.json: seeded differential cases, a `canonical` section built from the
cross-platform-test-vectors.json fixture, and an `acvp` section built from the acvp-kcore-vectors.json
fixture (NIST ACVP sample vectors for ML-KEM-768/1024, ML-DSA-87 and SHAKE-256), one case per line so
that tests/kcore_selftest.c can read it without a JSON library. Each case carries its expected output.
ML-DSA cases are keyed "dseed" (keygen), "dsk" (signing) and "dpk" (verification). Since 0.6.0 the
`wycheproof` section adds HMAC-SHA-384 ("hmac384"), HKDF-SHA-384 ("hkdf384") and P-384 ECDH
("ecdh384") cases, and an `lms` section carries the lms-kcore-vectors.json cases ("lms").

Usage: gen_vectors.py <cross-platform-test-vectors.json> <acvp-kcore-vectors.json> <wycheproof-kcore.json>
       <lms-kcore-vectors.json> <out-dir>
"""
import base64
import hashlib
import json
import os
import random
import sys

W3_COUNTS = [16, 0, 15, 1, 14, 2, 13, 3, 12, 4, 11, 5, 10, 6, 9, 7]
OUTLENS = [1, 32, 64, 136, 137, 1024]
FIXED_INLENS = [0, 1, 135, 136, 137, 271, 272, 273]


def shake_hex(data: bytes, n: int) -> str:
    return hashlib.shake_256(data).hexdigest(n)


def chains(chunks: str, counts):
    parts = [chunks[i * 128:(i + 1) * 128] for i in range(len(counts))]
    for i, c in enumerate(counts):
        for _ in range(c):
            parts[i] = shake_hex(parts[i].encode("ascii"), 64)
    return "".join(parts)


def address(key: str) -> str:
    """WOTS+ address of a 16-chain (2048-hex) or 64-chain (8192-hex) key."""
    walked = chains(key, [16] * (len(key) // 128))
    digest = shake_hex(walked.encode("ascii"), 1024)
    return shake_hex(digest.encode("ascii"), 32)


# Port of sdks/KnishIO-Client-JS/src/Molecule.js:212-290 (static enumerate, static normalize).
ENUM_MAP = {c: v for c, v in zip("0123456789abcdefg", range(-8, 9))}


def enumerate_hash(h: str):
    return [ENUM_MAP[s] for s in h.lower() if s in ENUM_MAP]


def normalize(mapped):
    mapped = list(mapped)
    total = sum(mapped)
    total_condition = total < 0
    while total < 0 or total > 0:
        for index in range(len(mapped)):
            condition = mapped[index] < 8 if total_condition else mapped[index] > -8
            if condition:
                if total_condition:
                    mapped[index] += 1
                    total += 1
                else:
                    mapped[index] -= 1
                    total -= 1
                if total == 0:
                    break
    return mapped


def as_list(value):
    if isinstance(value, dict):
        return [value[str(i)] for i in range(len(value))]
    return list(value)


def is_hex(s: str) -> bool:
    return len(s) > 0 and all(c in "0123456789abcdefABCDEF" for c in s)


# Port of sdks/KnishIO-Client-JS/src/Wallet.js:220-256 (static generateKey). The vector field
# `expectedPrivateKey` is not this key: generateAddress(expectedPrivateKey) != expectedAddress in
# the JS SDK as well, so the canonical W4 case derives the key the way every SDK's Wallet does.
def generate_key(secret: str, token: str, position: str) -> str:
    secret_hex = secret if is_hex(secret) else shake_hex(secret.encode("utf-8"), 128)
    position_hex = position if is_hex(position) else shake_hex(position.encode("utf-8"), 32)
    indexed = int(secret_hex, 16) + int(position_hex, 16)
    intermediate = shake_hex((format(indexed, "x") + (token or "")).encode("utf-8"), 1024)
    return shake_hex(intermediate.encode("ascii"), 1024)


def rand_hex(rng, nbytes):
    return bytes(rng.randrange(256) for _ in range(nbytes)).hex()


# Coins for the round trip that check_mlkem runs on each ACVP keygen key; ACVP keyGen has none.
ACVP_COINS = shake_hex(b"kcore.acvp.keygen.coins", 32)


def acvp_cases(acvp):
    """The `acvp` blocks, or None after printing a FAIL line. ML-KEM-1024 cases carry no "set"."""
    def head(prefix, t):
        case: dict = {"id": "%s%d_%d" % (prefix, t["parameterSet"], t["tcId"])}
        if t["parameterSet"] == 768:
            case["set"] = 768
        return case

    shake = []
    for t in acvp["shake256"]:
        if shake_hex(bytes.fromhex(t["msg"]), t["outLen"]) != t["md"]:
            print("FAIL acvp shake %d: hashlib disagrees" % t["tcId"], file=sys.stderr)
            return None
        shake.append({"id": "as%d" % t["tcId"], "in": t["msg"], "outlen": t["outLen"], "expect": t["md"]})
    mk = acvp["mlkem"]
    keygen = [dict(head("akg", t), seed=t["d"] + t["z"], coins=ACVP_COINS, expect=t["ek"], expect_sk=t["dk"])
              for t in mk["keyGen"]]
    encaps = [dict(head("aen", t), ek=t["ek"], coins=t["m"], ct=t["c"], ss=t["k"]) for t in mk["encapsulation"]]
    decaps = [dict(head("ade", t), dk=t["dk"], ct=t["c"], ss=t["k"]) for t in mk["decapsulation"]]
    ekcheck = [dict(head("aek", t), ek=t["ek"], valid=1 if t["testPassed"] else 0)
               for t in mk["encapsulationKeyCheck"]]
    dkcheck = [dict(head("adk", t), dk=t["dk"], valid=1 if t["testPassed"] else 0)
               for t in mk["decapsulationKeyCheck"]]
    mldsa = acvp["mldsa"]
    dkeygen = [{"id": "adg87_%d" % t["tcId"], "dseed": t["seed"], "expect": t["pk"], "expect_sk": t["sk"]}
               for t in mldsa["keyGen"]]
    dsign = [{"id": "ads87_%d" % t["tcId"], "dsk": t["sk"], "msg": t["message"], "ctx": t["context"],
              "rnd": t["rnd"], "expect": t["signature"]} for t in mldsa["sigGen"]]
    dverify = [{"id": "adv87_%d" % t["tcId"], "dpk": t["pk"], "msg": t["message"], "ctx": t["context"],
                "sig": t["signature"], "valid": 1 if t["testPassed"] else 0} for t in mldsa["sigVer"]]
    return [("shake", shake), ("keygen", keygen), ("encaps", encaps), ("decaps", decaps),
            ("ekcheck", ekcheck), ("dkcheck", dkcheck), ("dkeygen", dkeygen), ("dsign", dsign),
            ("dverify", dverify), ("aesgcm", aes_cases(acvp["aesgcm"]))]


def aes_cases(aes):
    """NIST CAVP AES-256-GCM cases (96-bit IV, 128-bit tag): "valid" 0 for a tag failure."""
    cases = []
    for direction in ("encrypt", "decrypt"):
        for i, t in enumerate(aes[direction]):
            case = {"id": "ag%s%d" % (direction[0], i), "gkey": t["key"], "iv": t["iv"], "aad": t["aad"],
                    "ct": t["ct"], "tag": t["tag"], "valid": 1 if t["testPassed"] else 0}
            if t["testPassed"]:
                case["pt"] = t["pt"]
            cases.append(case)
    return cases


# Coins for the round trip check_mlkem runs on each Wycheproof key (the files carry none).
WY_COINS = shake_hex(b"kcore.wycheproof.coins", 32)


def wycheproof_cases(wy):
    """tests/fixtures/wycheproof-kcore.json (tests/convert_wycheproof.py) as selftest lines."""
    aes = []
    for t in wy["aesgcm"]:
        case = {"id": "wag%d" % t["tcId"], "gkey": t["key"], "iv": t["iv"], "aad": t["aad"], "ct": t["ct"],
                "tag": t["tag"], "valid": 0 if t["result"] == "invalid" else 1}
        if t["result"] != "invalid":
            case["pt"] = t["msg"]
        aes.append(case)
    mlkem = []
    for t in wy["mlkem"]:
        case: dict = {"id": "wk%d_%d" % (t["set"], t["tcId"])}
        if t["set"] == 768:
            case["set"] = 768
        case.update({"seed": t["seed"], "coins": WY_COINS, "expect": t["ek"], "dct": t["c"], "dss": t["K"]})
        mlkem.append(case)
    dsa = [{"id": "wdv87_%d" % t["tcId"], "dpk": t["pk"], "msg": t["msg"], "ctx": t["ctx"], "sig": t["sig"],
            "valid": 1 if t["result"] == "valid" else 0} for t in wy["mldsa87_verify"]]
    # 0.6.0. HMAC: the first tlen bytes of the 48-byte tag must equal "tag" exactly when valid.
    hmac = [{"id": "whm384_%d" % t["tcId"], "hmac384": t["key"], "msg": t["msg"], "tag": t["tag"],
             "tlen": t["tagSize"] // 8, "valid": 1 if t["result"] == "valid" else 0} for t in wy["hmac_sha384"]]
    hkdf = [{"id": "whk384_%d" % t["tcId"], "hkdf384": t["ikm"], "salt": t["salt"], "info": t["info"],
             "size": t["size"], "okm": t["okm"], "valid": 1 if t["result"] == "valid" else 0}
            for t in wy["hkdf_sha384"]]
    ecdh = [{"id": "wec384_%d" % t["tcId"], "ecdh384": t["private"], "pub": t["public"], "shared": t["shared"],
             "valid": 1 if t["result"] == "valid" else 0} for t in wy["ecdh_p384"]]
    return [("aesgcm", aes), ("mlkem", mlkem), ("dverify", dsa), ("hmac384", hmac), ("hkdf384", hkdf),
            ("ecdh384", ecdh)]


def lms_cases(doc):
    """tests/fixtures/lms-kcore-vectors.json (tests/convert_lms_vectors.py) as selftest lines."""
    return [{"id": "lms_" + c["id"], "lms": c["pk"], "msg": c["msg"], "sig": c["sig"], "valid": 1 if c["valid"] else 0}
            for c in doc["lms"]]


def main():
    if len(sys.argv) != 6:
        print("usage: gen_vectors.py <cross-platform-test-vectors.json> <acvp-kcore-vectors.json> "
              "<wycheproof-kcore.json> <lms-kcore-vectors.json> <out-dir>", file=sys.stderr)
        return 2
    vectors = json.load(open(sys.argv[1], encoding="utf-8"))["vectors"]
    acvp = acvp_cases(json.load(open(sys.argv[2], encoding="utf-8")))
    if acvp is None:
        return 2
    wycheproof = wycheproof_cases(json.load(open(sys.argv[3], encoding="utf-8")))
    lms = lms_cases(json.load(open(sys.argv[4], encoding="utf-8")))
    out_dir = sys.argv[5]
    os.makedirs(out_dir, exist_ok=True)

    for t in vectors["hash_normalization"]["tests"]:
        enum = enumerate_hash(t["hash"])
        norm = normalize(enum)
        if enum != as_list(t["expectedEnumerated"]) or norm != as_list(t["expectedNormalized"]):
            print("FAIL hash_normalization %s: port of enumerate/normalize disagrees" % t["name"], file=sys.stderr)
            return 2

    rng = random.Random(20260926)
    shake_cases = []
    for i in range(2000):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
        n = OUTLENS[i % len(OUTLENS)]
        shake_cases.append({"id": "s%d" % i, "in": data.hex(), "outlen": n, "expect": shake_hex(data, n)})
    for j, length in enumerate(FIXED_INLENS):
        data = bytes(rng.randrange(256) for _ in range(length))
        shake_cases.append({"id": "s%d" % (2000 + j), "in": data.hex(), "outlen": 64, "expect": shake_hex(data, 64)})

    chain_cases = []
    count_sets = [[rng.randint(0, 16) for _ in range(16)] for _ in range(300)]
    count_sets += [[0] * 16, [16] * 16, list(W3_COUNTS)]
    for i, counts in enumerate(count_sets):
        chunks = "".join(rand_hex(rng, 64) for _ in range(16))
        chain_cases.append({"id": "c%d" % i, "chunks": chunks, "counts": counts, "expect": chains(chunks, counts)})

    address_cases = []
    for i in range(100):
        key = rand_hex(rng, 1024)
        address_cases.append({"id": "a%d" % i, "key": key, "expect": address(key)})

    mlkem_cases = [{"id": "k%d" % i, "seed": rand_hex(rng, 64), "coins": rand_hex(rng, 32)} for i in range(200)]
    # Drawn after every earlier case, so adding them left the existing seeded cases unchanged.
    mlkem_cases += [{"id": "k768_%d" % i, "set": 768, "seed": rand_hex(rng, 64), "coins": rand_hex(rng, 32)}
                    for i in range(100)]
    # 64-chain (8192-hex) keys for kcore_wots_address_v2, drawn last for the same reason.
    for i in range(20):
        key = rand_hex(rng, 4096)
        address_cases.append({"id": "a2_%d" % i, "key": key, "expect": address(key)})
    # ML-DSA-87 seeded round trips, drawn last for the same reason.
    mldsa_cases = [{"id": "d%d" % i, "dseed": rand_hex(rng, 32), "rnd": rand_hex(rng, 32),
                    "msg": rand_hex(rng, rng.randint(0, 300))} for i in range(40)]

    canon_shake = []
    for i, t in enumerate(vectors["shake256"]["tests"]):
        data = t["input"].encode("utf-8")
        n = int(t["outputLength"])
        canon_shake.append({"id": "vs%d" % i, "name": t["name"], "in": data.hex(), "outlen": n, "expect": t["expected"]})
    canon_address = []
    for i, t in enumerate(vectors["wallet_generation"]["tests"]):
        key = generate_key(t["secret"], t["token"], t["position"])
        if address(key) != t["expectedAddress"]:
            print("FAIL wallet_generation %s: port of generateKey/generateAddress disagrees" % t["name"], file=sys.stderr)
            return 2
        canon_address.append({"id": "va%d" % i, "name": t["name"], "key": key, "expect": t["expectedAddress"]})
    # In the vector file, the SDK signing loop (Molecule.js:1120, counts 8 - normalized[i]) yields
    # `expectedCompressedSignature`; `expectedSignatureFragments` is the 8 + normalized[i] walk
    # (the verifier's direction). Both are canonical chain cases.
    canon_chains = []
    for i, t in enumerate(vectors["wots_signature"]["tests"]):
        norm = normalize(enumerate_hash(t["molecularHash"]))
        assert len(t["privateKey"]) == 2048, t["name"]
        canon_chains.append({"id": "vws%d" % i, "name": t["name"] + ".sign", "chunks": t["privateKey"],
                             "counts": [8 - norm[k] for k in range(16)], "expect": t["expectedCompressedSignature"]})
        canon_chains.append({"id": "vwf%d" % i, "name": t["name"] + ".fragments", "chunks": t["privateKey"],
                             "counts": [8 + norm[k] for k in range(16)], "expect": t["expectedSignatureFragments"]})
    # ML-KEM keygen KATs (vectors.mlkem1024.keygen and vectors.mlkem768.keygen), derived as
    # sdks/KnishIO-Client-JS src/Wallet.js _deriveMlKemKeypair: seed = generateSecret(wallet.key,
    # 128), i.e. SHAKE256 of the wallet key's text, 64 bytes (d || z); expect = the byte-frozen
    # public key. Coins are fixed so the selftest's encaps/decaps round trip also runs on each key.
    canon_mlkem = []
    for vid, (block_name, pk_len, extra) in enumerate((("mlkem1024", 1568, {}), ("mlkem768", 1184, {"set": 768}))):
        kg = vectors[block_name]["keygen"]
        pk = base64.b64decode(kg["expectedPubkey"], validate=True)
        if len(pk) != pk_len:
            print("FAIL %s.keygen: expectedPubkey is %d bytes, not %d" % (block_name, len(pk), pk_len), file=sys.stderr)
            return 2
        kg_key = generate_key(kg["secret"], kg["token"], kg["position"])
        case = {"id": "vk%d" % vid, "name": block_name + "." + kg["name"]}
        case.update(extra)
        case.update({"seed": shake_hex(kg_key.encode("utf-8"), 64),
                     "coins": shake_hex(("kcore.canonical.%s.coins" % block_name).encode("ascii"), 32),
                     "expect": pk.hex()})
        canon_mlkem.append(case)
    # The frozen SDK wallet envelopes (vectors.mlkem768.decrypt, vectors.mlkem1024.decrypt) as
    # known answers for kcore_mlkem*_open (docs/API-SPEC.md section 4): the key pair comes from the
    # same seed derivation as the keygen KAT, the sealed message is cipherText || encryptedMessage
    # (base64-decoded), and the plaintext is the JSON encoding of the message the SDK sealed.
    canon_envelope = []
    for vid, (block_name, ct_len, extra) in enumerate((("mlkem1024", 1568, {}), ("mlkem768", 1088, {"set": 768}))):
        dec = vectors[block_name]["decrypt"]
        kem_ct = base64.b64decode(dec["cipherText"], validate=True)
        body = base64.b64decode(dec["encryptedMessage"], validate=True)
        if len(kem_ct) != ct_len or len(body) < 28:
            print("FAIL %s.decrypt: cipherText %d bytes, encryptedMessage %d bytes" % (block_name, len(kem_ct), len(body)),
                  file=sys.stderr)
            return 2
        dec_key = generate_key(dec["secret"], dec["token"], dec["position"])
        plaintext = json.dumps(dec["expectedPlaintext"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        case = {"id": "venv%d" % vid, "name": block_name + "." + dec["name"]}
        case.update(extra)
        case.update({"eseed": shake_hex(dec_key.encode("utf-8"), 64), "sealed": (kem_ct + body).hex(),
                     "pt": plaintext.hex()})
        canon_envelope.append(case)

    def block(name, cases, indent=""):
        body = ",\n".join(indent + json.dumps(c, separators=(",", ":")) for c in cases)
        return '%s"%s":[\n%s\n%s]' % (indent, name, body, indent)

    doc = "{\n" + ",\n".join([
        block("shake", shake_cases),
        block("chains", chain_cases),
        block("address", address_cases),
        block("mlkem", mlkem_cases),
        block("mldsa", mldsa_cases),
        '"canonical":{\n' + ",\n".join([
            block("shake", canon_shake),
            block("address", canon_address),
            block("chains", canon_chains),
            block("mlkem", canon_mlkem),
            block("envelope", canon_envelope),
        ]) + "\n}",
        '"acvp":{\n' + ",\n".join(block(name, cases) for name, cases in acvp) + "\n}",
        '"wycheproof":{\n' + ",\n".join(block(name, cases) for name, cases in wycheproof) + "\n}",
        block("lms", lms),
    ]) + "\n}\n"
    json.loads(doc)  # the line format must stay valid JSON
    with open(os.path.join(out_dir, "differential.json"), "w", encoding="utf-8") as f:
        f.write(doc)

    print("vectors: shake=%d chains=%d address=%d mlkem=%d mldsa=%d canonical=%d/%d/%d/%d/%d "
          "acvp=%s wycheproof=%s lms=%d" % (
              len(shake_cases), len(chain_cases), len(address_cases), len(mlkem_cases), len(mldsa_cases),
              len(canon_shake), len(canon_address), len(canon_chains), len(canon_mlkem), len(canon_envelope),
              "/".join(str(len(cases)) for _, cases in acvp), "/".join(str(len(cases)) for _, cases in wycheproof),
              len(lms)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
