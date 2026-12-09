#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Builds tests/fixtures/lms-kcore-vectors.json, the kcore_lms_verify vectors (stdlib only).

usage: convert_lms_vectors.py [<dir with prompt.json, expectedResults.json and rfc8554.txt>]
       (default: download them from SOURCES)

Sources, each pinned by sha256 (a changed file fails the run):
  NIST ACVP-Server LMS-sigVer-1.0 prompt.json + expectedResults.json: 8 single-tree SHA-256/192
      (M24/N24) cases, 2 of them valid (tcId 3 and 5).
  RFC 8554 Appendix F, Test Cases 1 and 2 (two-level HSS, SHA-256 M32/N32). kcore verifies single
      trees only, so each HSS vector becomes two single-tree checks: the top public key (the HSS
      public key without its 4-byte level count) against the message pub[1] and sig[0], then
      pub[1] against the message and final_signature. 4 valid cases.
Every valid case also gets three negative cases: the signature's last byte flipped, the message's
last byte flipped (or one byte appended to an empty message), and q set to 2^h. Every case is
checked here against an independent RFC 8554 section 5.4.2 verifier before the file is written.
"""
import hashlib
import json
import os
import re
import struct
import sys
import urllib.request

ACVP = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/LMS-sigVer-1.0/"
SOURCES = {
    "prompt.json": (ACVP + "prompt.json", "5a99355c7524c08a6116be6583eb00e2cc12f903d1a810613c736900a56eb43d"),
    "expectedResults.json": (ACVP + "expectedResults.json",
                             "de2887c62dfa4bb9c4d706306e72dbf4794a5dd14e3388f32605f5f1c6cd4df1"),
    "rfc8554.txt": ("https://www.rfc-editor.org/rfc/rfc8554.txt",
                    "d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055"),
}

# LMS typecode -> (m, h); LM-OTS typecode -> (n, w, p, ls). SHA-256 and SHA-256/192 sets only.
LMS = {0x05: (32, 5), 0x06: (32, 10), 0x07: (32, 15), 0x08: (32, 20), 0x09: (32, 25),
       0x0A: (24, 5), 0x0B: (24, 10), 0x0C: (24, 15), 0x0D: (24, 20), 0x0E: (24, 25)}
LMOTS = {0x01: (32, 1, 265, 7), 0x02: (32, 2, 133, 6), 0x03: (32, 4, 67, 4), 0x04: (32, 8, 34, 0),
         0x05: (24, 1, 200, 8), 0x06: (24, 2, 101, 6), 0x07: (24, 4, 51, 4), 0x08: (24, 8, 26, 0)}
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"


def load(src, name):
    url, pin = SOURCES[name]
    if src is None:
        with urllib.request.urlopen(url) as r:
            data = r.read()
    else:
        with open(os.path.join(src, name), "rb") as f:
            data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != pin:
        sys.exit("FAIL %s: sha256 %s, pinned %s" % (name, digest, pin))
    return data


def u32(b, off=0):
    return struct.unpack(">I", b[off:off + 4])[0]


def H(data, n):
    return hashlib.sha256(data).digest()[:n]


def coef(s, i, w):
    return (s[i * w // 8] >> (8 - (w * (i % (8 // w)) + w))) & ((1 << w) - 1)


def sig_len(sig):
    """Length of the single-tree LMS signature at the start of sig."""
    n, _, p, _ = LMOTS[u32(sig, 4)]
    m, h = LMS[u32(sig, 8 + n + p * n)]
    return 12 + n + p * n + h * m


def verify(pk, msg, sig):
    """RFC 8554 Algorithms 6, 6a and 4b for one tree; True when sig is valid."""
    if len(pk) < 8 or len(sig) < 8 or u32(pk) not in LMS or u32(pk, 4) not in LMOTS:
        return False
    m, h = LMS[u32(pk)]
    n, w, p, ls = LMOTS[u32(pk, 4)]
    if n != m or len(pk) != 24 + m:
        return False
    ots_len = 4 + n + p * n
    if len(sig) != 4 + ots_len + 4 + h * m:
        return False
    q = u32(sig)
    if u32(sig, 4) != u32(pk, 4) or u32(sig, 4 + ots_len) != u32(pk) or q >= 1 << h:
        return False
    ident, c = pk[8:24], sig[8:8 + n]
    qd = H(ident + struct.pack(">I", q) + D_MESG + c + msg, n)
    cksm = sum((1 << w) - 1 - coef(qd, i, w) for i in range(n * 8 // w)) << ls
    qc = qd + struct.pack(">H", cksm & 0xFFFF)
    z = b""
    for i in range(p):
        tmp = sig[8 + n + i * n:8 + n + (i + 1) * n]
        for j in range(coef(qc, i, w), (1 << w) - 1):
            tmp = H(ident + struct.pack(">IHB", q, i, j) + tmp, n)
        z += tmp
    kc = H(ident + struct.pack(">I", q) + D_PBLC + z, n)
    node = (1 << h) + q
    tmp = H(ident + struct.pack(">I", node) + D_LEAF + kc, m)
    path = sig[4 + ots_len + 4:]
    for i in range(h):
        sib = path[i * m:(i + 1) * m]
        pair = sib + tmp if node & 1 else tmp + sib
        tmp = H(ident + struct.pack(">I", node >> 1) + D_INTR + pair, m)
        node >>= 1
    return tmp == pk[24:]


def rfc_hex(lines):
    """The concatenated hex values of an RFC 8554 Appendix F block (value column 15)."""
    out = ""
    for line in lines:
        tok = line[15:].split()[:1]
        if tok and re.fullmatch(r"(?:[0-9a-f]{2})+", tok[0]) and not line.startswith(("McGrew", "RFC 8554")):
            out += tok[0]
    return bytes.fromhex(out)


def rfc_cases(text):
    lines = text.splitlines()

    def index(marker):
        return next(i for i, line in enumerate(lines) if line.strip() == marker)

    cases = []
    end_all = index("Acknowledgements")
    for tc in (1, 2):
        pub_at, msg_at, sig_at = (index("Test Case %d %s" % (tc, s)) for s in ("Public Key", "Message", "Signature"))
        end = index("Test Case 2 Private Key") if tc == 1 else end_all
        hss_pub, msg, hss_sig = rfc_hex(lines[pub_at:msg_at]), rfc_hex(lines[msg_at:sig_at]), rfc_hex(lines[sig_at:end])
        if u32(hss_pub) != 2 or u32(hss_sig) != 1:
            sys.exit("FAIL rfc8554 Test Case %d: expected a two-level HSS vector" % tc)
        top = hss_pub[4:]
        sig0 = hss_sig[4:4 + sig_len(hss_sig[4:])]
        rest = hss_sig[4 + len(sig0):]
        m, _ = LMS[u32(rest)]
        pub1, final = rest[:24 + m], rest[24 + m:]
        if len(final) != sig_len(final):
            sys.exit("FAIL rfc8554 Test Case %d: signature does not parse" % tc)
        cases.append(("rfc8554-tc%d-top" % tc, top, pub1, sig0))
        cases.append(("rfc8554-tc%d-bottom" % tc, pub1, msg, final))
    return cases


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else None
    prompt = json.loads(load(src, "prompt.json"))
    results = json.loads(load(src, "expectedResults.json"))
    rfc = load(src, "rfc8554.txt").decode("utf-8")
    passed = {t["tcId"]: t["testPassed"] for g in results["testGroups"] for t in g["tests"]}

    base = []
    for g in prompt["testGroups"]:
        for t in g["tests"]:
            base.append(("acvp-%d" % t["tcId"], bytes.fromhex(g["publicKey"]), bytes.fromhex(t["message"]),
                         bytes.fromhex(t["signature"]), passed[t["tcId"]]))
    base += [(cid, pk, msg, sig, True) for cid, pk, msg, sig in rfc_cases(rfc)]

    cases = []
    for cid, pk, msg, sig, valid in base:
        cases.append((cid, pk, msg, sig, valid))
        if not valid:
            continue
        h = LMS[u32(pk)][1]
        cases.append((cid + "-sig", pk, msg, sig[:-1] + bytes([sig[-1] ^ 1]), False))
        cases.append((cid + "-msg", pk, msg[:-1] + bytes([msg[-1] ^ 1]) if msg else b"\x00", sig, False))
        cases.append((cid + "-q", pk, msg, struct.pack(">I", 1 << h) + sig[4:], False))

    for cid, pk, msg, sig, valid in cases:
        if verify(pk, msg, sig) != valid:
            sys.exit("FAIL %s: the reference verifier says %s, the source says %s" % (cid, not valid, valid))
    n_valid = sum(1 for c in cases if c[4])
    if (n_valid, len(cases)) != (6, 30):
        sys.exit("FAIL expected 6 valid of 30 cases, got %d of %d" % (n_valid, len(cases)))

    out = {"description": "LMS (RFC 8554) single-tree verification vectors for kcore_lms_verify, built by "
                          "tests/convert_lms_vectors.py",
           "source": {name: {"url": url, "sha256": pin} for name, (url, pin) in sorted(SOURCES.items())},
           "lms": [{"id": cid, "pk": pk.hex(), "msg": msg.hex(), "sig": sig.hex(), "valid": valid}
                   for cid, pk, msg, sig, valid in cases]}
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "lms-kcore-vectors.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(out, indent=1) + "\n")
    print("lms-kcore: %d cases, %d valid" % (len(cases), n_valid))
    return 0


if __name__ == "__main__":
    sys.exit(main())
