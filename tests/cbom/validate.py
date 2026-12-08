#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Validates a CBOM (scripts/cbom.py output) offline.

usage: tests/cbom/validate.py <cbom.json>

1. The vendored CycloneDX 1.6 schemas (tests/cbom/schema/, sha256 checked against schema/PIN)
   accept the document. References between the three schema files resolve from disk; nothing is
   fetched.
2. Every bom-ref is unique, every dependency ref and dependsOn names a bom-ref of the document, and
   every cryptographic-asset is reached from the metadata component.
Prints "CBOM-VALID <file>" and exits 0, or prints each problem and exits 1. Needs `jsonschema`
(tests/cbom/requirements.txt, hash-pinned).
"""
import hashlib
import json
import sys
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

HERE = Path(__file__).resolve().parent
SCHEMAS = HERE / "schema"


def load_schemas():
    pinned = {}
    for line in (SCHEMAS / "PIN").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, digest, _url = line.split()
            pinned[name] = digest
    resources = []
    for name, digest in pinned.items():
        data = (SCHEMAS / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"CBOM-INVALID schema {name} does not match its sha256 in schema/PIN")
        resources.append((name, json.loads(data)))
    registry = Registry().with_resources(
        (uri, Resource.from_contents(doc, default_specification=DRAFT7))
        for name, doc in resources
        for uri in {name, doc.get("$id", name)})
    bom_schema = dict(resources)["bom-1.6.schema.json"]
    return bom_schema, registry


def main(argv):
    if len(argv) != 2:
        print("usage: tests/cbom/validate.py <cbom.json>", file=sys.stderr)
        return 2
    doc = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    schema, registry = load_schemas()
    problems = [f"schema: {'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
                for e in Draft7Validator(schema, registry=registry).iter_errors(doc)]

    refs = [c.get("bom-ref") for c in doc.get("components", [])]
    meta_ref = doc.get("metadata", {}).get("component", {}).get("bom-ref")
    all_refs = refs + [meta_ref]
    dupes = {r for r in all_refs if all_refs.count(r) > 1}
    problems += [f"duplicate bom-ref {r}" for r in sorted(dupes)]
    known = set(all_refs)
    graph = {}
    for dep in doc.get("dependencies", []):
        if dep.get("ref") not in known:
            problems.append(f"dependency ref {dep.get('ref')} is not a bom-ref")
        for target in dep.get("dependsOn", []):
            if target not in known:
                problems.append(f"{dep.get('ref')} depends on unknown {target}")
        graph[dep.get("ref")] = dep.get("dependsOn", [])
    reached, todo = set(), [meta_ref]
    while todo:
        ref = todo.pop()
        if ref not in reached:
            reached.add(ref)
            todo += graph.get(ref, [])
    for comp in doc.get("components", []):
        if comp.get("type") == "cryptographic-asset" and comp.get("bom-ref") not in reached:
            problems.append(f"{comp.get('bom-ref')} is not reached from the metadata component")

    if problems:
        for p in problems:
            print(f"CBOM-INVALID {p}")
        return 1
    print(f"CBOM-VALID {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
