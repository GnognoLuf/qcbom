#!/usr/bin/env python3
# Copyright 2026 GnognoLuf
# SPDX-License-Identifier: Apache-2.0
"""Validate CBOM JSON outputs offline against CycloneDX 1.7.2 Draft 7 JSON Schema."""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Iterable

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMA_FILES = (
    "bom-1.7.schema.json",
    "cryptography-defs.schema.json",
    "jsf-0.82.schema.json",
    "spdx.schema.json",
)


def build_validator(schemas_dir: pathlib.Path) -> Draft7Validator:
    resources: list[tuple[str, Resource]] = []
    bom_schema: dict | None = None

    for filename in SCHEMA_FILES:
        path = schemas_dir / filename
        contents = json.loads(path.read_text(encoding="utf-8"))
        Draft7Validator.check_schema(contents)
        uri = contents.get("$id") or f"http://cyclonedx.org/schema/{filename}"
        resources.append((uri, Resource.from_contents(contents, default_specification=DRAFT7)))
        if filename == "bom-1.7.schema.json":
            bom_schema = contents

    if bom_schema is None:
        raise RuntimeError("bom-1.7.schema.json not found in schemas directory")

    registry = Registry().with_resources(resources)
    return Draft7Validator(
        bom_schema,
        registry=registry,
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )


def iter_cbom_files(paths: Iterable[str]) -> list[pathlib.Path]:
    discovered: list[pathlib.Path] = []
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_dir():
            discovered.extend(sorted(p.rglob("*.json")))
        elif p.is_file():
            discovered.append(p)
        else:
            raise FileNotFoundError(f"CBOM target does not exist: {p}")
    return discovered


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: validate_cboms_draft7.py <cbom-file-or-dir> [...]", file=sys.stderr)
        return 2

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    schemas_dir = repo_root / "schemas"
    validator = build_validator(schemas_dir)

    targets = iter_cbom_files(argv[1:])
    if not targets:
        print("ERROR: no CBOM JSON files found to validate", file=sys.stderr)
        return 1

    failures = 0
    for cbom_path in targets:
        instance = json.loads(cbom_path.read_text(encoding="utf-8"))
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
        if errors:
            failures += 1
            print(f"FAIL: {cbom_path}", file=sys.stderr)
            for err in errors:
                loc = ".".join(str(x) for x in err.absolute_path) or "<root>"
                print(f"  - [{loc}] {err.message}", file=sys.stderr)
        else:
            print(f"OK (Draft 7): {cbom_path}")

    if failures:
        print(f"Validation failed for {failures}/{len(targets)} CBOM file(s).", file=sys.stderr)
        return 1

    print(f"Validated {len(targets)} CBOM output(s) against CycloneDX 1.7.2 Draft 7 JSON Schema.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
