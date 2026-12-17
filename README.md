# qcbom

`qcbom` is an open-source Go CLI and library for generating and validating **CycloneDX 1.7.2 Cryptography Bills of Materials (CBOM)** with embedded JSON Schema Draft 7 validation and CycloneDX cryptography registry fixtures.

Licensed under the [Apache License, Version 2.0](LICENSE).

## Requirements

- **Go 1.25+**

## Core Dependencies

- [`github.com/CycloneDX/cyclonedx-go`](https://github.com/CycloneDX/cyclonedx-go) — CycloneDX 1.7 BOM data model and JSON/XML encoder
- [`github.com/spf13/cobra`](https://github.com/spf13/cobra) — CLI command framework
- [`go.yaml.in/yaml/v3`](https://pkg.go.dev/go.yaml.in/yaml/v3) — Declarative YAML cryptographic manifest parser
- [`github.com/santhosh-tekuri/jsonschema/v6`](https://github.com/santhosh-tekuri/jsonschema) — Offline JSON Schema Draft 7 compiler & validator

## Embedded CycloneDX 1.7.2 Fixtures (`schemas/`)

All schema and registry fixtures are embedded via Go `embed.FS` in [`schemas/embed.go`](schemas/embed.go) for zero-network unit testing and offline validation:

- `schemas/bom-1.7.schema.json` — Canonical CycloneDX 1.7.2 JSON Schema (released September 17, 2026)
- `schemas/cryptography-defs.json` — CycloneDX Cryptography Registry (algorithm families, variants, standards, and elliptic curves)
- `schemas/cryptography-defs.schema.json`, `schemas/spdx.schema.json`, `schemas/jsf-0.82.schema.json` — Companion Draft 7 subschemas referenced by `bom-1.7.schema.json`

## Quick Start

```bash
# Build a static CLI binary without CGo
CGO_ENABLED=0 go build -trimpath -o qcbom ./cmd/qcbom

# Probe live TLS 1.3/1.2 and SSH endpoints and emit a CycloneDX 1.7 CBOM
./qcbom probe --tls localhost:8443 --ssh localhost:2222 -o out.cbom.json

# Validate CBOM JSON output against CycloneDX 1.7.2 Draft 7 JSON Schema
./qcbom validate out.cbom.json

# Generate a CBOM from a YAML cryptographic inventory manifest
./qcbom generate -i testdata/manifests/pqc-gateway.yaml -o pqc-gateway.cbom.json

# Inspect embedded CycloneDX cryptography registry statistics
./qcbom registry
```

## CLI Exit-Code Contract

`cmd/qcbom` enforces a global three-state CLI exit-code contract:

| Exit Code | Meaning |
| --- | --- |
| `0` | **Pass** — Command succeeded and all checks passed |
| `1` | **Policy violation** — Cryptographic or PQC policy check failed |
| `2` | **Error** — Runtime, network, CLI usage, or Draft 7 JSON Schema validation error |

## Testing & CI

Run the full unit and Draft 7 JSON Schema validation suite locally:

```bash
QCBOM_TEST_OUTPUT_DIR=/tmp/qcbom-test-out go test -v -race ./...
```

The GitHub Actions workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on free `ubuntu-latest` runners to:

1. Run `go vet` and `go test -v -race ./...`, emitting every test CBOM JSON artifact.
2. Validate every golden and test-generated CBOM output against `schemas/bom-1.7.schema.json` using **Draft 7 JSON Schema** (both via the embedded Go Draft 7 validator and Python's `jsonschema.Draft7Validator`).
3. Cross-compile static binaries for **Linux** (`amd64`, `arm64`), **macOS** (`amd64`, `arm64`), and **Windows** (`amd64`, `arm64`).
