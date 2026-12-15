// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package schemas embeds the canonical CycloneDX 1.7.2 JSON Schema fixtures
// and the CycloneDX cryptography registry for offline Draft 7 validation and testing.
package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	// Draft7MetaSchemaURL is the canonical JSON Schema Draft 7 meta-schema URI.
	Draft7MetaSchemaURL = "http://json-schema.org/draft-07/schema#"

	// BaseSchemaURL is the base URI namespace used by CycloneDX 1.7 schemas.
	BaseSchemaURL = "http://cyclonedx.org/schema/"

	// BOM17SchemaFile is the filename of the canonical CycloneDX 1.7.2 BOM JSON schema.
	BOM17SchemaFile = "bom-1.7.schema.json"

	// BOM17SchemaURL is the canonical $id of the CycloneDX 1.7 BOM JSON schema.
	BOM17SchemaURL = BaseSchemaURL + BOM17SchemaFile

	// CryptographyDefsFile is the filename of the CycloneDX cryptography registry.
	CryptographyDefsFile = "cryptography-defs.json"

	// CryptographyDefsSchemaFile is the filename of the CycloneDX cryptography registry schema.
	CryptographyDefsSchemaFile = "cryptography-defs.schema.json"

	// CryptographyDefsSchemaURL is the canonical $id of the cryptography registry schema.
	CryptographyDefsSchemaURL = BaseSchemaURL + CryptographyDefsSchemaFile
)

// FS holds the embedded CycloneDX 1.7.2 JSON schemas and cryptography registry fixtures.
//
//go:embed *.json
var FS embed.FS

// BOM17SchemaBytes contains the raw embedded bom-1.7.schema.json fixture.
//
//go:embed bom-1.7.schema.json
var BOM17SchemaBytes []byte

// CryptographyDefsBytes contains the raw embedded cryptography-defs.json fixture.
//
//go:embed cryptography-defs.json
var CryptographyDefsBytes []byte

var schemaFiles = []string{
	BOM17SchemaFile,
	CryptographyDefsSchemaFile,
	"jsf-0.82.schema.json",
	"spdx.schema.json",
}

// CryptographyRegistry models the CycloneDX cryptography-defs.json registry.
type CryptographyRegistry struct {
	Schema         string                `json:"$schema"`
	LastUpdated    string                `json:"lastUpdated"`
	Algorithms     []AlgorithmDefinition `json:"algorithms"`
	EllipticCurves []CurveFamily         `json:"ellipticCurves"`
}

// AlgorithmDefinition describes an algorithm family in cryptography-defs.json.
type AlgorithmDefinition struct {
	Family   string              `json:"family"`
	Standard []AlgorithmStandard `json:"standard,omitempty"`
	Variant  []AlgorithmVariant  `json:"variant,omitempty"`
}

// AlgorithmStandard references a standard defining an algorithm family.
type AlgorithmStandard struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// AlgorithmVariant defines a concrete variant pattern and primitive.
type AlgorithmVariant struct {
	Pattern   string `json:"pattern"`
	Primitive string `json:"primitive"`
}

// CurveFamily groups related elliptic curves in cryptography-defs.json.
type CurveFamily struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Curves      []CurveDefinition `json:"curves"`
}

// CurveDefinition describes a single elliptic curve entry.
type CurveDefinition struct {
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
	OID         string  `json:"oid,omitempty"`
	Form        string  `json:"form,omitempty"`
}

var (
	compileOnce sync.Once
	compiledBOM *jsonschema.Schema
	compileErr  error
)

// NewDraft7Compiler returns a JSON Schema Draft 7 compiler preloaded with all
// embedded CycloneDX 1.7.2 schema resources so validation runs completely offline.
func NewDraft7Compiler() (*jsonschema.Compiler, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft7)

	for _, name := range schemaFiles {
		raw, err := FS.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read embedded schema %s: %w", name, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parse embedded schema %s: %w", name, err)
		}
		if m, ok := doc.(map[string]any); ok {
			if declared, _ := m["$schema"].(string); declared != Draft7MetaSchemaURL {
				return nil, fmt.Errorf("schema %s declares %q, expected Draft 7 (%q)", name, declared, Draft7MetaSchemaURL)
			}
		}
		if err := c.AddResource(BaseSchemaURL+name, doc); err != nil {
			return nil, fmt.Errorf("register schema resource %s: %w", name, err)
		}
	}

	return c, nil
}

// BOM17Schema returns the compiled Draft 7 CycloneDX 1.7.2 BOM schema.
func BOM17Schema() (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		var c *jsonschema.Compiler
		c, compileErr = NewDraft7Compiler()
		if compileErr != nil {
			return
		}
		compiledBOM, compileErr = c.Compile(BOM17SchemaURL)
	})
	return compiledBOM, compileErr
}

// ValidateCBOM validates a CycloneDX 1.7 CBOM JSON payload against the embedded
// Draft 7 CycloneDX 1.7.2 JSON schema (bom-1.7.schema.json).
func ValidateCBOM(cbomJSON []byte) error {
	sch, err := BOM17Schema()
	if err != nil {
		return fmt.Errorf("compile CycloneDX 1.7.2 schema: %w", err)
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(cbomJSON))
	if err != nil {
		return fmt.Errorf("invalid JSON document: %w", err)
	}

	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("CBOM failed CycloneDX 1.7.2 Draft 7 schema validation: %w", err)
	}
	return nil
}

// LoadCryptographyRegistry parses the embedded cryptography-defs.json fixture.
func LoadCryptographyRegistry() (*CryptographyRegistry, error) {
	var reg CryptographyRegistry
	if err := json.Unmarshal(CryptographyDefsBytes, &reg); err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", CryptographyDefsFile, err)
	}
	return &reg, nil
}

// HasAlgorithmFamily reports whether family is registered in cryptography-defs.json.
func (r *CryptographyRegistry) HasAlgorithmFamily(family string) bool {
	for _, a := range r.Algorithms {
		if a.Family == family {
			return true
		}
	}
	return false
}

// HasEllipticCurve reports whether "group/curve" is registered in cryptography-defs.json.
func (r *CryptographyRegistry) HasEllipticCurve(id string) bool {
	for _, fam := range r.EllipticCurves {
		for _, curve := range fam.Curves {
			if fam.Name+"/"+curve.Name == id {
				return true
			}
		}
	}
	return false
}
