// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package schemas_test

import (
	"testing"

	"github.com/GnognoLuf/qcbom/schemas"
)

func TestEmbeddedFixturesCompileDraft7(t *testing.T) {
	if len(schemas.BOM17SchemaBytes) == 0 {
		t.Fatal("expected embedded bom-1.7.schema.json to be non-empty")
	}
	if len(schemas.CryptographyDefsBytes) == 0 {
		t.Fatal("expected embedded cryptography-defs.json to be non-empty")
	}

	sch, err := schemas.BOM17Schema()
	if err != nil {
		t.Fatalf("failed to compile embedded Draft 7 bom-1.7.schema.json: %v", err)
	}
	if sch == nil {
		t.Fatal("compiled schema is nil")
	}
}

func TestCryptographyRegistryFixture(t *testing.T) {
	reg, err := schemas.LoadCryptographyRegistry()
	if err != nil {
		t.Fatalf("LoadCryptographyRegistry failed: %v", err)
	}

	if len(reg.Algorithms) == 0 {
		t.Fatal("expected non-empty algorithms list in cryptography-defs.json")
	}
	if len(reg.EllipticCurves) == 0 {
		t.Fatal("expected non-empty ellipticCurves list in cryptography-defs.json")
	}

	requiredFamilies := []string{"AES", "ECDSA", "ML-KEM", "ML-DSA", "SLH-DSA", "SHA-2", "SHA-3"}
	for _, fam := range requiredFamilies {
		if !reg.HasAlgorithmFamily(fam) {
			t.Errorf("expected algorithm family %q in cryptography-defs.json", fam)
		}
	}

	requiredCurves := []string{"nist/P-256", "secg/secp384r1", "other/Ed25519"}
	for _, curve := range requiredCurves {
		if !reg.HasEllipticCurve(curve) {
			t.Errorf("expected elliptic curve %q in cryptography-defs.json", curve)
		}
	}
}

func TestValidateCBOMRejectsInvalidDocument(t *testing.T) {
	invalid := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.7",
		"version": 1,
		"components": [
			{
				"type": "cryptographic-asset",
				"name": "bad-algo",
				"cryptoProperties": {
					"assetType": "algorithm",
					"algorithmProperties": {
						"algorithmFamily": "NOT-A-REAL-FAMILY"
					}
				}
			}
		]
	}`)

	if err := schemas.ValidateCBOM(invalid); err == nil {
		t.Fatal("expected ValidateCBOM to reject invalid algorithmFamily against Draft 7 schema")
	}
}
