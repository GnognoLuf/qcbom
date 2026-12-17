// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cbom_test

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/schemas"
)

func TestIngestCycloneDX16NormalizesLegacyReferencesTo17(t *testing.T) {
	cdx16 := []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "component": {
      "bom-ref": "app:cdxgen-scan",
      "type": "application",
      "name": "legacy-api"
    }
  },
  "components": [
    {
      "bom-ref": "proto:tls:legacy",
      "type": "cryptographic-asset",
      "name": "TLS-1.3",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "tls",
          "version": "1.3",
          "cryptoRefArray": [
            "alg:ecdh-p256",
            "cert:leaf"
          ]
        }
      }
    },
    {
      "bom-ref": "alg:ecdh-p256",
      "type": "cryptographic-asset",
      "name": "ECDH-P256",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "key-agree",
          "curve": "prime256v1"
        }
      }
    },
    {
      "bom-ref": "alg:ecdsa-sha256",
      "type": "cryptographic-asset",
      "name": "ECDSA-SHA256",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "curve": "secp256r1"
        }
      }
    },
    {
      "bom-ref": "key:leaf-pub",
      "type": "cryptographic-asset",
      "name": "leaf-public-key",
      "cryptoProperties": {
        "assetType": "related-crypto-material",
        "relatedCryptoMaterialProperties": {
          "type": "public-key",
          "size": 256,
          "algorithmRef": "alg:ecdsa-sha256"
        }
      }
    },
    {
      "bom-ref": "cert:leaf",
      "type": "cryptographic-asset",
      "name": "CN=legacy.example.com",
      "cryptoProperties": {
        "assetType": "certificate",
        "certificateProperties": {
          "subjectName": "CN=legacy.example.com",
          "issuerName": "CN=Example ECDSA CA",
          "notValidBefore": "2026-01-01T00:00:00Z",
          "notValidAfter": "2027-06-01T00:00:00Z",
          "certificateFormat": "X.509",
          "certificateExtension": "crt",
          "signatureAlgorithmRef": "alg:ecdsa-sha256",
          "subjectPublicKeyRef": "key:leaf-pub"
        }
      }
    }
  ]
}`)

	bom, err := cbom.IngestJSON(cdx16)
	if err != nil {
		t.Fatalf("IngestJSON(1.6) failed: %v", err)
	}

	if bom.SpecVersion != cdx.SpecVersion1_7 {
		t.Fatalf("SpecVersion = %s, want 1.7", bom.SpecVersion)
	}

	byRef := make(map[string]*cdx.Component)
	for _, c := range cbom.AllComponents(bom) {
		byRef[c.BOMRef] = c
	}

	cert := byRef["cert:leaf"].CryptoProperties.CertificateProperties
	if cert.SignatureAlgorithmRef != "" || cert.SubjectPublicKeyRef != "" || cert.CertificateExtension != "" {
		t.Fatalf("expected legacy 1.6 certificate refs cleared, got %+v", cert)
	}
	if cert.CertificateFileExtension != "crt" {
		t.Fatalf("CertificateFileExtension = %q, want crt", cert.CertificateFileExtension)
	}
	if cert.RelatedCryptographicAssets == nil || len(*cert.RelatedCryptographicAssets) != 2 {
		t.Fatalf("expected 2 relatedCryptographicAssets on certificate, got %+v", cert.RelatedCryptographicAssets)
	}

	keyProps := byRef["key:leaf-pub"].CryptoProperties.RelatedCryptoMaterialProperties
	if keyProps.AlgorithmRef != "" || keyProps.RelatedCryptographicAssets == nil || len(*keyProps.RelatedCryptographicAssets) != 1 {
		t.Fatalf("expected algorithmRef normalized into relatedCryptographicAssets, got %+v", keyProps)
	}

	protoProps := byRef["proto:tls:legacy"].CryptoProperties.ProtocolProperties
	if protoProps.CryptoRefArray != nil || protoProps.RelatedCryptographicAssets == nil || len(*protoProps.RelatedCryptographicAssets) != 2 {
		t.Fatalf("expected cryptoRefArray normalized into relatedCryptographicAssets, got %+v", protoProps)
	}

	algProps := byRef["alg:ecdh-p256"].CryptoProperties.AlgorithmProperties
	if algProps.Curve != "" || algProps.EllipticCurve != "nist/P-256" {
		t.Fatalf("expected 1.6 curve prime256v1 normalized to nist/P-256, got curve=%q ellipticCurve=%q", algProps.Curve, algProps.EllipticCurve)
	}

	encoded, err := cbom.EncodeJSON(bom)
	if err != nil {
		t.Fatalf("EncodeJSON failed: %v", err)
	}
	emitTestCBOMIfConfigured(t, "upgraded-from-1.6.cbom.json", encoded)
	if err := schemas.ValidateCBOM(encoded); err != nil {
		t.Fatalf("upgraded 1.6->1.7 BOM failed Draft 7 validation: %v", err)
	}
}
