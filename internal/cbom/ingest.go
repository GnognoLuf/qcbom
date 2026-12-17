// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/GnognoLuf/qcbom/schemas"
)

type rawBOMHeader struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
}

// IngestFile reads a CycloneDX 1.6 or 1.7 CBOM JSON file and normalizes legacy
// 1.6 cryptographic references into an in-memory CycloneDX 1.7 *cdx.BOM.
func IngestFile(path string) (*cdx.BOM, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read CBOM %q: %w", path, err)
	}
	bom, err := IngestJSON(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return bom, raw, nil
}

// IngestJSON parses a CycloneDX 1.6 or 1.7 CBOM JSON payload, normalizes all
// CycloneDX 1.6 crypto references (signatureAlgorithmRef, subjectPublicKeyRef,
// cryptoRefArray, algorithmRef, curve, certificateExtension) into CycloneDX 1.7
// relatedCryptographicAssets and normalized curve identifiers in memory, and
// validates the resulting 1.7 structure against Draft 7 bom-1.7.schema.json.
func IngestJSON(raw []byte) (*cdx.BOM, error) {
	var hdr rawBOMHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return nil, fmt.Errorf("parse CBOM JSON header: %w", err)
	}
	if hdr.BOMFormat != cdx.BOMFormat {
		return nil, fmt.Errorf("invalid bomFormat %q (expected %q)", hdr.BOMFormat, cdx.BOMFormat)
	}
	if hdr.SpecVersion != "1.6" && hdr.SpecVersion != "1.7" {
		return nil, fmt.Errorf("unsupported CycloneDX specVersion %q (supported: 1.6, 1.7)", hdr.SpecVersion)
	}

	if hdr.SpecVersion == "1.7" {
		if err := schemas.ValidateCBOM(raw); err != nil {
			return nil, err
		}
	}

	var bom cdx.BOM
	dec := cdx.NewBOMDecoder(bytes.NewReader(raw), cdx.BOMFileFormatJSON)
	if err := dec.Decode(&bom); err != nil {
		return nil, fmt.Errorf("decode CycloneDX %s JSON: %w", hdr.SpecVersion, err)
	}

	NormalizeTo17(&bom)

	// Validate the normalized in-memory 1.7 BOM when upgrading from 1.6.
	if hdr.SpecVersion == "1.6" {
		upgradedBytes, err := EncodeJSON(&bom)
		if err != nil {
			return nil, fmt.Errorf("encode upgraded 1.6->1.7 CBOM: %w", err)
		}
		if err := schemas.ValidateCBOM(upgradedBytes); err != nil {
			return nil, fmt.Errorf("upgraded CycloneDX 1.6 CBOM failed 1.7 schema check: %w", err)
		}
	}

	return &bom, nil
}

// AllComponents returns a flat slice of pointers to every Component in bom
// (including metadata.component and recursively nested sub-components emitted
// by tools such as cdxgen and cbomkit).
func AllComponents(bom *cdx.BOM) []*cdx.Component {
	if bom == nil {
		return nil
	}
	var out []*cdx.Component
	var visit func(c *cdx.Component)
	visit = func(c *cdx.Component) {
		if c == nil {
			return
		}
		out = append(out, c)
		if c.Components != nil {
			for i := range *c.Components {
				visit(&(*c.Components)[i])
			}
		}
	}

	if bom.Metadata != nil && bom.Metadata.Component != nil {
		visit(bom.Metadata.Component)
	}
	if bom.Components != nil {
		for i := range *bom.Components {
			visit(&(*bom.Components)[i])
		}
	}
	return out
}

// NormalizeTo17 upgrades CycloneDX 1.6 crypto properties and references in place
// to CycloneDX 1.7 equivalents.
func NormalizeTo17(bom *cdx.BOM) {
	if bom == nil {
		return
	}

	all := AllComponents(bom)
	byRef := make(map[string]*cdx.Component, len(all))
	for _, c := range all {
		if c.BOMRef != "" {
			byRef[c.BOMRef] = c
		}
	}

	for _, c := range all {
		if c.CryptoProperties == nil {
			continue
		}
		cp := c.CryptoProperties

		// 1. Certificate properties: signatureAlgorithmRef, subjectPublicKeyRef, certificateExtension
		if cert := cp.CertificateProperties; cert != nil {
			var rel []cdx.RelatedCryptographicAsset
			if cert.RelatedCryptographicAssets != nil {
				rel = append(rel, *cert.RelatedCryptographicAssets...)
			}
			if cert.SignatureAlgorithmRef != "" {
				rel = appendRelated(rel, "algorithm", string(cert.SignatureAlgorithmRef))
				cert.SignatureAlgorithmRef = ""
			}
			if cert.SubjectPublicKeyRef != "" {
				rel = appendRelated(rel, "publicKey", string(cert.SubjectPublicKeyRef))
				cert.SubjectPublicKeyRef = ""
			}
			if len(rel) > 0 {
				cert.RelatedCryptographicAssets = &rel
			}
			if cert.CertificateExtension != "" {
				if cert.CertificateFileExtension == "" {
					cert.CertificateFileExtension = cert.CertificateExtension
				}
				cert.CertificateExtension = ""
			}
		}

		// 2. Protocol properties: cryptoRefArray -> relatedCryptographicAssets
		if proto := cp.ProtocolProperties; proto != nil {
			if proto.CryptoRefArray != nil {
				var rel []cdx.RelatedCryptographicAsset
				if proto.RelatedCryptographicAssets != nil {
					rel = append(rel, *proto.RelatedCryptographicAssets...)
				}
				for _, ref := range *proto.CryptoRefArray {
					refStr := string(ref)
					if refStr == "" {
						continue
					}
					rel = appendRelated(rel, inferRelatedAssetType(byRef[refStr]), refStr)
				}
				if len(rel) > 0 {
					proto.RelatedCryptographicAssets = &rel
				}
				proto.CryptoRefArray = nil
			}
		}

		// 3. Related crypto material properties: algorithmRef -> relatedCryptographicAssets
		if mat := cp.RelatedCryptoMaterialProperties; mat != nil {
			if mat.AlgorithmRef != "" {
				var rel []cdx.RelatedCryptographicAsset
				if mat.RelatedCryptographicAssets != nil {
					rel = append(rel, *mat.RelatedCryptographicAssets...)
				}
				rel = appendRelated(rel, "algorithm", string(mat.AlgorithmRef))
				mat.RelatedCryptographicAssets = &rel
				mat.AlgorithmRef = ""
			}
		}

		// 4. Algorithm properties: deprecated 1.6 curve -> 1.7 ellipticCurve normalized via cryptography-defs.json
		if alg := cp.AlgorithmProperties; alg != nil {
			if alg.Curve != "" {
				if alg.EllipticCurve == "" {
					if norm, ok := schemas.NormalizeEllipticCurve(alg.Curve); ok {
						alg.EllipticCurve = norm
					}
				}
				alg.Curve = ""
			} else if alg.EllipticCurve != "" {
				if norm, ok := schemas.NormalizeEllipticCurve(alg.EllipticCurve); ok {
					alg.EllipticCurve = norm
				}
			}
			if alg.AlgorithmFamily == "" {
				if inferred := inferAlgorithmFamilyFromName(c.Name); inferred != "" {
					alg.AlgorithmFamily = inferred
				}
			}
		}
	}

	bom.SpecVersion = cdx.SpecVersion1_7
	bom.JSONSchema = schemas.BOM17SchemaURL
}

func inferRelatedAssetType(target *cdx.Component) string {
	if target == nil || target.CryptoProperties == nil {
		return "algorithm"
	}
	switch target.CryptoProperties.AssetType {
	case cdx.CryptoAssetTypeCertificate:
		return "certificate"
	case cdx.CryptoAssetTypeRelatedCryptoMaterial:
		if target.CryptoProperties.RelatedCryptoMaterialProperties != nil &&
			target.CryptoProperties.RelatedCryptoMaterialProperties.Type == cdx.RelatedCryptoMaterialTypePublicKey {
			return "publicKey"
		}
		return "relatedCryptoMaterial"
	case cdx.CryptoAssetTypeProtocol:
		return "protocol"
	default:
		return "algorithm"
	}
}

func inferAlgorithmFamilyFromName(name string) string {
	reg, err := schemas.DefaultCryptographyRegistry()
	if err != nil {
		return ""
	}
	upper := strings.ToUpper(strings.TrimSpace(name))
	candidates := []struct {
		prefix string
		family string
	}{
		{"ML-KEM", "ML-KEM"},
		{"MLKEM", "ML-KEM"},
		{"ML-DSA", "ML-DSA"},
		{"SLH-DSA", "SLH-DSA"},
		{"RSASSA-PSS", "RSASSA-PSS"},
		{"RSA-PSS", "RSASSA-PSS"},
		{"RSA", "RSASSA-PKCS1"},
		{"ECDSA", "ECDSA"},
		{"ED25519", "EdDSA"},
		{"ED448", "EdDSA"},
		{"EDDSA", "EdDSA"},
		{"X25519", "ECDH"},
		{"X448", "ECDH"},
		{"ECDH", "ECDH"},
		{"AES", "AES"},
		{"CHACHA20", "ChaCha20"},
		{"SHA3-", "SHA-3"},
		{"SHA-3", "SHA-3"},
		{"SHA-2", "SHA-2"},
		{"SHA256", "SHA-2"},
		{"SHA-256", "SHA-2"},
		{"SHA384", "SHA-2"},
		{"SHA-384", "SHA-2"},
		{"SHA512", "SHA-2"},
		{"SHA-512", "SHA-2"},
		{"SHA-1", "SHA-1"},
		{"SHA1", "SHA-1"},
		{"MD5", "MD5"},
	}
	for _, cand := range candidates {
		if strings.HasPrefix(upper, cand.prefix) && reg.HasAlgorithmFamily(cand.family) {
			return cand.family
		}
	}
	return ""
}
