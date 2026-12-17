// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package cbom builds and encodes CycloneDX 1.7 Cryptography Bills of Materials (CBOM)
// from YAML inventory manifests.
package cbom

import (
	"bytes"
	"fmt"
	"io"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"go.yaml.in/yaml/v3"
)

// Manifest represents a declarative YAML cryptographic asset inventory used to
// construct a CycloneDX 1.7 CBOM.
type Manifest struct {
	SerialNumber string          `yaml:"serialNumber,omitempty"`
	Timestamp    string          `yaml:"timestamp,omitempty"`
	Application  ApplicationInfo `yaml:"application"`
	Assets       []CryptoAsset   `yaml:"assets"`
}

// ApplicationInfo describes the primary software/system component in CBOM metadata.
type ApplicationInfo struct {
	BOMRef      string `yaml:"bomRef,omitempty"`
	Name        string `yaml:"name"`
	Version     string `yaml:"version,omitempty"`
	Description string `yaml:"description,omitempty"`
}

// CryptoAsset describes a cryptographic algorithm or protocol asset in a YAML manifest.
type CryptoAsset struct {
	BOMRef                   string   `yaml:"bomRef,omitempty"`
	Name                     string   `yaml:"name"`
	OID                      string   `yaml:"oid,omitempty"`
	AssetType                string   `yaml:"assetType"`
	AlgorithmFamily          string   `yaml:"algorithmFamily,omitempty"`
	Primitive                string   `yaml:"primitive,omitempty"`
	ParameterSetIdentifier   string   `yaml:"parameterSetIdentifier,omitempty"`
	Mode                     string   `yaml:"mode,omitempty"`
	Padding                  string   `yaml:"padding,omitempty"`
	EllipticCurve            string   `yaml:"ellipticCurve,omitempty"`
	ExecutionEnvironment     string   `yaml:"executionEnvironment,omitempty"`
	CryptoFunctions          []string `yaml:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `yaml:"classicalSecurityLevel,omitempty"`
	NistQuantumSecurityLevel *int     `yaml:"nistQuantumSecurityLevel,omitempty"`
	ProtocolType             string   `yaml:"protocolType,omitempty"`
	ProtocolVersion          string   `yaml:"protocolVersion,omitempty"`
}

// ParseManifest decodes a YAML cryptographic inventory manifest.
func ParseManifest(r io.Reader) (*Manifest, error) {
	var m Manifest
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse YAML manifest: %w", err)
	}
	if m.Application.Name == "" {
		return nil, fmt.Errorf("manifest application.name is required")
	}
	return &m, nil
}

// DefaultManifest returns a baseline post-quantum + classical cryptographic inventory.
func DefaultManifest() *Manifest {
	c128 := 128
	c192 := 192
	c256 := 256
	q0 := 0
	q1 := 1
	q3 := 3

	return &Manifest{
		SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
		Timestamp:    "2026-12-15T00:00:00Z",
		Application: ApplicationInfo{
			BOMRef:      "app:qcbom-sample",
			Name:        "qcbom-reference-service",
			Version:     "0.1.0",
			Description: "Reference hybrid post-quantum service cryptographic inventory",
		},
		Assets: []CryptoAsset{
			{
				BOMRef:                   "crypto:ml-kem-768",
				Name:                     "ML-KEM-768",
				OID:                      "2.16.840.1.101.3.4.4.2",
				AssetType:                string(cdx.CryptoAssetTypeAlgorithm),
				AlgorithmFamily:          "ML-KEM",
				Primitive:                string(cdx.CryptoPrimitiveKEM),
				ParameterSetIdentifier:   "768",
				ExecutionEnvironment:     string(cdx.CryptoExecutionEnvironmentSoftwarePlainRAM),
				CryptoFunctions:          []string{string(cdx.CryptoFunctionKeygen), string(cdx.CryptoFunctionEncapsulate), string(cdx.CryptoFunctionDecapsulate)},
				ClassicalSecurityLevel:   &c192,
				NistQuantumSecurityLevel: &q3,
			},
			{
				BOMRef:                   "crypto:ml-dsa-65",
				Name:                     "ML-DSA-65",
				OID:                      "2.16.840.1.101.3.4.3.18",
				AssetType:                string(cdx.CryptoAssetTypeAlgorithm),
				AlgorithmFamily:          "ML-DSA",
				Primitive:                string(cdx.CryptoPrimitiveSignature),
				ParameterSetIdentifier:   "65",
				ExecutionEnvironment:     string(cdx.CryptoExecutionEnvironmentSoftwarePlainRAM),
				CryptoFunctions:          []string{string(cdx.CryptoFunctionKeygen), string(cdx.CryptoFunctionSign), string(cdx.CryptoFunctionVerify)},
				ClassicalSecurityLevel:   &c192,
				NistQuantumSecurityLevel: &q3,
			},
			{
				BOMRef:                   "crypto:aes-256-gcm",
				Name:                     "AES-256-GCM",
				OID:                      "2.16.840.1.101.3.4.1.46",
				AssetType:                string(cdx.CryptoAssetTypeAlgorithm),
				AlgorithmFamily:          "AES",
				Primitive:                string(cdx.CryptoPrimitiveAE),
				ParameterSetIdentifier:   "256",
				Mode:                     string(cdx.CryptoAlgorithmModeGCM),
				ExecutionEnvironment:     string(cdx.CryptoExecutionEnvironmentSoftwarePlainRAM),
				CryptoFunctions:          []string{string(cdx.CryptoFunctionEncrypt), string(cdx.CryptoFunctionDecrypt)},
				ClassicalSecurityLevel:   &c256,
				NistQuantumSecurityLevel: &q1,
			},
			{
				BOMRef:                   "crypto:ecdsa-p256",
				Name:                     "ECDSA-P256",
				OID:                      "1.2.840.10045.4.3.2",
				AssetType:                string(cdx.CryptoAssetTypeAlgorithm),
				AlgorithmFamily:          "ECDSA",
				Primitive:                string(cdx.CryptoPrimitiveSignature),
				EllipticCurve:            "nist/P-256",
				ExecutionEnvironment:     string(cdx.CryptoExecutionEnvironmentSoftwarePlainRAM),
				CryptoFunctions:          []string{string(cdx.CryptoFunctionSign), string(cdx.CryptoFunctionVerify)},
				ClassicalSecurityLevel:   &c128,
				NistQuantumSecurityLevel: &q0,
			},
		},
	}
}

// BuildBOM constructs a CycloneDX 1.7 *cdx.BOM from a Manifest.
func BuildBOM(m *Manifest, toolVersion string) (*cdx.BOM, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	if toolVersion == "" {
		toolVersion = "0.1.0"
	}

	bom := cdx.NewBOM()
	bom.SpecVersion = cdx.SpecVersion1_7
	if m.SerialNumber != "" {
		bom.SerialNumber = m.SerialNumber
	}

	ts := m.Timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}

	appRef := m.Application.BOMRef
	if appRef == "" {
		appRef = "app:" + m.Application.Name
	}

	bom.Metadata = &cdx.Metadata{
		Timestamp: ts,
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{
				{
					Type:    cdx.ComponentTypeApplication,
					Name:    "qcbom",
					Version: toolVersion,
				},
			},
		},
		Component: &cdx.Component{
			BOMRef:      appRef,
			Type:        cdx.ComponentTypeApplication,
			Name:        m.Application.Name,
			Version:     m.Application.Version,
			Description: m.Application.Description,
		},
	}

	components := make([]cdx.Component, 0, len(m.Assets))
	depRefs := make([]string, 0, len(m.Assets))

	for i, a := range m.Assets {
		ref := a.BOMRef
		if ref == "" {
			ref = fmt.Sprintf("crypto:asset-%d", i+1)
		}
		depRefs = append(depRefs, ref)

		cp := &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetType(a.AssetType),
			OID:       a.OID,
		}

		switch cdx.CryptoAssetType(a.AssetType) {
		case cdx.CryptoAssetTypeAlgorithm:
			ap := &cdx.CryptoAlgorithmProperties{
				Primitive:                cdx.CryptoPrimitive(a.Primitive),
				ParameterSetIdentifier:   a.ParameterSetIdentifier,
				AlgorithmFamily:          a.AlgorithmFamily,
				EllipticCurve:            a.EllipticCurve,
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironment(a.ExecutionEnvironment),
				Mode:                     cdx.CryptoAlgorithmMode(a.Mode),
				Padding:                  cdx.CryptoPadding(a.Padding),
				ClassicalSecurityLevel:   a.ClassicalSecurityLevel,
				NistQuantumSecurityLevel: a.NistQuantumSecurityLevel,
			}
			if len(a.CryptoFunctions) > 0 {
				fns := make([]cdx.CryptoFunction, 0, len(a.CryptoFunctions))
				for _, fn := range a.CryptoFunctions {
					fns = append(fns, cdx.CryptoFunction(fn))
				}
				ap.CryptoFunctions = &fns
			}
			cp.AlgorithmProperties = ap
		case cdx.CryptoAssetTypeProtocol:
			cp.ProtocolProperties = &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolType(a.ProtocolType),
				Version: a.ProtocolVersion,
			}
		}

		components = append(components, cdx.Component{
			BOMRef:           ref,
			Type:             cdx.ComponentTypeCryptographicAsset,
			Name:             a.Name,
			CryptoProperties: cp,
		})
	}

	bom.Components = &components
	deps := []cdx.Dependency{
		{
			Ref:          appRef,
			Dependencies: &depRefs,
		},
	}
	for _, ref := range depRefs {
		empty := []string{}
		deps = append(deps, cdx.Dependency{
			Ref:          ref,
			Dependencies: &empty,
		})
	}
	bom.Dependencies = &deps

	return bom, nil
}

// EncodeJSON serializes a CycloneDX 1.7 BOM to pretty-printed JSON.
func EncodeJSON(bom *cdx.BOM) ([]byte, error) {
	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	if err := enc.EncodeVersion(bom, cdx.SpecVersion1_7); err != nil {
		return nil, fmt.Errorf("encode CycloneDX 1.7 JSON: %w", err)
	}
	return buf.Bytes(), nil
}
