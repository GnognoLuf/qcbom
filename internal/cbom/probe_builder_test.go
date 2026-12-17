// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cbom_test

import (
	"slices"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/schemas"
)

func TestBuildFromProbeReportDeterministicAndValidDraft7(t *testing.T) {
	report := &model.ProbeReport{
		Timestamp: time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC),
		TLS: []model.TLSFinding{
			{
				Host:                   "localhost",
				Port:                   8443,
				Target:                 "localhost:8443",
				ServerName:             "localhost",
				TLS13Supported:         true,
				NegotiatedVersion:      "1.3",
				CipherSuiteName:        "TLS_AES_256_GCM_SHA384",
				DefaultGroup:           "X25519MLKEM768",
				PrefersHybridMLKEM768:  true,
				SupportsHybridMLKEM768: true,
				SupportsClassicalTLS13: true,
				ClassicalTLS13Group:    "X25519",
				ClassicalTLS13Groups:   []string{"X25519", "P-256"},
				LegacyTLS12Supported:   true,
				LegacyProtocol:         "1.2",
				LegacyCipherSuite:      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				LegacyGroup:            "P-256",
				Certificates: []model.CertInfo{
					{
						Subject:            "CN=localhost",
						Issuer:             "CN=localhost",
						SerialNumber:       "1a2b3c",
						PublicKeyAlgorithm: "ECDSA",
						PublicKeySize:      256,
						PublicKeyCurve:     "prime256v1",
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
						NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
						SystemRootVerified: false,
						VerificationError:  "x509: certificate signed by unknown authority",
						TBSSHA256:          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					},
				},
			},
		},
		SSH: []model.SSHFinding{
			{
				Host:                    "localhost",
				Port:                    2222,
				Target:                  "localhost:2222",
				ServerBanner:            "SSH-2.0-OpenSSH_10.2",
				KexAlgorithms:           []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256"},
				ServerHostKeyAlgorithms: []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"},
				PreferredKex:            "mlkem768x25519-sha256",
				PQCKexAssessment: map[string]model.PQCKexStatus{
					"mlkem768x25519-sha256":  model.PQCKexPreferred,
					"mlkem1024-sha384":       model.PQCKexMissing,
					"sntrup761x25519-sha512": model.PQCKexPreferred,
				},
				MissingPQCKex: []string{"mlkem1024-sha384"},
			},
		},
	}

	bom, err := cbom.BuildFromProbeReport(report, "0.2.0-test")
	if err != nil {
		t.Fatalf("BuildFromProbeReport failed: %v", err)
	}

	payload, err := cbom.EncodeJSON(bom)
	if err != nil {
		t.Fatalf("EncodeJSON failed: %v", err)
	}

	emitTestCBOMIfConfigured(t, "live-probe-hybrid.cbom.json", payload)

	if err := schemas.ValidateCBOM(payload); err != nil {
		t.Fatalf("probe CBOM failed Draft 7 validation:\n%v\nPayload:\n%s", err, string(payload))
	}

	byRef := make(map[string]cdx.Component)
	for _, c := range *bom.Components {
		byRef[c.BOMRef] = c
	}

	// Verify deterministic protocol bom-refs and relatedCryptographicAssets.
	tlsComp, ok := byRef["proto:tls:1.3:localhost:8443"]
	if !ok {
		t.Fatal("missing deterministic protocol ref proto:tls:1.3:localhost:8443")
	}
	if tlsComp.CryptoProperties == nil || tlsComp.CryptoProperties.ProtocolProperties == nil || tlsComp.CryptoProperties.ProtocolProperties.RelatedCryptographicAssets == nil {
		t.Fatal("expected relatedCryptographicAssets on proto:tls:1.3:localhost:8443")
	}

	if _, ok := byRef["proto:ssh:2.0:localhost:2222"]; !ok {
		t.Fatal("missing deterministic protocol ref proto:ssh:2.0:localhost:2222")
	}

	// Verify hybrid X25519MLKEM768 is modeled as primitive: "combiner" with dependencies
	// pointing to ML-KEM-768 (level 3) and X25519 (level 0).
	hybrid, ok := byRef["alg:hybrid:x25519mlkem768"]
	if !ok {
		t.Fatal("missing alg:hybrid:x25519mlkem768")
	}
	if hybrid.CryptoProperties.AlgorithmProperties.Primitive != cdx.CryptoPrimitiveCombiner {
		t.Fatalf("hybrid primitive = %q, want combiner", hybrid.CryptoProperties.AlgorithmProperties.Primitive)
	}

	mlkem, ok := byRef["alg:ml-kem-768"]
	if !ok || mlkem.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel == nil || *mlkem.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel != 3 {
		t.Fatalf("expected alg:ml-kem-768 with nistQuantumSecurityLevel=3, got %+v", mlkem)
	}

	x25519, ok := byRef["alg:x25519"]
	if !ok || x25519.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel == nil || *x25519.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel != 0 {
		t.Fatalf("expected alg:x25519 with nistQuantumSecurityLevel=0, got %+v", x25519)
	}
	if x25519.CryptoProperties.AlgorithmProperties.EllipticCurve != "other/Curve25519" {
		t.Fatalf("expected normalized curve other/Curve25519, got %q", x25519.CryptoProperties.AlgorithmProperties.EllipticCurve)
	}

	ecdsaP256, ok := byRef["alg:ecdsa-p-256"]
	if !ok || ecdsaP256.CryptoProperties.AlgorithmProperties.EllipticCurve != "nist/P-256" {
		t.Fatalf("expected prime256v1 normalized to nist/P-256 on alg:ecdsa-p-256, got %+v", ecdsaP256)
	}

	depsMap := make(map[string][]string)
	for _, d := range *bom.Dependencies {
		if d.Dependencies != nil {
			depsMap[d.Ref] = *d.Dependencies
		}
	}
	hybridDeps := depsMap["alg:hybrid:x25519mlkem768"]
	if !slices.Contains(hybridDeps, "alg:ml-kem-768") || !slices.Contains(hybridDeps, "alg:x25519") {
		t.Fatalf("alg:hybrid:x25519mlkem768 dependencies = %v, expected alg:ml-kem-768 and alg:x25519", hybridDeps)
	}
}
