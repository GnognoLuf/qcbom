// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package policy_test

import (
	"slices"
	"testing"
	"time"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/internal/policy"
)

func TestEmbeddedPacksLoadCleanly(t *testing.T) {
	for _, name := range policy.BuiltinPackNames() {
		pack, err := policy.LoadBuiltinPack(name)
		if err != nil {
			t.Fatalf("LoadBuiltinPack(%q) failed: %v", name, err)
		}
		if pack.Name != name || len(pack.Rules) == 0 {
			t.Fatalf("unexpected pack metadata for %q: %+v", name, pack)
		}
	}
}

func TestHNDLBaseline2027PassAndFail(t *testing.T) {
	pack, err := policy.LoadBuiltinPack("hndl-baseline-2027")
	if err != nil {
		t.Fatalf("load hndl-baseline-2027: %v", err)
	}

	t.Run("passes on hybrid TLS 1.3 + hybrid SSH 2.0", func(t *testing.T) {
		bom, err := cbom.BuildFromProbeReport(&model.ProbeReport{
			Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
			TLS: []model.TLSFinding{
				{
					Host:                   "localhost",
					Port:                   8443,
					Target:                 "localhost:8443",
					TLS13Supported:         true,
					NegotiatedVersion:      "1.3",
					CipherSuiteName:        "TLS_AES_256_GCM_SHA384",
					DefaultGroup:           "X25519MLKEM768",
					PrefersHybridMLKEM768:  true,
					SupportsHybridMLKEM768: true,
					SupportsClassicalTLS13: true,
					ClassicalTLS13Groups:   []string{"X25519", "P-256"},
					LegacyTLS12Supported:   true,
					LegacyProtocol:         "1.2",
					LegacyCipherSuite:      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
					LegacyGroup:            "P-256",
				},
			},
			SSH: []model.SSHFinding{
				{
					Host:                    "localhost",
					Port:                    2222,
					Target:                  "localhost:2222",
					ServerBanner:            "SSH-2.0-OpenSSH_10.2",
					KexAlgorithms:           []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"},
					ServerHostKeyAlgorithms: []string{"ssh-ed25519"},
					PreferredKex:            "mlkem768x25519-sha256",
				},
			},
		}, "0.2.0-test")
		if err != nil {
			t.Fatalf("BuildFromProbeReport: %v", err)
		}

		res, err := policy.Evaluate(bom, pack)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if res.HasErrors() {
			t.Fatalf("expected 0 errors on hybrid endpoints, got %+v", res.Violations)
		}
	})

	t.Run("fails on downgraded prime256v1-only TLS 1.3 endpoint", func(t *testing.T) {
		bom, err := cbom.BuildFromProbeReport(&model.ProbeReport{
			Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
			TLS: []model.TLSFinding{
				{
					Host:                   "localhost",
					Port:                   8443,
					Target:                 "localhost:8443",
					TLS13Supported:         true,
					NegotiatedVersion:      "1.3",
					CipherSuiteName:        "TLS_AES_256_GCM_SHA384",
					DefaultGroup:           "P-256",
					PrefersHybridMLKEM768:  false,
					SupportsHybridMLKEM768: false,
					SupportsClassicalTLS13: true,
					ClassicalTLS13Groups:   []string{"P-256"},
				},
			},
		}, "0.2.0-test")
		if err != nil {
			t.Fatalf("BuildFromProbeReport: %v", err)
		}

		res, err := policy.Evaluate(bom, pack)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if !res.HasErrors() {
			t.Fatal("expected error violation on classical-only TLS 1.3 endpoint")
		}
		var ruleIDs []string
		for _, v := range res.Violations {
			ruleIDs = append(ruleIDs, v.RuleID)
		}
		if !slices.Contains(ruleIDs, "HNDL-TLS-001") {
			t.Fatalf("expected HNDL-TLS-001 in %v", ruleIDs)
		}
	})
}

func TestBrowserTrust2027FlagsP256AndLongLivedCerts(t *testing.T) {
	pack, err := policy.LoadBuiltinPack("browser-trust-2027")
	if err != nil {
		t.Fatalf("load browser-trust-2027: %v", err)
	}

	bom, err := cbom.BuildFromProbeReport(&model.ProbeReport{
		Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		TLS: []model.TLSFinding{
			{
				Host:                   "localhost",
				Port:                   8443,
				Target:                 "localhost:8443",
				TLS13Supported:         true,
				NegotiatedVersion:      "1.3",
				DefaultGroup:           "X25519MLKEM768",
				PrefersHybridMLKEM768:  true,
				SupportsHybridMLKEM768: true,
				Certificates: []model.CertInfo{
					{
						Subject:            "CN=legacy-p256.example.com",
						Issuer:             "CN=Legacy P-256 CA",
						SerialNumber:       "99",
						PublicKeyAlgorithm: "ECDSA",
						PublicKeySize:      256,
						PublicKeyCurve:     "prime256v1",
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
						NotAfter:           time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC),
						TBSSHA256:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					},
				},
			},
		},
	}, "0.2.0-test")
	if err != nil {
		t.Fatalf("BuildFromProbeReport: %v", err)
	}

	res, err := policy.Evaluate(bom, pack)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !res.HasErrors() {
		t.Fatal("expected browser-trust-2027 violations")
	}

	var ruleIDs []string
	for _, v := range res.Violations {
		ruleIDs = append(ruleIDs, v.RuleID)
	}
	if !slices.Contains(ruleIDs, "BTRUST-CERT-001") {
		t.Fatalf("expected BTRUST-CERT-001 (ECDSA P-256 chain) in %v", ruleIDs)
	}
	if !slices.Contains(ruleIDs, "BTRUST-CERT-002") {
		t.Fatalf("expected BTRUST-CERT-002 (long-lived quantum-vulnerable cert) in %v", ruleIDs)
	}
}
