// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/internal/policy"
	"github.com/GnognoLuf/qcbom/internal/report"
)

func TestBuildSARIFValidStructureForPassAndViolation(t *testing.T) {
	pack, err := policy.LoadBuiltinPack("hndl-baseline-2027")
	if err != nil {
		t.Fatalf("load pack: %v", err)
	}

	// 1. Failing CBOM
	failBOM, err := cbom.BuildFromProbeReport(&model.ProbeReport{
		TLS: []model.TLSFinding{
			{
				Host:                   "localhost",
				Port:                   8443,
				Target:                 "localhost:8443",
				TLS13Supported:         true,
				NegotiatedVersion:      "1.3",
				DefaultGroup:           "P-256",
				SupportsClassicalTLS13: true,
				ClassicalTLS13Groups:   []string{"P-256"},
			},
		},
	}, "0.2.0")
	if err != nil {
		t.Fatalf("BuildFromProbeReport: %v", err)
	}
	rawFail, err := cbom.EncodeJSON(failBOM)
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	failRes, err := policy.Evaluate(failBOM, pack)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	sarifFail := report.BuildSARIF(failRes, "0.2.0", "/tmp/outside/out.cbom.json", rawFail)
	encodedFail, err := report.EncodeSARIF(sarifFail)
	if err != nil {
		t.Fatalf("EncodeSARIF: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(encodedFail, &parsed); err != nil {
		t.Fatalf("unmarshal SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("version = %v, want 2.1.0", parsed["version"])
	}
	if len(sarifFail.Runs) != 1 || len(sarifFail.Runs[0].Results) == 0 {
		t.Fatalf("expected non-empty SARIF results on failing CBOM")
	}
	loc := sarifFail.Runs[0].Results[0].Locations[0].PhysicalLocation
	if strings.HasPrefix(loc.ArtifactLocation.URI, "/") || strings.HasPrefix(loc.ArtifactLocation.URI, "..") {
		t.Fatalf("expected GitHub-safe relative URI, got %q", loc.ArtifactLocation.URI)
	}
	if loc.Region.StartLine <= 1 {
		t.Fatalf("expected exact component startLine > 1 in CBOM JSON, got %d", loc.Region.StartLine)
	}

	// 2. Passing CBOM must still emit `"results": []` (never null).
	passBOM, err := cbom.BuildFromProbeReport(&model.ProbeReport{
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
			},
		},
	}, "0.2.0")
	if err != nil {
		t.Fatalf("BuildFromProbeReport: %v", err)
	}
	rawPass, _ := cbom.EncodeJSON(passBOM)
	passRes, err := policy.Evaluate(passBOM, pack)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	encodedPass, err := report.EncodeSARIF(report.BuildSARIF(passRes, "0.2.0", "out.cbom.json", rawPass))
	if err != nil {
		t.Fatalf("EncodeSARIF(pass): %v", err)
	}
	if !strings.Contains(string(encodedPass), `"results": []`) {
		t.Fatalf("expected empty JSON array for results, got:\n%s", string(encodedPass))
	}
}
