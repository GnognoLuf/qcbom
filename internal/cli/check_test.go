// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/internal/cli"
	"github.com/GnognoLuf/qcbom/internal/model"
)

func TestCheckCommandExitCodesAndSARIF(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Passing CBOM (hybrid X25519MLKEM768) -> exit 0, valid SARIF with 0 results
	passBOM, err := cbom.BuildFromProbeReport(&model.ProbeReport{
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
			},
		},
	}, "0.2.0")
	if err != nil {
		t.Fatalf("BuildFromProbeReport(pass): %v", err)
	}
	passBytes, _ := cbom.EncodeJSON(passBOM)
	passFile := filepath.Join(tmpDir, "pass.cbom.json")
	if err := os.WriteFile(passFile, passBytes, 0o644); err != nil {
		t.Fatalf("write pass file: %v", err)
	}

	var passOut, passErr bytes.Buffer
	passCmd := cli.NewRootCmd()
	passCmd.SetOut(&passOut)
	passCmd.SetErr(&passErr)
	passCmd.SetArgs([]string{"check", "--cbom", passFile, "--pack", "hndl-baseline-2027", "--format", "sarif"})
	if err := passCmd.Execute(); err != nil {
		t.Fatalf("expected nil error (exit 0) on passing CBOM, got: %v", err)
	}
	var passSARIF map[string]any
	if err := json.Unmarshal(passOut.Bytes(), &passSARIF); err != nil {
		t.Fatalf("stdout is not valid SARIF JSON: %v\n%s", err, passOut.String())
	}

	// 2. Failing CycloneDX 1.6 CBOM via --from-cbom -> policy violation error (exit 1) AND valid SARIF on stdout
	cdx16Fail := []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [
    {
      "bom-ref": "proto:tls:1.3:localhost:8443",
      "type": "cryptographic-asset",
      "name": "TLS-1.3",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "tls",
          "version": "1.3",
          "cryptoRefArray": ["alg:p256"]
        }
      }
    },
    {
      "bom-ref": "alg:p256",
      "type": "cryptographic-asset",
      "name": "ECDH-P256",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "key-agree",
          "curve": "prime256v1"
        }
      }
    }
  ]
}`)
	failFile := filepath.Join(tmpDir, "fail-1.6.cbom.json")
	if err := os.WriteFile(failFile, cdx16Fail, 0o644); err != nil {
		t.Fatalf("write fail file: %v", err)
	}

	var failOut, failErr bytes.Buffer
	failCmd := cli.NewRootCmd()
	failCmd.SetOut(&failOut)
	failCmd.SetErr(&failErr)
	failCmd.SetArgs([]string{"check", "--from-cbom", failFile, "--pack", "hndl-baseline-2027", "--format", "sarif"})
	execErr := failCmd.Execute()
	if execErr == nil {
		t.Fatal("expected policy violation error on downgraded CBOM")
	}
	if !errors.Is(execErr, cli.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation (exit code 1), got: %v", execErr)
	}

	var failSARIF struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(failOut.Bytes(), &failSARIF); err != nil {
		t.Fatalf("stdout on policy failure must still be valid SARIF JSON: %v\n%s", err, failOut.String())
	}
	if failSARIF.Version != "2.1.0" || len(failSARIF.Runs) != 1 || len(failSARIF.Runs[0].Results) == 0 {
		t.Fatalf("expected SARIF 2.1.0 findings on downgraded CBOM, got %+v", failSARIF)
	}
}
