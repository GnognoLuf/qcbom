// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GnognoLuf/qcbom/internal/cli"
	"github.com/GnognoLuf/qcbom/schemas"
)

func TestGenerateAndValidateCLI(t *testing.T) {
	tmpDir := t.TempDir()
	cbomFile := filepath.Join(tmpDir, "cli-generated.cbom.json")

	var genOut bytes.Buffer
	genCmd := cli.NewRootCmd()
	genCmd.SetOut(&genOut)
	genCmd.SetErr(&genOut)
	genCmd.SetArgs([]string{"generate", "--output", cbomFile})
	if err := genCmd.Execute(); err != nil {
		t.Fatalf("qcbom generate failed: %v\noutput: %s", err, genOut.String())
	}

	raw, err := os.ReadFile(cbomFile)
	if err != nil {
		t.Fatalf("read generated CBOM: %v", err)
	}
	if err := schemas.ValidateCBOM(raw); err != nil {
		t.Fatalf("CLI-generated CBOM failed Draft 7 schema validation: %v", err)
	}

	if outDir := os.Getenv("QCBOM_TEST_OUTPUT_DIR"); outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatalf("mkdir QCBOM_TEST_OUTPUT_DIR: %v", err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "cli-generated.cbom.json"), raw, 0o644); err != nil {
			t.Fatalf("copy CLI CBOM to QCBOM_TEST_OUTPUT_DIR: %v", err)
		}
	}

	var valOut bytes.Buffer
	valCmd := cli.NewRootCmd()
	valCmd.SetOut(&valOut)
	valCmd.SetErr(&valOut)
	valCmd.SetArgs([]string{"validate", cbomFile})
	if err := valCmd.Execute(); err != nil {
		t.Fatalf("qcbom validate failed: %v\noutput: %s", err, valOut.String())
	}
	if !strings.Contains(valOut.String(), "OK:") {
		t.Fatalf("unexpected validate output: %s", valOut.String())
	}
}

func TestRegistryCommand(t *testing.T) {
	var out bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"registry"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("qcbom registry failed: %v", err)
	}
	if !strings.Contains(out.String(), "CycloneDX Cryptography Registry") {
		t.Fatalf("unexpected registry output: %s", out.String())
	}
}
