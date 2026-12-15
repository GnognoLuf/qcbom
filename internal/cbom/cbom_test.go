// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cbom_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/schemas"
)

func emitTestCBOMIfConfigured(t *testing.T, name string, payload []byte) {
	t.Helper()
	outDir := os.Getenv("QCBOM_TEST_OUTPUT_DIR")
	if outDir == "" {
		return
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("create QCBOM_TEST_OUTPUT_DIR %q: %v", outDir, err)
	}
	outPath := filepath.Join(outDir, name)
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write test CBOM output %q: %v", outPath, err)
	}
}

func TestDefaultManifestGeneratesValidDraft7CBOM(t *testing.T) {
	bom, err := cbom.BuildBOM(cbom.DefaultManifest(), "0.1.0-test")
	if err != nil {
		t.Fatalf("BuildBOM failed: %v", err)
	}

	payload, err := cbom.EncodeJSON(bom)
	if err != nil {
		t.Fatalf("EncodeJSON failed: %v", err)
	}

	emitTestCBOMIfConfigured(t, "default-hybrid-pqc.cbom.json", payload)

	if err := schemas.ValidateCBOM(payload); err != nil {
		t.Fatalf("generated default CBOM failed Draft 7 validation:\n%v\nPayload:\n%s", err, string(payload))
	}
}

func TestManifestFixturesGenerateValidDraft7CBOMs(t *testing.T) {
	manifestGlob := filepath.Join("..", "..", "testdata", "manifests", "*.yaml")
	matches, err := filepath.Glob(manifestGlob)
	if err != nil {
		t.Fatalf("glob manifests: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("expected at least one YAML manifest fixture matching %s", manifestGlob)
	}

	for _, path := range matches {
		base := filepath.Base(path)
		t.Run(base, func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatalf("open %s: %v", path, err)
			}
			defer f.Close()

			m, err := cbom.ParseManifest(f)
			if err != nil {
				t.Fatalf("ParseManifest(%s) failed: %v", path, err)
			}

			bom, err := cbom.BuildBOM(m, "0.1.0-test")
			if err != nil {
				t.Fatalf("BuildBOM(%s) failed: %v", path, err)
			}

			payload, err := cbom.EncodeJSON(bom)
			if err != nil {
				t.Fatalf("EncodeJSON(%s) failed: %v", path, err)
			}

			outName := strings.TrimSuffix(base, filepath.Ext(base)) + ".cbom.json"
			emitTestCBOMIfConfigured(t, outName, payload)

			if err := schemas.ValidateCBOM(payload); err != nil {
				t.Fatalf("CBOM generated from %s failed Draft 7 validation:\n%v\nPayload:\n%s", path, err, string(payload))
			}
		})
	}
}

func TestGoldenCBOMFixturesValidateAgainstDraft7(t *testing.T) {
	cbomGlob := filepath.Join("..", "..", "testdata", "cbom", "*.json")
	matches, err := filepath.Glob(cbomGlob)
	if err != nil {
		t.Fatalf("glob golden CBOMs: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("expected at least one golden CBOM fixture matching %s", cbomGlob)
	}

	for _, path := range matches {
		base := filepath.Base(path)
		t.Run(base, func(t *testing.T) {
			payload, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}

			emitTestCBOMIfConfigured(t, "fixture-"+base, payload)

			if err := schemas.ValidateCBOM(payload); err != nil {
				t.Fatalf("golden CBOM fixture %s failed Draft 7 validation: %v", path, err)
			}
		})
	}
}
