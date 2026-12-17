// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/GnognoLuf/qcbom/internal/cli"
)

func TestResolveExitCodeContract(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{
			name: "nil error returns 0 (pass)",
			err:  nil,
			want: ExitPass,
		},
		{
			name: "policy violation returns 1",
			err:  cli.NewPolicyViolationError(errors.New("RSA-2048 disallowed by PQC policy")),
			want: ExitPolicyViolation,
		},
		{
			name: "schema validation error returns 2",
			err:  cli.NewSchemaError(errors.New("Draft 7 validation failed")),
			want: ExitError,
		},
		{
			name: "network error wrapper returns 2",
			err:  cli.NewNetworkError(errors.New("connection refused")),
			want: ExitError,
		},
		{
			name: "stdlib net.Error returns 2",
			err:  &net.DNSError{Err: "no such host", Name: "example.invalid"},
			want: ExitError,
		},
		{
			name: "runtime error wrapper returns 2",
			err:  cli.NewRuntimeError("open %q: file not found", "missing.yaml"),
			want: ExitError,
		},
		{
			name: "unclassified runtime or flag error returns 2",
			err:  errors.New("unknown flag: --bad"),
			want: ExitError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveExitCode(tc.err); got != tc.want {
				t.Fatalf("ResolveExitCode(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

func TestRunExitCodesEndToEnd(t *testing.T) {
	t.Run("pass returns 0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"registry"}, &out, &errBuf)
		if code != ExitPass {
			t.Fatalf("run(registry) = %d, want %d; stderr=%s", code, ExitPass, errBuf.String())
		}
	})

	t.Run("missing file runtime error returns 2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"validate", filepath.Join(t.TempDir(), "does-not-exist.json")}, &out, &errBuf)
		if code != ExitError {
			t.Fatalf("run(validate missing) = %d, want %d", code, ExitError)
		}
	})

	t.Run("schema validation failure returns 2", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "invalid.cbom.json")
		badJSON := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"cryptographic-asset","name":"bad","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"algorithmFamily":"INVALID"}}}]}`)
		if err := os.WriteFile(badFile, badJSON, 0o644); err != nil {
			t.Fatalf("write invalid CBOM: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"validate", badFile}, &out, &errBuf)
		if code != ExitError {
			t.Fatalf("run(validate invalid schema) = %d, want %d", code, ExitError)
		}
	})

	t.Run("invalid CLI flag returns 2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"--unknown-flag"}, &out, &errBuf)
		if code != ExitError {
			t.Fatalf("run(--unknown-flag) = %d, want %d", code, ExitError)
		}
	})
}
