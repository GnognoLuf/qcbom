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

	t.Run("policy check violation returns 1 and passing check returns 0", func(t *testing.T) {
		tmp := t.TempDir()
		downgraded := filepath.Join(tmp, "downgraded.cbom.json")
		downgradedJSON := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"bom-ref":"proto:tls:1.3:localhost:8443","type":"cryptographic-asset","name":"TLS-1.3","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3","relatedCryptographicAssets":[{"type":"algorithm","ref":"alg:ecdh-p-256"}]}}},{"bom-ref":"alg:ecdh-p-256","type":"cryptographic-asset","name":"ECDH-P-256","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"algorithmFamily":"ECDH","primitive":"key-agree","ellipticCurve":"nist/P-256","nistQuantumSecurityLevel":0}}}]}`)
		if err := os.WriteFile(downgraded, downgradedJSON, 0o644); err != nil {
			t.Fatalf("write downgraded CBOM: %v", err)
		}

		var sarifOut, errBuf bytes.Buffer
		code := run([]string{"check", "--cbom", downgraded, "--pack", "hndl-baseline-2027", "--format", "sarif"}, &sarifOut, &errBuf)
		if code != ExitPolicyViolation {
			t.Fatalf("run(check downgraded) = %d, want %d (policy violation)", code, ExitPolicyViolation)
		}

		compliant := filepath.Join(tmp, "compliant.cbom.json")
		compliantJSON := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"bom-ref":"proto:tls:1.3:localhost:8443","type":"cryptographic-asset","name":"TLS-1.3","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3","relatedCryptographicAssets":[{"type":"algorithm","ref":"alg:hybrid:x25519mlkem768"}]}}},{"bom-ref":"alg:hybrid:x25519mlkem768","type":"cryptographic-asset","name":"X25519MLKEM768","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"combiner","nistQuantumSecurityLevel":3}}}]}`)
		if err := os.WriteFile(compliant, compliantJSON, 0o644); err != nil {
			t.Fatalf("write compliant CBOM: %v", err)
		}

		sarifOut.Reset()
		errBuf.Reset()
		code = run([]string{"check", "--cbom", compliant, "--pack", "hndl-baseline-2027", "--format", "sarif"}, &sarifOut, &errBuf)
		if code != ExitPass {
			t.Fatalf("run(check compliant) = %d, want %d; stderr=%s", code, ExitPass, errBuf.String())
		}
	})
}
