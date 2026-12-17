// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package schemas_test

import (
	"testing"

	"github.com/GnognoLuf/qcbom/schemas"
)

func TestNormalizeEllipticCurve(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"prime256v1", "nist/P-256", true},
		{"secp256r1", "nist/P-256", true},
		{"P-256", "nist/P-256", true},
		{"nistp256", "nist/P-256", true},
		{"nist/P-256", "nist/P-256", true},
		{"P-384", "nist/P-384", true},
		{"secp384r1", "nist/P-384", true},
		{"P-521", "nist/P-521", true},
		{"X25519", "other/Curve25519", true},
		{"curve25519", "other/Curve25519", true},
		{"Ed25519", "other/Ed25519", true},
		{"ssh-ed25519", "other/Ed25519", true},
		{"FRP256v1", "anssi/FRP256v1", true},
		{"not-a-curve", "", false},
	}

	for _, tc := range cases {
		got, ok := schemas.NormalizeEllipticCurve(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeEllipticCurve(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}
