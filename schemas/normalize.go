// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package schemas

import (
	"strings"
	"sync"
)

var (
	registryOnce    sync.Once
	defaultRegistry *CryptographyRegistry
	registryErr     error
)

// DefaultCryptographyRegistry returns a cached instance of cryptography-defs.json.
func DefaultCryptographyRegistry() (*CryptographyRegistry, error) {
	registryOnce.Do(func() {
		defaultRegistry, registryErr = LoadCryptographyRegistry()
	})
	return defaultRegistry, registryErr
}

var canonicalCurveAliases = map[string]string{
	"p-192":               "nist/P-192",
	"p192":                "nist/P-192",
	"prime192v1":          "nist/P-192",
	"secp192r1":           "nist/P-192",
	"p-224":               "nist/P-224",
	"p224":                "nist/P-224",
	"curvep224":           "nist/P-224",
	"nistp224":            "nist/P-224",
	"secp224r1":           "nist/P-224",
	"p-256":               "nist/P-256",
	"p256":                "nist/P-256",
	"curvep256":           "nist/P-256",
	"nistp256":            "nist/P-256",
	"secp256r1":           "nist/P-256",
	"prime256v1":          "nist/P-256",
	"1.2.840.10045.3.1.7": "nist/P-256",
	"p-384":               "nist/P-384",
	"p384":                "nist/P-384",
	"curvep384":           "nist/P-384",
	"nistp384":            "nist/P-384",
	"secp384r1":           "nist/P-384",
	"1.3.132.0.34":        "nist/P-384",
	"p-521":               "nist/P-521",
	"p521":                "nist/P-521",
	"curvep521":           "nist/P-521",
	"nistp521":            "nist/P-521",
	"secp521r1":           "nist/P-521",
	"1.3.132.0.35":        "nist/P-521",
	"secp256k1":           "secg/secp256k1",
	"x25519":              "other/Curve25519",
	"curve25519":          "other/Curve25519",
	"1.3.101.110":         "other/Curve25519",
	"x448":                "other/Curve448",
	"curve448":            "other/Curve448",
	"1.3.101.111":         "other/Curve448",
	"ed25519":             "other/Ed25519",
	"ssh-ed25519":         "other/Ed25519",
	"1.3.101.112":         "other/Ed25519",
	"ed448":               "other/Ed448",
	"1.3.101.113":         "other/Ed448",
}

// NormalizeEllipticCurve maps a TLS NamedGroup, X.509 curve name/OID, OpenSSL
// curve identifier, or SSH curve name to its canonical "<group>/<curve>" entry
// verified against embedded schemas/cryptography-defs.json.
func NormalizeEllipticCurve(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}

	reg, err := DefaultCryptographyRegistry()
	if err != nil {
		return "", false
	}

	if reg.HasEllipticCurve(trimmed) {
		return trimmed, true
	}

	if mapped, ok := canonicalCurveAliases[strings.ToLower(trimmed)]; ok {
		if reg.HasEllipticCurve(mapped) {
			return mapped, true
		}
	}

	lower := strings.ToLower(trimmed)
	for _, fam := range reg.EllipticCurves {
		for _, c := range fam.Curves {
			full := fam.Name + "/" + c.Name
			if strings.ToLower(full) == lower ||
				strings.ToLower(c.Name) == lower ||
				(c.OID != "" && c.OID == trimmed) {
				return full, true
			}
		}
	}

	return "", false
}
