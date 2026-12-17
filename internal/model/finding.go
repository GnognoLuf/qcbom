// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package model defines normalized network discovery findings decoupled from
// CycloneDX serialization.
package model

import "time"

// ProbeReport aggregates normalized live TLS and SSH probe findings.
type ProbeReport struct {
	Timestamp time.Time    `json:"timestamp"`
	TLS       []TLSFinding `json:"tls,omitempty"`
	SSH       []SSHFinding `json:"ssh,omitempty"`
}

// TLSFinding captures the 3-pass TLS handshake results and peer certificate chain
// for a single host:port endpoint.
type TLSFinding struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Target     string `json:"target"`
	ServerName string `json:"serverName,omitempty"`

	// Pass 1 (Default modern, MinVersion TLS 1.3, Go 1.25+ default preferences)
	TLS13Supported        bool   `json:"tls13Supported"`
	NegotiatedVersion     string `json:"negotiatedVersion,omitempty"`
	CipherSuiteID         uint16 `json:"cipherSuiteId,omitempty"`
	CipherSuiteName       string `json:"cipherSuiteName,omitempty"`
	DefaultCurveID        uint16 `json:"defaultCurveId,omitempty"`
	DefaultGroup          string `json:"defaultGroup,omitempty"`
	PrefersHybridMLKEM768 bool   `json:"prefersHybridMlkem768"`

	// Pass 2 (Pinned hybrid: []tls.CurveID{tls.X25519MLKEM768})
	SupportsHybridMLKEM768 bool `json:"supportsHybridMlkem768"`
	HybridDeprioritized    bool `json:"hybridDeprioritized"`

	// Pass 3a (Classical TLS 1.3 fallback: X25519, CurveP256)
	SupportsClassicalTLS13 bool     `json:"supportsClassicalTls13"`
	ClassicalTLS13Group    string   `json:"classicalTls13Group,omitempty"`
	ClassicalTLS13Groups   []string `json:"classicalTls13Groups,omitempty"`
	ClassicalCipherSuite   string   `json:"classicalCipherSuite,omitempty"`

	// Pass 3b (Legacy protocol exposure: MaxVersion TLS 1.2)
	LegacyTLS12Supported bool   `json:"legacyTls12Supported"`
	LegacyProtocol       string `json:"legacyProtocol,omitempty"`
	LegacyCipherSuite    string `json:"legacyCipherSuite,omitempty"`
	LegacyGroup          string `json:"legacyGroup,omitempty"`

	// Peer certificate chain extracted during handshake
	Certificates []CertInfo `json:"certificates,omitempty"`
}

// CertInfo describes a normalized X.509 certificate extracted from state.PeerCertificates.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SerialNumber       string    `json:"serialNumber"`
	PublicKeyAlgorithm string    `json:"publicKeyAlgorithm"`
	PublicKeySize      int       `json:"publicKeySize,omitempty"`
	PublicKeyCurve     string    `json:"publicKeyCurve,omitempty"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	IsCA               bool      `json:"isCa"`
	SystemRootVerified bool      `json:"systemRootVerified"`
	VerificationError  string    `json:"verificationError,omitempty"`
	TBSSHA256          string    `json:"tbsSha256"`
}

// PQCKexStatus classifies how a tracked PQC/hybrid SSH KEX algorithm is advertised.
type PQCKexStatus string

const (
	PQCKexPreferred     PQCKexStatus = "preferred"
	PQCKexDeprioritized PQCKexStatus = "deprioritized"
	PQCKexMissing       PQCKexStatus = "missing"
)

// SSHFinding captures zero-auth RFC 4253 SSH banner and SSH_MSG_KEXINIT findings
// for a single host:port endpoint.
type SSHFinding struct {
	Host                    string                  `json:"host"`
	Port                    int                     `json:"port"`
	Target                  string                  `json:"target"`
	ServerBanner            string                  `json:"serverBanner"`
	KexAlgorithms           []string                `json:"kexAlgorithms"`
	ServerHostKeyAlgorithms []string                `json:"serverHostKeyAlgorithms"`
	EncryptionAlgorithmsS2C []string                `json:"encryptionAlgorithmsS2C,omitempty"`
	MACAlgorithmsS2C        []string                `json:"macAlgorithmsS2C,omitempty"`
	PreferredKex            string                  `json:"preferredKex,omitempty"`
	PQCKexAssessment        map[string]PQCKexStatus `json:"pqcKexAssessment"`
	MissingPQCKex           []string                `json:"missingPqcKex,omitempty"`
	DeprioritizedPQCKex     []string                `json:"deprioritizedPqcKex,omitempty"`
}
