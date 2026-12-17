// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package probe implements live zero-destructive TLS and SSH cryptographic probers.
package probe

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/GnognoLuf/qcbom/internal/model"
)

// DefaultTimeout is the per-handshake timeout required for live probes (5s).
const DefaultTimeout = 5 * time.Second

// TLSOptions configures a 3-pass TLS probe.
type TLSOptions struct {
	// Timeout is the maximum duration for each individual handshake pass (defaults to 5s).
	Timeout time.Duration
	// ServerName overrides the SNI and hostname verification target if non-empty.
	ServerName string
	// RootCAs overrides the system root CA pool for certificate verification tests;
	// nil uses the host OS system root CA pool.
	RootCAs *x509.CertPool
	// Now overrides time.Now() during certificate validity verification if non-zero.
	Now time.Time
}

// ParseTarget splits an endpoint string into host, port, and normalized host:port,
// applying defaultPort when no port is specified.
func ParseTarget(raw string, defaultPort int) (host string, port int, addr string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, "", errors.New("empty probe target")
	}

	if h, pStr, splitErr := net.SplitHostPort(trimmed); splitErr == nil {
		if h == "" {
			return "", 0, "", fmt.Errorf("missing host in target %q", raw)
		}
		p, parseErr := strconv.Atoi(pStr)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", 0, "", fmt.Errorf("invalid port in target %q", raw)
		}
		return h, p, net.JoinHostPort(h, strconv.Itoa(p)), nil
	}

	// Handle bare IPv6 literal like "[::1]" or "::1" or bare hostname without port.
	unbracketed := strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	if strings.Contains(unbracketed, ":") && net.ParseIP(unbracketed) == nil {
		return "", 0, "", fmt.Errorf("malformed target %q", raw)
	}
	return unbracketed, defaultPort, net.JoinHostPort(unbracketed, strconv.Itoa(defaultPort)), nil
}

// ProbeTLS executes a 3-pass TLS handshake (5s timeout per pass by default)
// against target (host[:port], default port 443) and extracts normalized findings.
func ProbeTLS(ctx context.Context, target string, opts TLSOptions) (*model.TLSFinding, error) {
	host, port, addr, err := ParseTarget(target, 443)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	sni := opts.ServerName
	if sni == "" {
		sni = host
	}

	finding := &model.TLSFinding{
		Host:       host,
		Port:       port,
		Target:     addr,
		ServerName: sni,
	}

	var peerCerts []*x509.Certificate
	anyHandshakeSucceeded := false

	// Pass 1: Default modern (MinVersion: tls.VersionTLS13, default Go 1.25+ preferences).
	state1, dialErr1, hsErr1 := tlsHandshakePass(ctx, addr, timeout, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         sni,
		InsecureSkipVerify: true, // Verified explicitly against system roots below.
	})
	if dialErr1 != nil {
		return nil, fmt.Errorf("TLS connect %s: %w", addr, dialErr1)
	}
	if hsErr1 == nil {
		anyHandshakeSucceeded = true
		finding.TLS13Supported = true
		finding.NegotiatedVersion = tlsVersionString(state1.Version)
		finding.CipherSuiteID = state1.CipherSuite
		finding.CipherSuiteName = tls.CipherSuiteName(state1.CipherSuite)
		finding.DefaultCurveID = uint16(state1.CurveID)
		finding.DefaultGroup = CurveIDName(state1.CurveID)
		finding.PrefersHybridMLKEM768 = state1.CurveID == tls.X25519MLKEM768
		if len(state1.PeerCertificates) > 0 {
			peerCerts = state1.PeerCertificates
		}
	}

	// Pass 2: Pinned hybrid (Force CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}).
	state2, _, hsErr2 := tlsHandshakePass(ctx, addr, timeout, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		ServerName:         sni,
		InsecureSkipVerify: true,
	})
	if hsErr2 == nil && state2.CurveID == tls.X25519MLKEM768 {
		anyHandshakeSucceeded = true
		finding.TLS13Supported = true
		finding.SupportsHybridMLKEM768 = true
		finding.HybridDeprioritized = !finding.PrefersHybridMLKEM768
		if finding.NegotiatedVersion == "" {
			finding.NegotiatedVersion = tlsVersionString(state2.Version)
			finding.CipherSuiteID = state2.CipherSuite
			finding.CipherSuiteName = tls.CipherSuiteName(state2.CipherSuite)
		}
		if len(peerCerts) == 0 && len(state2.PeerCertificates) > 0 {
			peerCerts = state2.PeerCertificates
		}
	} else if finding.PrefersHybridMLKEM768 {
		// Pass 1 already proved X25519MLKEM768 negotiation.
		finding.SupportsHybridMLKEM768 = true
	}

	// Pass 3a: Classical TLS 1.3 fallback (X25519, CurveP256).
	state3a, _, hsErr3a := tlsHandshakePass(ctx, addr, timeout, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		ServerName:         sni,
		InsecureSkipVerify: true,
	})
	if hsErr3a == nil {
		anyHandshakeSucceeded = true
		finding.TLS13Supported = true
		finding.SupportsClassicalTLS13 = true
		finding.ClassicalTLS13Group = CurveIDName(state3a.CurveID)
		finding.ClassicalCipherSuite = tls.CipherSuiteName(state3a.CipherSuite)
		finding.ClassicalTLS13Groups = append(finding.ClassicalTLS13Groups, finding.ClassicalTLS13Group)
		if finding.NegotiatedVersion == "" {
			finding.NegotiatedVersion = tlsVersionString(state3a.Version)
			finding.CipherSuiteID = state3a.CipherSuite
			finding.CipherSuiteName = finding.ClassicalCipherSuite
		}
		if len(peerCerts) == 0 && len(state3a.PeerCertificates) > 0 {
			peerCerts = state3a.PeerCertificates
		}

		// Also check the secondary classical curve so ClassicalTLS13Groups is exact.
		var remainingCurve tls.CurveID
		switch state3a.CurveID {
		case tls.X25519:
			remainingCurve = tls.CurveP256
		case tls.CurveP256:
			remainingCurve = tls.X25519
		}
		if remainingCurve != 0 {
			state3aAlt, _, hsErrAlt := tlsHandshakePass(ctx, addr, timeout, &tls.Config{
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{remainingCurve},
				ServerName:         sni,
				InsecureSkipVerify: true,
			})
			if hsErrAlt == nil && state3aAlt.CurveID == remainingCurve {
				finding.ClassicalTLS13Groups = append(finding.ClassicalTLS13Groups, CurveIDName(state3aAlt.CurveID))
			}
		}
	}

	// Pass 3b: Legacy protocol exposure (MaxVersion: tls.VersionTLS12).
	legacySuites := allTLS12CipherSuiteIDs()
	state3b, _, hsErr3b := tlsHandshakePass(ctx, addr, timeout, &tls.Config{
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		CipherSuites:       legacySuites,
		ServerName:         sni,
		InsecureSkipVerify: true,
	})
	if hsErr3b == nil && state3b.Version <= tls.VersionTLS12 {
		anyHandshakeSucceeded = true
		finding.LegacyTLS12Supported = true
		finding.LegacyProtocol = tlsVersionString(state3b.Version)
		finding.LegacyCipherSuite = tls.CipherSuiteName(state3b.CipherSuite)
		if state3b.CurveID != 0 {
			finding.LegacyGroup = CurveIDName(state3b.CurveID)
		}
		if finding.NegotiatedVersion == "" {
			finding.NegotiatedVersion = finding.LegacyProtocol
			finding.CipherSuiteID = state3b.CipherSuite
			finding.CipherSuiteName = finding.LegacyCipherSuite
		}
		if len(peerCerts) == 0 && len(state3b.PeerCertificates) > 0 {
			peerCerts = state3b.PeerCertificates
		}
	}

	if !anyHandshakeSucceeded {
		return nil, fmt.Errorf("all TLS handshake passes failed against %s (pass1: %v; legacy: %v)", addr, hsErr1, hsErr3b)
	}

	finding.Certificates = extractCertificates(peerCerts, sni, opts.RootCAs, opts.Now)
	return finding, nil
}

func tlsHandshakePass(
	parentCtx context.Context,
	addr string,
	timeout time.Duration,
	tlsCfg *tls.Config,
) (state tls.ConnectionState, dialErr error, handshakeErr error) {
	passCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(passCtx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err, nil
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(passCtx); err != nil {
		return tls.ConnectionState{}, nil, err
	}
	return tlsConn.ConnectionState(), nil, nil
}

func extractCertificates(
	chain []*x509.Certificate,
	verifyHost string,
	rootCAs *x509.CertPool,
	now time.Time,
) []model.CertInfo {
	if len(chain) == 0 {
		return nil
	}

	intermediates := x509.NewCertPool()
	for _, ic := range chain[1:] {
		intermediates.AddCert(ic)
	}

	out := make([]model.CertInfo, 0, len(chain))
	for i, cert := range chain {
		tbsSum := sha256.Sum256(cert.RawTBSCertificate)
		pubAlg, pubSize, pubCurve := extractPublicKeyDetails(cert)

		verifyOpts := x509.VerifyOptions{
			Intermediates: intermediates,
			Roots:         rootCAs,
			CurrentTime:   now,
		}
		if i == 0 {
			verifyOpts.DNSName = verifyHost
		} else {
			verifyOpts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
		}

		verified := true
		verifyErrMsg := ""
		if _, err := cert.Verify(verifyOpts); err != nil {
			verified = false
			verifyErrMsg = err.Error()
		}

		serial := ""
		if cert.SerialNumber != nil {
			serial = cert.SerialNumber.Text(16)
		}

		out = append(out, model.CertInfo{
			Subject:            cert.Subject.String(),
			Issuer:             cert.Issuer.String(),
			SerialNumber:       serial,
			PublicKeyAlgorithm: pubAlg,
			PublicKeySize:      pubSize,
			PublicKeyCurve:     pubCurve,
			SignatureAlgorithm: cert.SignatureAlgorithm.String(),
			NotBefore:          cert.NotBefore.UTC(),
			NotAfter:           cert.NotAfter.UTC(),
			IsCA:               cert.IsCA,
			SystemRootVerified: verified,
			VerificationError:  verifyErrMsg,
			TBSSHA256:          hex.EncodeToString(tbsSum[:]),
		})
	}
	return out
}

func extractPublicKeyDetails(cert *x509.Certificate) (alg string, bitSize int, curve string) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen(), ""
	case *ecdsa.PublicKey:
		if pub.Curve != nil && pub.Curve.Params() != nil {
			return "ECDSA", pub.Curve.Params().BitSize, pub.Curve.Params().Name
		}
		return "ECDSA", 0, ""
	case ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519"
	case *ecdh.PublicKey:
		cName := fmt.Sprint(pub.Curve())
		return "ECDH", len(pub.Bytes()) * 8, cName
	default:
		return cert.PublicKeyAlgorithm.String(), 0, ""
	}
}

func allTLS12CipherSuiteIDs() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}

// IANA TLS NamedGroup identifiers for hybrid/pure PQC groups added after Go 1.25,
// defined numerically so the package compiles cleanly on Go 1.25+.
const (
	curveMLKEM1024          tls.CurveID = 0x0202 // 514
	curveSecP256r1MLKEM768  tls.CurveID = 0x11eb // 4587
	curveSecP384r1MLKEM1024 tls.CurveID = 0x11ed // 4589
)

// CurveIDName converts a tls.CurveID into a clean canonical identifier.
func CurveIDName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case curveSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case curveSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case curveMLKEM1024:
		return "MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return id.String()
	}
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
