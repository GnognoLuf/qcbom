// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package probe_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/GnognoLuf/qcbom/internal/probe"
)

func generateTestPKI(t *testing.T) (tls.Certificate, *x509.Certificate, *x509.CertPool) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "qcbom-test-root-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(200),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return tlsCert, leafCert, pool
}

func startLocalTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func TestProbeTLSThreePassMatrix(t *testing.T) {
	tlsCert, leafCert, rootPool := generateTestPKI(t)
	wantTBSSum := sha256.Sum256(leafCert.RawTBSCertificate)
	wantTBSHex := hex.EncodeToString(wantTBSSum[:])

	t.Run("prefers hybrid X25519MLKEM768 with TLS 1.2 legacy enabled", func(t *testing.T) {
		addr := startLocalTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{tlsCert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		})

		finding, err := probe.ProbeTLS(context.Background(), addr, probe.TLSOptions{
			Timeout:    2 * time.Second,
			ServerName: "localhost",
			RootCAs:    rootPool,
		})
		if err != nil {
			t.Fatalf("ProbeTLS failed: %v", err)
		}

		if !finding.TLS13Supported || !finding.PrefersHybridMLKEM768 || !finding.SupportsHybridMLKEM768 {
			t.Fatalf("expected hybrid X25519MLKEM768 preferred and supported, got %+v", finding)
		}
		if finding.HybridDeprioritized {
			t.Fatalf("expected HybridDeprioritized=false when hybrid is preferred")
		}
		if !finding.SupportsClassicalTLS13 || !slices.Contains(finding.ClassicalTLS13Groups, "X25519") || !slices.Contains(finding.ClassicalTLS13Groups, "P-256") {
			t.Fatalf("expected classical groups X25519 & P-256, got %v", finding.ClassicalTLS13Groups)
		}
		if !finding.LegacyTLS12Supported || finding.LegacyProtocol != "1.2" {
			t.Fatalf("expected LegacyTLS12Supported=true (1.2), got %+v", finding)
		}
		if len(finding.Certificates) != 2 {
			t.Fatalf("expected 2 certificates in chain, got %d", len(finding.Certificates))
		}
		leaf := finding.Certificates[0]
		if !leaf.SystemRootVerified {
			t.Fatalf("expected leaf certificate verified against custom root pool, err=%s", leaf.VerificationError)
		}
		if leaf.TBSSHA256 != wantTBSHex {
			t.Fatalf("TBSSHA256 = %s, want %s", leaf.TBSSHA256, wantTBSHex)
		}
		if leaf.PublicKeyAlgorithm != "ECDSA" || leaf.PublicKeyCurve != "P-256" {
			t.Fatalf("unexpected public key info: alg=%s curve=%s", leaf.PublicKeyAlgorithm, leaf.PublicKeyCurve)
		}
	})

	t.Run("deprioritized hybrid X25519MLKEM768 detected in Pass 2", func(t *testing.T) {
		addr := startLocalTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				// Simulate a server that prefers classical X25519 whenever offered,
				// but supports X25519MLKEM768 when the client pins hybrid only.
				curves := []tls.CurveID{tls.X25519MLKEM768}
				if slices.Contains(chi.SupportedCurves, tls.X25519) {
					curves = []tls.CurveID{tls.X25519}
				}
				return &tls.Config{
					Certificates:     []tls.Certificate{tlsCert},
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: curves,
				}, nil
			},
		})

		finding, err := probe.ProbeTLS(context.Background(), addr, probe.TLSOptions{
			Timeout:    2 * time.Second,
			ServerName: "localhost",
		})
		if err != nil {
			t.Fatalf("ProbeTLS failed: %v", err)
		}

		if finding.PrefersHybridMLKEM768 {
			t.Fatalf("expected PrefersHybridMLKEM768=false")
		}
		if !finding.SupportsHybridMLKEM768 || !finding.HybridDeprioritized {
			t.Fatalf("expected SupportsHybridMLKEM768=true and HybridDeprioritized=true, got %+v", finding)
		}
		if finding.LegacyTLS12Supported {
			t.Fatalf("expected LegacyTLS12Supported=false on TLS 1.3-only server")
		}
		if finding.Certificates[0].SystemRootVerified {
			t.Fatalf("expected unverified status against host OS system roots for test cert")
		}
	})

	t.Run("prime256v1-only classical TLS 1.3 server", func(t *testing.T) {
		addr := startLocalTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{tlsCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		})

		finding, err := probe.ProbeTLS(context.Background(), addr, probe.TLSOptions{
			Timeout:    2 * time.Second,
			ServerName: "localhost",
		})
		if err != nil {
			t.Fatalf("ProbeTLS failed: %v", err)
		}

		if finding.PrefersHybridMLKEM768 || finding.SupportsHybridMLKEM768 {
			t.Fatalf("expected hybrid unsupported on P-256-only server, got %+v", finding)
		}
		if finding.DefaultGroup != "P-256" || !slices.Equal(finding.ClassicalTLS13Groups, []string{"P-256"}) {
			t.Fatalf("expected P-256 only, got default=%s classical=%v", finding.DefaultGroup, finding.ClassicalTLS13Groups)
		}
	})
}
