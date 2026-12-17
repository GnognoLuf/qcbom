// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GnognoLuf/qcbom/internal/cli"
	"github.com/GnognoLuf/qcbom/schemas"
)

func TestProbeCLICommandEndToEnd(t *testing.T) {
	// Start ephemeral TLS 1.3 server
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, acceptErr := tlsLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	// Start ephemeral SSH 2.0 server
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer sshLn.Close()
	go func() {
		for {
			c, acceptErr := sshLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				var payload bytes.Buffer
				payload.WriteByte(20)
				payload.Write(make([]byte, 16))
				lists := [10]string{
					"mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
					"ssh-ed25519,ecdsa-sha2-nistp256",
					"aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
					"hmac-sha2-256", "hmac-sha2-256",
					"none", "none", "", "",
				}
				for _, l := range lists {
					var lb [4]byte
					binary.BigEndian.PutUint32(lb[:], uint32(len(l)))
					payload.Write(lb[:])
					payload.WriteString(l)
				}
				payload.Write([]byte{0, 0, 0, 0, 0})
				pad := 8 - ((1 + payload.Len()) % 8)
				if pad < 4 {
					pad += 8
				}
				var pkt bytes.Buffer
				pkt.WriteString("SSH-2.0-OpenSSH_10.2\r\n")
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(1+payload.Len()+pad))
				pkt.Write(hdr[:])
				pkt.WriteByte(byte(pad))
				pkt.Write(payload.Bytes())
				pkt.Write(make([]byte, pad))
				_, _ = conn.Write(pkt.Bytes())
				buf := make([]byte, 64)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

	outCBOM := filepath.Join(t.TempDir(), "out.cbom.json")
	var probeOut bytes.Buffer
	probeCmd := cli.NewRootCmd()
	probeCmd.SetOut(&probeOut)
	probeCmd.SetErr(&probeOut)
	probeCmd.SetArgs([]string{
		"probe",
		"--tls", tlsLn.Addr().String(),
		"--ssh", sshLn.Addr().String(),
		"-o", outCBOM,
	})
	if err := probeCmd.Execute(); err != nil {
		t.Fatalf("qcbom probe failed: %v\noutput: %s", err, probeOut.String())
	}

	raw, err := os.ReadFile(outCBOM)
	if err != nil {
		t.Fatalf("read probe output: %v", err)
	}
	if err := schemas.ValidateCBOM(raw); err != nil {
		t.Fatalf("ValidateCBOM failed on qcbom probe output: %v", err)
	}

	if outDir := os.Getenv("QCBOM_TEST_OUTPUT_DIR"); outDir != "" {
		_ = os.MkdirAll(outDir, 0o755)
		_ = os.WriteFile(filepath.Join(outDir, "cli-probe-live.cbom.json"), raw, 0o644)
	}

	var valOut bytes.Buffer
	valCmd := cli.NewRootCmd()
	valCmd.SetOut(&valOut)
	valCmd.SetErr(&valOut)
	valCmd.SetArgs([]string{"validate", outCBOM})
	if err := valCmd.Execute(); err != nil {
		t.Fatalf("qcbom validate out.cbom.json failed: %v\noutput: %s", err, valOut.String())
	}
	if !strings.Contains(valOut.String(), "OK:") {
		t.Fatalf("unexpected validate output: %s", valOut.String())
	}
}
