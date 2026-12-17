// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package probe_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/internal/probe"
)

func buildKexInitPacket(kexList, hostKeyList []string) []byte {
	var payload bytes.Buffer
	payload.WriteByte(20) // SSH_MSG_KEXINIT
	payload.Write(make([]byte, 16))

	lists := [10]string{
		strings.Join(kexList, ","),
		strings.Join(hostKeyList, ","),
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"umac-128-etm@openssh.com",
		"umac-128-etm@openssh.com",
		"none",
		"none",
		"",
		"",
	}
	for _, l := range lists {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(l)))
		payload.Write(lenBuf[:])
		payload.WriteString(l)
	}
	payload.WriteByte(0)              // first_kex_packet_follows = FALSE
	payload.Write([]byte{0, 0, 0, 0}) // reserved uint32

	// Compute RFC 4253 binary packet framing (8-byte alignment, min 4 bytes padding).
	padLen := 8 - ((1 + payload.Len()) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + payload.Len() + padLen

	var pkt bytes.Buffer
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(pktLen))
	pkt.Write(lenHdr[:])
	pkt.WriteByte(byte(padLen))
	pkt.Write(payload.Bytes())
	pkt.Write(make([]byte, padLen))
	return pkt.Bytes()
}

func startMockSSHServer(t *testing.T, preBanner string, banner string, rawPacket []byte, clientBannerCh chan<- string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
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
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if preBanner != "" {
					_, _ = c.Write([]byte(preBanner))
				}
				// Pipeline server banner and KEXINIT in a single write like OpenSSH.
				var out bytes.Buffer
				out.WriteString(banner + "\r\n")
				out.Write(rawPacket)
				_, _ = c.Write(out.Bytes())

				br := bufio.NewReader(c)
				line, readErr := br.ReadString('\n')
				if readErr == nil && clientBannerCh != nil {
					select {
					case clientBannerCh <- line:
					default:
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func TestProbeSSHZeroAuthAndPQCAssessment(t *testing.T) {
	t.Run("OpenSSH 10.2 style server with preferred mlkem768x25519-sha256", func(t *testing.T) {
		clientBannerCh := make(chan string, 1)
		pkt := buildKexInitPacket(
			[]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ext-info-s"},
			[]string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"},
		)
		addr := startMockSSHServer(t, "Authorized access only\r\n", "SSH-2.0-OpenSSH_10.2p1 Ubuntu-1", pkt, clientBannerCh)

		finding, err := probe.ProbeSSH(context.Background(), addr, probe.SSHOptions{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("ProbeSSH failed: %v", err)
		}

		select {
		case gotClientBanner := <-clientBannerCh:
			if gotClientBanner != probe.ClientSSHBanner {
				t.Fatalf("client banner = %q, want %q", gotClientBanner, probe.ClientSSHBanner)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for client banner SSH-2.0-qcbom_0.2\\r\\n")
		}

		if finding.ServerBanner != "SSH-2.0-OpenSSH_10.2p1 Ubuntu-1" {
			t.Fatalf("ServerBanner = %q", finding.ServerBanner)
		}
		if finding.PreferredKex != "mlkem768x25519-sha256" {
			t.Fatalf("PreferredKex = %q", finding.PreferredKex)
		}
		if finding.PQCKexAssessment["mlkem768x25519-sha256"] != model.PQCKexPreferred {
			t.Fatalf("expected mlkem768x25519-sha256 preferred, got %v", finding.PQCKexAssessment)
		}
		if finding.PQCKexAssessment["sntrup761x25519-sha512"] != model.PQCKexPreferred {
			t.Fatalf("expected sntrup761x25519-sha512 preferred ahead of classical, got %v", finding.PQCKexAssessment)
		}
		if !slices.Equal(finding.MissingPQCKex, []string{"mlkem1024-sha384"}) {
			t.Fatalf("MissingPQCKex = %v, want [mlkem1024-sha384]", finding.MissingPQCKex)
		}
		if len(finding.DeprioritizedPQCKex) != 0 {
			t.Fatalf("expected zero deprioritized KEX, got %v", finding.DeprioritizedPQCKex)
		}
	})

	t.Run("deprioritized PQC behind classical curve25519-sha256", func(t *testing.T) {
		pkt := buildKexInitPacket(
			[]string{"curve25519-sha256", "mlkem768x25519-sha256", "mlkem1024-sha384"},
			[]string{"ssh-ed25519"},
		)
		addr := startMockSSHServer(t, "", "SSH-2.0-OpenSSH_10.0", pkt, nil)

		finding, err := probe.ProbeSSH(context.Background(), addr, probe.SSHOptions{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("ProbeSSH failed: %v", err)
		}
		if !slices.Equal(finding.DeprioritizedPQCKex, []string{"mlkem768x25519-sha256", "mlkem1024-sha384"}) {
			t.Fatalf("DeprioritizedPQCKex = %v", finding.DeprioritizedPQCKex)
		}
		if !slices.Equal(finding.MissingPQCKex, []string{"sntrup761x25519-sha512"}) {
			t.Fatalf("MissingPQCKex = %v", finding.MissingPQCKex)
		}
	})

	t.Run("rejects packet exceeding 35000 byte cap", func(t *testing.T) {
		var oversized bytes.Buffer
		var lenHdr [4]byte
		binary.BigEndian.PutUint32(lenHdr[:], 35001)
		oversized.Write(lenHdr[:])

		addr := startMockSSHServer(t, "", "SSH-2.0-OversizedTest", oversized.Bytes(), nil)
		if _, err := probe.ProbeSSH(context.Background(), addr, probe.SSHOptions{Timeout: 2 * time.Second}); err == nil {
			t.Fatal("expected error for packet_length > 35000")
		}
	})
}
