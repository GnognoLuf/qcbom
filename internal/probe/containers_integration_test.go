// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

//go:build containers

package probe_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/internal/probe"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func TestLiveContainersExactOutcomes(t *testing.T) {
	ctx := context.Background()

	t.Run("1_debian13_nginx_default", func(t *testing.T) {
		addr := envOrDefault("QCBOM_DEB13_DEFAULT_ADDR", "localhost:18441")
		f, err := probe.ProbeTLS(ctx, addr, probe.TLSOptions{Timeout: 5 * time.Second, ServerName: "localhost"})
		if err != nil {
			t.Fatalf("ProbeTLS(%s) failed: %v", addr, err)
		}
		t.Logf("debian:13 default TLSFinding: defaultGroup=%s prefersHybrid=%v supportsHybrid=%v classical=%v legacy=%s",
			f.DefaultGroup, f.PrefersHybridMLKEM768, f.SupportsHybridMLKEM768, f.ClassicalTLS13Groups, f.LegacyProtocol)

		if !f.TLS13Supported {
			t.Fatal("expected TLS 1.3 supported")
		}
		if !f.PrefersHybridMLKEM768 || f.DefaultGroup != "X25519MLKEM768" {
			t.Fatalf("expected debian:13 OpenSSL 3.5+ to prefer X25519MLKEM768, got group=%q prefers=%v", f.DefaultGroup, f.PrefersHybridMLKEM768)
		}
		if !f.SupportsHybridMLKEM768 || f.HybridDeprioritized {
			t.Fatalf("expected SupportsHybridMLKEM768=true, HybridDeprioritized=false; got %+v", f)
		}
		if !f.SupportsClassicalTLS13 || !slices.Contains(f.ClassicalTLS13Groups, "X25519") || !slices.Contains(f.ClassicalTLS13Groups, "P-256") {
			t.Fatalf("expected classical fallback groups X25519 and P-256, got %v", f.ClassicalTLS13Groups)
		}
		if !f.LegacyTLS12Supported || f.LegacyProtocol != "1.2" {
			t.Fatalf("expected legacy TLS 1.2 exposure recorded, got supported=%v proto=%q", f.LegacyTLS12Supported, f.LegacyProtocol)
		}
		if len(f.Certificates) == 0 || f.Certificates[0].SystemRootVerified || len(f.Certificates[0].TBSSHA256) != 64 {
			t.Fatalf("unexpected self-signed cert extraction: %+v", f.Certificates)
		}
	})

	t.Run("2_debian13_nginx_prime256v1", func(t *testing.T) {
		addr := envOrDefault("QCBOM_DEB13_P256_ADDR", "localhost:18442")
		f, err := probe.ProbeTLS(ctx, addr, probe.TLSOptions{Timeout: 5 * time.Second, ServerName: "localhost"})
		if err != nil {
			t.Fatalf("ProbeTLS(%s) failed: %v", addr, err)
		}
		t.Logf("debian:13 prime256v1 TLSFinding: defaultGroup=%s prefersHybrid=%v supportsHybrid=%v classical=%v",
			f.DefaultGroup, f.PrefersHybridMLKEM768, f.SupportsHybridMLKEM768, f.ClassicalTLS13Groups)

		if !f.TLS13Supported {
			t.Fatal("expected TLS 1.3 supported")
		}
		if f.PrefersHybridMLKEM768 || f.SupportsHybridMLKEM768 || f.HybridDeprioritized {
			t.Fatalf("expected hybrid X25519MLKEM768 unsupported when ssl_ecdh_curve prime256v1 is set, got %+v", f)
		}
		if f.DefaultGroup != "P-256" {
			t.Fatalf("expected DefaultGroup=P-256, got %q", f.DefaultGroup)
		}
		if !slices.Equal(f.ClassicalTLS13Groups, []string{"P-256"}) {
			t.Fatalf("expected ClassicalTLS13Groups=[P-256], got %v", f.ClassicalTLS13Groups)
		}
		if !f.LegacyTLS12Supported || f.LegacyGroup != "P-256" {
			t.Fatalf("expected TLS 1.2 with P-256, got supported=%v group=%q", f.LegacyTLS12Supported, f.LegacyGroup)
		}
	})

	t.Run("3_ubuntu2404_nginx_openssl30", func(t *testing.T) {
		addr := envOrDefault("QCBOM_UBU2404_NGINX_ADDR", "localhost:18443")
		f, err := probe.ProbeTLS(ctx, addr, probe.TLSOptions{Timeout: 5 * time.Second, ServerName: "localhost"})
		if err != nil {
			t.Fatalf("ProbeTLS(%s) failed: %v", addr, err)
		}
		t.Logf("ubuntu:24.04 OpenSSL 3.0 TLSFinding: defaultGroup=%s prefersHybrid=%v supportsHybrid=%v classical=%v legacy=%s",
			f.DefaultGroup, f.PrefersHybridMLKEM768, f.SupportsHybridMLKEM768, f.ClassicalTLS13Groups, f.LegacyProtocol)

		if !f.TLS13Supported {
			t.Fatal("expected TLS 1.3 supported")
		}
		if f.PrefersHybridMLKEM768 || f.SupportsHybridMLKEM768 {
			t.Fatalf("expected OpenSSL 3.0 to lack X25519MLKEM768, got %+v", f)
		}
		if !f.SupportsClassicalTLS13 || !slices.Contains(f.ClassicalTLS13Groups, "X25519") || !slices.Contains(f.ClassicalTLS13Groups, "P-256") {
			t.Fatalf("expected classical groups X25519 & P-256 on OpenSSL 3.0, got %v", f.ClassicalTLS13Groups)
		}
		if !f.LegacyTLS12Supported || f.LegacyProtocol != "1.2" {
			t.Fatalf("expected TLS 1.2 legacy exposure on Ubuntu 24.04 nginx, got %+v", f)
		}
	})

	t.Run("4_ubuntu2604_openssh_10_2", func(t *testing.T) {
		addr := envOrDefault("QCBOM_UBU2604_SSH_ADDR", "localhost:12221")
		f, err := probe.ProbeSSH(ctx, addr, probe.SSHOptions{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("ProbeSSH(%s) failed: %v", addr, err)
		}
		t.Logf("ubuntu:26.04 SSHFinding: banner=%q preferredKex=%q assessment=%v missing=%v",
			f.ServerBanner, f.PreferredKex, f.PQCKexAssessment, f.MissingPQCKex)

		if !strings.HasPrefix(f.ServerBanner, "SSH-2.0-OpenSSH_10.") {
			t.Fatalf("expected OpenSSH 10.x banner on ubuntu:26.04, got %q", f.ServerBanner)
		}
		if f.PreferredKex != "mlkem768x25519-sha256" {
			t.Fatalf("expected PreferredKex=mlkem768x25519-sha256, got %q (all=%v)", f.PreferredKex, f.KexAlgorithms)
		}
		if f.PQCKexAssessment["mlkem768x25519-sha256"] != model.PQCKexPreferred {
			t.Fatalf("expected mlkem768x25519-sha256 preferred, got %v", f.PQCKexAssessment)
		}
		if f.PQCKexAssessment["sntrup761x25519-sha512"] != model.PQCKexPreferred {
			t.Fatalf("expected sntrup761x25519-sha512 preferred ahead of classical KEX, got %v", f.PQCKexAssessment)
		}
		if len(f.DeprioritizedPQCKex) != 0 {
			t.Fatalf("expected no deprioritized PQC KEX on OpenSSH 10.2, got %v", f.DeprioritizedPQCKex)
		}
		if !slices.Contains(f.ServerHostKeyAlgorithms, "ssh-ed25519") {
			t.Fatalf("expected ssh-ed25519 in host key algorithms: %v", f.ServerHostKeyAlgorithms)
		}
	})

	t.Run("5_ubuntu2404_openssh_9_6", func(t *testing.T) {
		addr := envOrDefault("QCBOM_UBU2404_SSH_ADDR", "localhost:12222")
		f, err := probe.ProbeSSH(ctx, addr, probe.SSHOptions{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("ProbeSSH(%s) failed: %v", addr, err)
		}
		t.Logf("ubuntu:24.04 SSHFinding: banner=%q preferredKex=%q assessment=%v missing=%v",
			f.ServerBanner, f.PreferredKex, f.PQCKexAssessment, f.MissingPQCKex)

		if !strings.HasPrefix(f.ServerBanner, "SSH-2.0-OpenSSH_9.6") {
			t.Fatalf("expected OpenSSH 9.6 banner on ubuntu:24.04, got %q", f.ServerBanner)
		}
		for _, alg := range probe.TrackedPQCKexAlgorithms {
			if f.PQCKexAssessment[alg] != model.PQCKexMissing {
				t.Fatalf("expected %s flagged missing on OpenSSH 9.6, got %s (kex=%v)", alg, f.PQCKexAssessment[alg], f.KexAlgorithms)
			}
		}
		if !slices.Contains(f.KexAlgorithms, "sntrup761x25519-sha512@openssh.com") {
			t.Fatalf("expected pre-RFC sntrup761x25519-sha512@openssh.com in OpenSSH 9.6 kex list: %v", f.KexAlgorithms)
		}
	})
}
