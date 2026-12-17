// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/GnognoLuf/qcbom/internal/model"
)

const (
	// ClientSSHBanner is the identification string sent by qcbom per RFC 4253 §4.2.
	ClientSSHBanner = "SSH-2.0-qcbom_0.2\r\n"

	// MaxSSHPacketLength caps the RFC 4253 binary packet length at 35,000 bytes.
	MaxSSHPacketLength = 35000

	// sshMsgKexInit is the RFC 4253 §7.1 message number for SSH_MSG_KEXINIT.
	sshMsgKexInit byte = 20

	maxPreBannerLines = 32
	maxBannerLineLen  = 512
)

// TrackedPQCKexAlgorithms lists the PQC / hybrid SSH KEX algorithms audited for
// presence and server preference priority.
var TrackedPQCKexAlgorithms = []string{
	"mlkem768x25519-sha256",
	"mlkem1024-sha384",
	"sntrup761x25519-sha512",
}

var knownPQCKexSet = map[string]bool{
	"mlkem768x25519-sha256":              true,
	"mlkem1024-sha384":                   true,
	"mlkem768nistp256-sha256":            true,
	"mlkem1024nistp384-sha384":           true,
	"sntrup761x25519-sha512":             true,
	"sntrup761x25519-sha512@openssh.com": true,
}

var sshPseudoKexSet = map[string]bool{
	"ext-info-s":                   true,
	"ext-info-c":                   true,
	"kex-strict-s-v00@openssh.com": true,
	"kex-strict-c-v00@openssh.com": true,
}

// SSHOptions configures a zero-auth raw TCP SSH KEXINIT probe.
type SSHOptions struct {
	// Timeout caps the TCP connection, banner exchange, and KEXINIT read (defaults to 5s).
	Timeout time.Duration
}

// ProbeSSH performs a zero-auth raw TCP RFC 4253 banner and SSH_MSG_KEXINIT
// inspection against target (host[:port], default port 22), closing the socket
// immediately after reading the single KEXINIT packet.
func ProbeSSH(ctx context.Context, target string, opts SSHOptions) (*model.SSHFinding, error) {
	host, port, addr, err := ParseTarget(target, 22)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH connect %s: %w", addr, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	br := bufio.NewReaderSize(conn, 4096)
	banner, err := readSSHBanner(br)
	if err != nil {
		return nil, fmt.Errorf("SSH banner from %s: %w", addr, err)
	}

	if _, err := io.WriteString(conn, ClientSSHBanner); err != nil {
		return nil, fmt.Errorf("SSH write client banner to %s: %w", addr, err)
	}

	payload, err := readOneSSHPacket(br)
	// Close the socket immediately after reading the single binary packet (zero-auth).
	_ = conn.Close()
	if err != nil {
		return nil, fmt.Errorf("SSH read KEXINIT packet from %s: %w", addr, err)
	}

	kexAlgs, hostKeyAlgs, encS2C, macS2C, err := ParseKexInitPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("SSH parse KEXINIT from %s: %w", addr, err)
	}

	preferredKex, assessment, missing, deprioritized := AssessPQCKex(kexAlgs)

	return &model.SSHFinding{
		Host:                    host,
		Port:                    port,
		Target:                  addr,
		ServerBanner:            banner,
		KexAlgorithms:           kexAlgs,
		ServerHostKeyAlgorithms: hostKeyAlgs,
		EncryptionAlgorithmsS2C: encS2C,
		MACAlgorithmsS2C:        macS2C,
		PreferredKex:            preferredKex,
		PQCKexAssessment:        assessment,
		MissingPQCKex:           missing,
		DeprioritizedPQCKex:     deprioritized,
	}, nil
}

func readSSHBanner(br *bufio.Reader) (string, error) {
	for lineNum := 0; lineNum < maxPreBannerLines; lineNum++ {
		line, err := readBoundedLine(br, maxBannerLineLen)
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			if !strings.HasPrefix(trimmed, "SSH-2.0-") && !strings.HasPrefix(trimmed, "SSH-1.99-") {
				return "", fmt.Errorf("unsupported SSH protocol banner %q", trimmed)
			}
			return trimmed, nil
		}
	}
	return "", errors.New("exceeded maximum pre-banner lines without receiving SSH-2.0- banner")
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for len(buf) < maxLen {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		if b == '\n' {
			return string(buf), nil
		}
	}
	return "", fmt.Errorf("SSH banner line exceeded %d bytes", maxLen)
}

func readOneSSHPacket(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read packet_length: %w", err)
	}

	packetLen := binary.BigEndian.Uint32(lenBuf[:])
	if packetLen < 2 || packetLen > MaxSSHPacketLength {
		return nil, fmt.Errorf("invalid or oversized RFC 4253 packet_length %d (cap %d)", packetLen, MaxSSHPacketLength)
	}

	pkt := make([]byte, packetLen)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, fmt.Errorf("read packet body (%d bytes): %w", packetLen, err)
	}

	padLen := int(pkt[0])
	if padLen < 4 || 1+padLen >= int(packetLen) {
		return nil, fmt.Errorf("invalid RFC 4253 padding_length %d for packet_length %d", padLen, packetLen)
	}

	return pkt[1 : int(packetLen)-padLen], nil
}

// ParseKexInitPayload parses an RFC 4253 §7.1 SSH_MSG_KEXINIT payload.
func ParseKexInitPayload(payload []byte) (
	kexAlgs []string,
	hostKeyAlgs []string,
	encS2C []string,
	macS2C []string,
	err error,
) {
	if len(payload) == 0 {
		return nil, nil, nil, nil, errors.New("empty SSH binary packet payload")
	}
	if payload[0] != sshMsgKexInit {
		return nil, nil, nil, nil, fmt.Errorf("unexpected SSH message number %d (expected SSH_MSG_KEXINIT=20)", payload[0])
	}
	// 1 byte msg + 16 bytes cookie + 10 * 4 bytes name-list lengths + 1 byte first_kex_follows + 4 bytes reserved
	if len(payload) < 1+16+40+5 {
		return nil, nil, nil, nil, fmt.Errorf("truncated SSH_MSG_KEXINIT payload (%d bytes)", len(payload))
	}

	offset := 17 // skip msg type (1) + cookie (16)
	lists := make([][]string, 10)
	for i := 0; i < 10; i++ {
		if offset+4 > len(payload) {
			return nil, nil, nil, nil, fmt.Errorf("truncated name-list[%d] length at offset %d", i, offset)
		}
		n := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
		offset += 4
		if n < 0 || offset+n > len(payload) {
			return nil, nil, nil, nil, fmt.Errorf("name-list[%d] length %d exceeds payload bounds", i, n)
		}
		if n > 0 {
			rawList := string(payload[offset : offset+n])
			lists[i] = strings.Split(rawList, ",")
		} else {
			lists[i] = []string{}
		}
		offset += n
	}

	if offset+5 > len(payload) {
		return nil, nil, nil, nil, errors.New("missing trailing first_kex_packet_follows and reserved fields")
	}

	return lists[0], lists[1], lists[3], lists[5], nil
}

// AssessPQCKex evaluates kex_algorithms for missing or deprioritized tracked PQC/hybrid algorithms.
func AssessPQCKex(kexAlgs []string) (
	preferredKex string,
	assessment map[string]model.PQCKexStatus,
	missing []string,
	deprioritized []string,
) {
	indexByAlg := make(map[string]int, len(kexAlgs))
	firstClassicalIdx := -1

	for idx, alg := range kexAlgs {
		if _, exists := indexByAlg[alg]; !exists {
			indexByAlg[alg] = idx
		}
		if sshPseudoKexSet[alg] {
			continue
		}
		if preferredKex == "" {
			preferredKex = alg
		}
		if !knownPQCKexSet[alg] && firstClassicalIdx == -1 {
			firstClassicalIdx = idx
		}
	}

	assessment = make(map[string]model.PQCKexStatus, len(TrackedPQCKexAlgorithms))
	for _, targetAlg := range TrackedPQCKexAlgorithms {
		idx, present := indexByAlg[targetAlg]
		if !present {
			assessment[targetAlg] = model.PQCKexMissing
			missing = append(missing, targetAlg)
			continue
		}
		if firstClassicalIdx != -1 && firstClassicalIdx < idx {
			assessment[targetAlg] = model.PQCKexDeprioritized
			deprioritized = append(deprioritized, targetAlg)
		} else {
			assessment[targetAlg] = model.PQCKexPreferred
		}
	}

	return preferredKex, assessment, missing, deprioritized
}
