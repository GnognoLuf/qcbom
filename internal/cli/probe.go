// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/internal/probe"
	"github.com/GnognoLuf/qcbom/schemas"
)

func newProbeCmd() *cobra.Command {
	var (
		tlsTargets []string
		sshTargets []string
		outputPath string
		timeout    time.Duration
		serverName string
	)

	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Probe live TLS 1.3/1.2 and SSH endpoints and emit a CycloneDX 1.7 CBOM",
		Example: `  qcbom probe --tls localhost:8443 --ssh localhost:2222 -o out.cbom.json
  qcbom validate out.cbom.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(tlsTargets) == 0 && len(sshTargets) == 0 {
				return NewRuntimeError("at least one --tls or --ssh target is required")
			}

			ctx := cmd.Context()
			report := &model.ProbeReport{
				Timestamp: time.Now().UTC(),
			}

			for _, target := range tlsTargets {
				finding, err := probe.ProbeTLS(ctx, target, probe.TLSOptions{
					Timeout:    timeout,
					ServerName: serverName,
				})
				if err != nil {
					return NewNetworkError(err)
				}
				report.TLS = append(report.TLS, *finding)
			}

			for _, target := range sshTargets {
				finding, err := probe.ProbeSSH(ctx, target, probe.SSHOptions{
					Timeout: timeout,
				})
				if err != nil {
					return NewNetworkError(err)
				}
				report.SSH = append(report.SSH, *finding)
			}

			bom, err := cbom.BuildFromProbeReport(report, Version)
			if err != nil {
				return NewRuntimeError("%w", err)
			}

			payload, err := cbom.EncodeJSON(bom)
			if err != nil {
				return NewRuntimeError("%w", err)
			}

			if err := schemas.ValidateCBOM(payload); err != nil {
				return NewSchemaError(err)
			}

			if outputPath == "" || outputPath == "-" {
				if _, err := cmd.OutOrStdout().Write(payload); err != nil {
					return NewRuntimeError("write stdout: %w", err)
				}
				return nil
			}

			if err := os.WriteFile(outputPath, payload, 0o644); err != nil {
				return NewRuntimeError("write CBOM %q: %w", outputPath, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Wrote validated CycloneDX 1.7 CBOM (%d TLS, %d SSH target(s)) to %s\n", len(report.TLS), len(report.SSH), outputPath)
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&tlsTargets, "tls", nil, "TLS endpoint(s) to probe as host[:port] (default port 443)")
	cmd.Flags().StringSliceVar(&sshTargets, "ssh", nil, "SSH endpoint(s) to probe as host[:port] (default port 22)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "-", "Output path for CycloneDX 1.7 CBOM JSON ('-' for stdout)")
	cmd.Flags().DurationVar(&timeout, "timeout", probe.DefaultTimeout, "Per-handshake timeout for each probe pass")
	cmd.Flags().StringVar(&serverName, "sni", "", "Optional TLS SNI and hostname verification override")

	return cmd
}
