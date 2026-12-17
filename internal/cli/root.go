// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package cli defines the Cobra command hierarchy for the qcbom CLI.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/schemas"
)

// Version is the semantic version reported by qcbom, overridable via -ldflags.
var Version = "0.2.0"

// NewRootCmd creates the top-level qcbom Cobra command.
func NewRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "qcbom",
		Short: "Probe and validate CycloneDX 1.7 Cryptography Bills of Materials (CBOM)",
		Long: `qcbom discovers cryptographic assets via live TLS 1.3/1.2 and SSH network probes
and generates/validates CycloneDX 1.7.2 Cryptography Bills of Materials (CBOM)
against embedded Draft 7 JSON Schema and cryptography registry definitions.

Exit Codes:
  0  Pass (command succeeded and all checks passed)
  1  Policy violation (cryptographic or PQC policy check failed)
  2  Runtime, network, CLI usage, or Draft 7 JSON Schema validation error`,
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(
		newProbeCmd(),
		newCheckCmd(),
		newGenerateCmd(),
		newValidateCmd(),
		newRegistryCmd(),
	)

	return rootCmd
}

func newGenerateCmd() *cobra.Command {
	var (
		inputPath  string
		outputPath string
	)

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a CycloneDX 1.7 CBOM JSON document",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var (
				m   *cbom.Manifest
				err error
			)

			if inputPath != "" {
				f, openErr := os.Open(inputPath)
				if openErr != nil {
					return NewRuntimeError("open manifest %q: %w", inputPath, openErr)
				}
				defer f.Close()

				m, err = cbom.ParseManifest(f)
				if err != nil {
					return NewRuntimeError("%w", err)
				}
			} else {
				m = cbom.DefaultManifest()
			}

			bom, err := cbom.BuildBOM(m, Version)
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
			fmt.Fprintf(cmd.OutOrStdout(), "Wrote validated CycloneDX 1.7 CBOM to %s\n", outputPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&inputPath, "input", "i", "", "Path to YAML cryptographic manifest (uses built-in hybrid PQC sample if omitted)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "-", "Output path for CycloneDX 1.7 CBOM JSON ('-' for stdout)")

	return cmd
}

func newValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <cbom.json> [cbom.json...]",
		Short: "Validate one or more CBOM JSON files against CycloneDX 1.7.2 Draft 7 JSON Schema",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, path := range args {
				data, err := os.ReadFile(path)
				if err != nil {
					return NewRuntimeError("read %q: %w", path, err)
				}
				if err := schemas.ValidateCBOM(data); err != nil {
					return NewSchemaError(fmt.Errorf("%s: %w", path, err))
				}
				fmt.Fprintf(cmd.OutOrStdout(), "OK: %s (valid CycloneDX 1.7.2 Draft 7 CBOM)\n", path)
			}
			return nil
		},
	}
}

func newRegistryCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "registry",
		Short: "Print summary statistics of the embedded CycloneDX cryptography registry",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			reg, err := schemas.LoadCryptographyRegistry()
			if err != nil {
				return NewSchemaError(err)
			}
			curveCount := 0
			for _, fam := range reg.EllipticCurves {
				curveCount += len(fam.Curves)
			}
			fmt.Fprintf(
				cmd.OutOrStdout(),
				"CycloneDX Cryptography Registry (updated %s): %d algorithm families, %d elliptic curves across %d curve groups\n",
				reg.LastUpdated,
				len(reg.Algorithms),
				curveCount,
				len(reg.EllipticCurves),
			)
			return nil
		},
	}
}
