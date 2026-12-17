// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/internal/policy"
	"github.com/GnognoLuf/qcbom/internal/report"
)

func newCheckCmd() *cobra.Command {
	var (
		cbomPath     string
		fromCBOMPath string
		packNames    []string
		policyFiles  []string
		format       string
		outputPath   string
	)

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Evaluate a CycloneDX 1.6/1.7 CBOM against PQC and PKI policy rulesets",
		Example: `  qcbom check --cbom out.cbom.json --pack hndl-baseline-2027 --format sarif
  qcbom check --from-cbom cdxgen-1.6.cbom.json --pack browser-trust-2027 --format text`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inPath := strings.TrimSpace(cbomPath)
			if inPath == "" {
				inPath = strings.TrimSpace(fromCBOMPath)
			} else if fromCBOMPath != "" && strings.TrimSpace(fromCBOMPath) != inPath {
				return NewRuntimeError("specify either --cbom or --from-cbom, not two different paths")
			}
			if inPath == "" {
				return NewRuntimeError("a CBOM input file is required via --cbom (or --from-cbom)")
			}

			bom, rawBytes, err := cbom.IngestFile(inPath)
			if err != nil {
				// Distinguish missing/unreadable files (runtime) vs schema/format failures (both exit 2).
				if os.IsNotExist(err) {
					return NewRuntimeError("%w", err)
				}
				return NewSchemaError(err)
			}

			if len(packNames) == 0 && len(policyFiles) == 0 {
				packNames = []string{"hndl-baseline-2027"}
			}

			var packs []*policy.Pack
			for _, name := range packNames {
				p, loadErr := policy.LoadBuiltinPack(name)
				if loadErr != nil {
					return NewRuntimeError("%w", loadErr)
				}
				packs = append(packs, p)
			}
			for _, pf := range policyFiles {
				p, loadErr := policy.LoadPackFile(pf)
				if loadErr != nil {
					return NewRuntimeError("%w", loadErr)
				}
				packs = append(packs, p)
			}

			res, err := policy.Evaluate(bom, packs...)
			if err != nil {
				return NewRuntimeError("policy evaluation failed: %w", err)
			}

			var rendered []byte
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "sarif":
				sarifDoc := report.BuildSARIF(res, Version, inPath, rawBytes)
				rendered, err = report.EncodeSARIF(sarifDoc)
				if err != nil {
					return NewRuntimeError("%w", err)
				}
			case "json":
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(res); encErr != nil {
					return NewRuntimeError("encode policy result JSON: %w", encErr)
				}
				rendered = buf.Bytes()
			case "text", "":
				rendered = []byte(report.FormatText(res, inPath))
			default:
				return NewRuntimeError("unsupported --format %q (expected: sarif, json, text)", format)
			}

			if outputPath == "" || outputPath == "-" {
				if _, wErr := cmd.OutOrStdout().Write(rendered); wErr != nil {
					return NewRuntimeError("write report output: %w", wErr)
				}
			} else {
				if wErr := os.WriteFile(outputPath, rendered, 0o644); wErr != nil {
					return NewRuntimeError("write report %q: %w", outputPath, wErr)
				}
			}

			if res.HasErrors() {
				return NewPolicyViolationError(fmt.Errorf(
					"policy gate failed with %d error violation(s) across pack(s) [%s]",
					res.ErrorCount,
					strings.Join(res.Packs, ", "),
				))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&cbomPath, "cbom", "", "Path to CycloneDX 1.6 or 1.7 CBOM JSON file to evaluate")
	cmd.Flags().StringVar(&fromCBOMPath, "from-cbom", "", "Path to CycloneDX 1.6 or 1.7 CBOM JSON file (alias for --cbom)")
	cmd.Flags().StringSliceVar(&packNames, "pack", nil, "Built-in policy pack(s) to evaluate (hndl-baseline-2027, browser-trust-2027)")
	cmd.Flags().StringSliceVar(&policyFiles, "policy", nil, "Custom YAML policy file(s) to evaluate")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: sarif, json, or text")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "-", "Output destination path ('-' for stdout)")

	return cmd
}
