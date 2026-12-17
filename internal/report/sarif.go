// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package report formats policy evaluation results into SARIF 2.1.0, JSON, and human text.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/GnognoLuf/qcbom/internal/policy"
)

const (
	// SARIFVersion is the OASIS SARIF specification version supported by GitHub Code Scanning.
	SARIFVersion = "2.1.0"
	// SARIFSchemaURI is the canonical JSON Schema URI for SARIF 2.1.0.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// ToolInfoURI is the canonical repository URL reported in SARIF tool metadata.
	ToolInfoURI = "https://github.com/GnognoLuf/qcbom"
)

// SARIFLog represents a top-level SARIF 2.1.0 document consumable by github/codeql-action/upload-sarif@v3.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single analysis run in SARIF 2.1.0.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool wraps the primary tool driver metadata.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes qcbom and its evaluated policy rules.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFRule maps a policy.Rule to a SARIF reportingDescriptor.
type SARIFRule struct {
	ID                   string               `json:"id"`
	Name                 string               `json:"name,omitempty"`
	ShortDescription     SARIFMessage         `json:"shortDescription"`
	FullDescription      *SARIFMessage        `json:"fullDescription,omitempty"`
	Help                 *SARIFMultiformat    `json:"help,omitempty"`
	DefaultConfiguration SARIFReportingConfig `json:"defaultConfiguration"`
	Properties           *SARIFRuleProperties `json:"properties,omitempty"`
}

// SARIFReportingConfig holds the default SARIF level ("error", "warning", "note").
type SARIFReportingConfig struct {
	Level string `json:"level"`
}

// SARIFRuleProperties holds GitHub Code Scanning tags and numeric security-severity.
type SARIFRuleProperties struct {
	Tags             []string `json:"tags,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

// SARIFMessage holds plain-text message content.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFMultiformat holds text and Markdown help content rendered by GitHub Code Scanning.
type SARIFMultiformat struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// SARIFResult represents an individual policy violation in SARIF 2.1.0.
type SARIFResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   SARIFMessage    `json:"message"`
	Locations []SARIFLocation `json:"locations"`
}

// SARIFLocation locates a finding physically in the CBOM file and logically by bom-ref.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []SARIFLogicalLocation `json:"logicalLocations,omitempty"`
}

// SARIFPhysicalLocation points to a line within the analyzed CBOM artifact.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

// SARIFArtifactLocation identifies the workspace-relative CBOM file URI.
type SARIFArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// SARIFRegion specifies a 1-based line region inside the CBOM file.
type SARIFRegion struct {
	StartLine int `json:"startLine"`
}

// SARIFLogicalLocation identifies the CycloneDX component bom-ref.
type SARIFLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// BuildSARIF constructs a SARIF 2.1.0 document from a policy evaluation result.
func BuildSARIF(res *policy.Result, toolVersion string, artifactPath string, rawCBOM []byte) *SARIFLog {
	if toolVersion == "" {
		toolVersion = "0.2.0"
	}
	uri := normalizeArtifactURI(artifactPath)

	rules := make([]SARIFRule, 0)
	ruleIndexByID := make(map[string]int)

	if res != nil {
		rules = make([]SARIFRule, 0, len(res.Rules))
		for i, r := range res.Rules {
			ruleIndexByID[r.ID] = i

			sr := SARIFRule{
				ID:               r.ID,
				Name:             r.Name,
				ShortDescription: SARIFMessage{Text: r.ShortDescription},
				DefaultConfiguration: SARIFReportingConfig{
					Level: sarifLevel(r.Severity),
				},
			}
			if r.Description != "" {
				sr.FullDescription = &SARIFMessage{Text: r.Description}
			}
			helpText, helpMD := buildHelpText(r)
			if helpText != "" {
				sr.Help = &SARIFMultiformat{
					Text:     helpText,
					Markdown: helpMD,
				}
			}
			if len(r.Tags) > 0 || r.SecuritySeverity != "" {
				sr.Properties = &SARIFRuleProperties{
					Tags:             r.Tags,
					SecuritySeverity: r.SecuritySeverity,
				}
			}
			rules = append(rules, sr)
		}
	}

	results := make([]SARIFResult, 0)
	if res != nil {
		results = make([]SARIFResult, 0, len(res.Violations))
		for _, v := range res.Violations {
			idx := ruleIndexByID[v.RuleID]
			line := findComponentLine(rawCBOM, v.ComponentRef)

			msg := v.Message
			if v.Remediation != "" {
				msg = fmt.Sprintf("%s Remediation: %s", v.Message, v.Remediation)
			}

			results = append(results, SARIFResult{
				RuleID:    v.RuleID,
				RuleIndex: idx,
				Level:     sarifLevel(v.Severity),
				Message:   SARIFMessage{Text: msg},
				Locations: []SARIFLocation{
					{
						PhysicalLocation: SARIFPhysicalLocation{
							ArtifactLocation: SARIFArtifactLocation{
								URI:       uri,
								URIBaseID: "%SRCROOT%",
							},
							Region: SARIFRegion{
								StartLine: line,
							},
						},
						LogicalLocations: []SARIFLogicalLocation{
							{
								Name:               v.ComponentName,
								FullyQualifiedName: v.ComponentRef,
								Kind:               v.AssetType,
							},
						},
					},
				},
			})
		}
	}

	return &SARIFLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "qcbom",
						Version:        toolVersion,
						InformationURI: ToolInfoURI,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// EncodeSARIF serializes a SARIFLog to pretty-printed JSON.
func EncodeSARIF(log *SARIFLog) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return nil, fmt.Errorf("encode SARIF 2.1.0 JSON: %w", err)
	}
	return buf.Bytes(), nil
}

// FormatText renders a concise human-readable policy evaluation report.
func FormatText(res *policy.Result, artifactPath string) string {
	var b strings.Builder
	if res == nil {
		return "No policy result.\n"
	}
	fmt.Fprintf(&b, "Policy check (%s) on %s: %d error(s), %d warning(s), %d note(s)\n",
		strings.Join(res.Packs, ", "),
		artifactPath,
		res.ErrorCount,
		res.WarningCount,
		res.NoteCount,
	)
	for _, v := range res.Violations {
		fmt.Fprintf(&b, "  [%s] %s (%s): %s\n", strings.ToUpper(string(v.Severity)), v.RuleID, v.ComponentRef, v.Message)
	}
	return b.String()
}

func sarifLevel(s policy.Severity) string {
	switch s {
	case policy.SeverityWarning:
		return "warning"
	case policy.SeverityNote:
		return "note"
	default:
		return "error"
	}
}

func buildHelpText(r policy.Rule) (plain, md string) {
	var pParts, mParts []string
	if r.Description != "" {
		pParts = append(pParts, r.Description)
		mParts = append(mParts, r.Description)
	}
	if r.Remediation != "" {
		pParts = append(pParts, "Remediation: "+r.Remediation)
		mParts = append(mParts, "**Remediation:** "+r.Remediation)
	}
	return strings.Join(pParts, "\n\n"), strings.Join(mParts, "\n\n")
}

// normalizeArtifactURI guarantees a relative, forward-slash URI accepted by
// GitHub Code Scanning (never empty, never absolute, never escaping %SRCROOT%).
func normalizeArtifactURI(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || trimmed == "-" {
		return "cbom.json"
	}
	if wd, err := os.Getwd(); err == nil {
		if abs, absErr := filepath.Abs(trimmed); absErr == nil {
			if rel, relErr := filepath.Rel(wd, abs); relErr == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
				cleanRel := filepath.ToSlash(filepath.Clean(rel))
				if cleanRel != "." && cleanRel != "" {
					return cleanRel
				}
			}
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	if strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		base := filepath.Base(cleaned)
		if base == "" || base == "." || base == "/" {
			return "cbom.json"
		}
		return base
	}
	return strings.TrimPrefix(cleaned, "./")
}

// findComponentLine returns the 1-based line number in rawCBOM where componentRef appears.
func findComponentLine(rawCBOM []byte, componentRef string) int {
	if len(rawCBOM) == 0 || componentRef == "" {
		return 1
	}
	needle := fmt.Sprintf(`"bom-ref": %q`, componentRef)
	needleCompact := fmt.Sprintf(`"bom-ref":%q`, componentRef)
	lines := strings.Split(string(rawCBOM), "\n")
	for i, line := range lines {
		if strings.Contains(line, needle) || strings.Contains(line, needleCompact) {
			return i + 1
		}
	}
	for i, line := range lines {
		if strings.Contains(line, componentRef) {
			return i + 1
		}
	}
	return 1
}
