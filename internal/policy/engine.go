// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

// Package policy implements a declarative YAML cryptographic policy engine
// with embedded HNDL and Browser Trust 2027 rulesets.
package policy

import (
	"embed"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"go.yaml.in/yaml/v3"

	"github.com/GnognoLuf/qcbom/internal/cbom"
	"github.com/GnognoLuf/qcbom/schemas"
)

//go:embed packs/*.yaml
var embeddedPacksFS embed.FS

// BuiltinPackNames returns the sorted list of embedded permanently free policy packs.
func BuiltinPackNames() []string {
	return []string{
		"browser-trust-2027",
		"hndl-baseline-2027",
	}
}

// Severity defines the violation severity level. Only SeverityError causes
// `qcbom check` to return exit code 1 (policy violation).
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// TargetKind identifies which CycloneDX cryptographic asset type a rule evaluates.
type TargetKind string

const (
	TargetProtocol    TargetKind = "protocol"
	TargetAlgorithm   TargetKind = "algorithm"
	TargetCertificate TargetKind = "certificate"
)

// Pack represents a declarative YAML policy ruleset.
type Pack struct {
	Name        string `yaml:"name" json:"name"`
	Version     string `yaml:"version,omitempty" json:"version,omitempty"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	Rules       []Rule `yaml:"rules" json:"rules"`
}

// Rule defines a single declarative policy check over protocol, algorithm, or certificate assets.
type Rule struct {
	ID               string           `yaml:"id" json:"id"`
	Name             string           `yaml:"name" json:"name"`
	Severity         Severity         `yaml:"severity" json:"severity"`
	SecuritySeverity string           `yaml:"securitySeverity,omitempty" json:"securitySeverity,omitempty"`
	Target           TargetKind       `yaml:"target" json:"target"`
	ShortDescription string           `yaml:"shortDescription" json:"shortDescription"`
	Description      string           `yaml:"description,omitempty" json:"description,omitempty"`
	Remediation      string           `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	Tags             []string         `yaml:"tags,omitempty" json:"tags,omitempty"`
	Protocol         *ProtocolRule    `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Algorithm        *AlgorithmRule   `yaml:"algorithm,omitempty" json:"algorithm,omitempty"`
	Certificate      *CertificateRule `yaml:"certificate,omitempty" json:"certificate,omitempty"`
}

// ProtocolRule specifies declarative constraints for protocol assets (TLS, SSH).
type ProtocolRule struct {
	Types                      []string `yaml:"types,omitempty" json:"types,omitempty"`
	Versions                   []string `yaml:"versions,omitempty" json:"versions,omitempty"`
	MinKexQuantumSecurityLevel *int     `yaml:"minKexQuantumSecurityLevel,omitempty" json:"minKexQuantumSecurityLevel,omitempty"`
	RequireHybridPreferred     bool     `yaml:"requireHybridPreferred,omitempty" json:"requireHybridPreferred,omitempty"`
	ForbidStandaloneLegacyTLS  bool     `yaml:"forbidStandaloneLegacyTLS,omitempty" json:"forbidStandaloneLegacyTLS,omitempty"`
}

// AlgorithmRule specifies declarative constraints for algorithm assets.
type AlgorithmRule struct {
	OnlyWhenNoProtocolsPresent bool     `yaml:"onlyWhenNoProtocolsPresent,omitempty" json:"onlyWhenNoProtocolsPresent,omitempty"`
	Primitives                 []string `yaml:"primitives,omitempty" json:"primitives,omitempty"`
	ForbidFamilies             []string `yaml:"forbidFamilies,omitempty" json:"forbidFamilies,omitempty"`
	MinQuantumSecurityLevel    *int     `yaml:"minQuantumSecurityLevel,omitempty" json:"minQuantumSecurityLevel,omitempty"`
	MinClassicalSecurityLevel  *int     `yaml:"minClassicalSecurityLevel,omitempty" json:"minClassicalSecurityLevel,omitempty"`
	MinRSAKeyBits              *int     `yaml:"minRSAKeyBits,omitempty" json:"minRSAKeyBits,omitempty"`
}

// CertificateRule specifies declarative constraints for X.509 certificate assets.
type CertificateRule struct {
	ForbidEllipticCurves  []string `yaml:"forbidEllipticCurves,omitempty" json:"forbidEllipticCurves,omitempty"`
	WhenQuantumVulnerable bool     `yaml:"whenQuantumVulnerable,omitempty" json:"whenQuantumVulnerable,omitempty"`
	MaxValidityDays       int      `yaml:"maxValidityDays,omitempty" json:"maxValidityDays,omitempty"`
	NotAfterCutoff        string   `yaml:"notAfterCutoff,omitempty" json:"notAfterCutoff,omitempty"`
}

// Violation records a single policy finding against a CBOM component.
type Violation struct {
	PackName      string   `json:"packName"`
	RuleID        string   `json:"ruleId"`
	RuleName      string   `json:"ruleName"`
	Severity      Severity `json:"severity"`
	ComponentRef  string   `json:"componentRef"`
	ComponentName string   `json:"componentName"`
	AssetType     string   `json:"assetType"`
	Endpoint      string   `json:"endpoint,omitempty"`
	Message       string   `json:"message"`
	Remediation   string   `json:"remediation,omitempty"`
}

// Result aggregates evaluated rules and violations across one or more policy packs.
type Result struct {
	Packs        []string    `json:"packs"`
	Rules        []Rule      `json:"rules"`
	Violations   []Violation `json:"violations"`
	ErrorCount   int         `json:"errorCount"`
	WarningCount int         `json:"warningCount"`
	NoteCount    int         `json:"noteCount"`
}

// HasErrors reports whether at least one error-severity policy violation occurred.
func (r *Result) HasErrors() bool {
	return r != nil && r.ErrorCount > 0
}

// LoadBuiltinPack loads an embedded policy pack by name (e.g. "hndl-baseline-2027"
// or "browser-trust-2027").
func LoadBuiltinPack(name string) (*Pack, error) {
	clean := strings.TrimSpace(strings.TrimSuffix(name, ".yaml"))
	raw, err := embeddedPacksFS.ReadFile("packs/" + clean + ".yaml")
	if err != nil {
		return nil, fmt.Errorf("unknown built-in policy pack %q (available: %s)", name, strings.Join(BuiltinPackNames(), ", "))
	}
	return ParsePack(strings.NewReader(string(raw)))
}

// LoadPackFile loads a custom declarative YAML policy pack from disk.
func LoadPackFile(path string) (*Pack, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policy file %q: %w", path, err)
	}
	defer f.Close()
	pack, err := ParsePack(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pack, nil
}

// ParsePack decodes and validates a YAML policy pack.
func ParsePack(r io.Reader) (*Pack, error) {
	var p Pack
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse YAML policy pack: %w", err)
	}
	if p.Name == "" {
		return nil, fmt.Errorf("policy pack name is required")
	}
	if len(p.Rules) == 0 {
		return nil, fmt.Errorf("policy pack %q contains no rules", p.Name)
	}
	for i, rule := range p.Rules {
		if rule.ID == "" {
			return nil, fmt.Errorf("policy pack %q rule[%d] missing id", p.Name, i)
		}
		if rule.Severity == "" {
			p.Rules[i].Severity = SeverityError
		}
		switch p.Rules[i].Severity {
		case SeverityError, SeverityWarning, SeverityNote:
		default:
			return nil, fmt.Errorf("rule %s has invalid severity %q", rule.ID, rule.Severity)
		}
		switch rule.Target {
		case TargetProtocol, TargetAlgorithm, TargetCertificate:
		default:
			return nil, fmt.Errorf("rule %s has invalid target %q", rule.ID, rule.Target)
		}
		if rule.Target == TargetCertificate && rule.Certificate != nil && rule.Certificate.NotAfterCutoff != "" {
			if _, err := time.Parse(time.RFC3339, rule.Certificate.NotAfterCutoff); err != nil {
				return nil, fmt.Errorf("rule %s invalid notAfterCutoff %q: %w", rule.ID, rule.Certificate.NotAfterCutoff, err)
			}
		}
	}
	return &p, nil
}

type bomIndex struct {
	all               []*cdx.Component
	byRef             map[string]*cdx.Component
	depsByRef         map[string][]string
	tlsVersionsByHost map[string][]string
	hasAnyProtocol    bool
}

func indexBOM(bom *cdx.BOM) *bomIndex {
	all := cbom.AllComponents(bom)
	idx := &bomIndex{
		all:               all,
		byRef:             make(map[string]*cdx.Component, len(all)),
		depsByRef:         make(map[string][]string),
		tlsVersionsByHost: make(map[string][]string),
	}

	for _, c := range all {
		if c.BOMRef != "" {
			idx.byRef[c.BOMRef] = c
		}
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == cdx.CryptoAssetTypeProtocol {
			idx.hasAnyProtocol = true
			if pp := c.CryptoProperties.ProtocolProperties; pp != nil && pp.Type == cdx.CryptoProtocolTypeTLS {
				ep := endpointForProtocol(c)
				if ep != "" && pp.Version != "" {
					idx.tlsVersionsByHost[ep] = appendUniqueStr(idx.tlsVersionsByHost[ep], pp.Version)
				}
			}
		}
	}

	if bom != nil && bom.Dependencies != nil {
		for _, d := range *bom.Dependencies {
			if d.Dependencies != nil {
				idx.depsByRef[d.Ref] = append(idx.depsByRef[d.Ref], *d.Dependencies...)
			}
		}
	}
	return idx
}

// Evaluate runs one or more declarative YAML policy packs against a normalized CycloneDX BOM.
func Evaluate(bom *cdx.BOM, packs ...*Pack) (*Result, error) {
	if bom == nil {
		return nil, fmt.Errorf("BOM is nil")
	}
	if len(packs) == 0 {
		return nil, fmt.Errorf("at least one policy pack is required")
	}

	idx := indexBOM(bom)
	res := &Result{
		Packs:      make([]string, 0, len(packs)),
		Rules:      []Rule{},
		Violations: []Violation{},
	}

	seenRuleID := make(map[string]bool)
	for _, pack := range packs {
		if pack == nil {
			continue
		}
		res.Packs = append(res.Packs, pack.Name)
		for _, rule := range pack.Rules {
			if !seenRuleID[rule.ID] {
				seenRuleID[rule.ID] = true
				res.Rules = append(res.Rules, rule)
			}
			for _, c := range idx.all {
				if c.CryptoProperties == nil {
					continue
				}
				v := evaluateComponentRule(idx, pack.Name, rule, c)
				if v != nil {
					res.Violations = append(res.Violations, *v)
					switch v.Severity {
					case SeverityError:
						res.ErrorCount++
					case SeverityWarning:
						res.WarningCount++
					case SeverityNote:
						res.NoteCount++
					}
				}
			}
		}
	}

	return res, nil
}

func evaluateComponentRule(idx *bomIndex, packName string, rule Rule, c *cdx.Component) *Violation {
	switch rule.Target {
	case TargetProtocol:
		if c.CryptoProperties.AssetType != cdx.CryptoAssetTypeProtocol || rule.Protocol == nil {
			return nil
		}
		return evalProtocolRule(idx, packName, rule, c)
	case TargetAlgorithm:
		if c.CryptoProperties.AssetType != cdx.CryptoAssetTypeAlgorithm || rule.Algorithm == nil {
			return nil
		}
		return evalAlgorithmRule(idx, packName, rule, c)
	case TargetCertificate:
		if c.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate || rule.Certificate == nil {
			return nil
		}
		return evalCertificateRule(idx, packName, rule, c)
	default:
		return nil
	}
}

func evalProtocolRule(idx *bomIndex, packName string, rule Rule, c *cdx.Component) *Violation {
	pp := c.CryptoProperties.ProtocolProperties
	if pp == nil {
		return nil
	}
	pr := rule.Protocol

	if len(pr.Types) > 0 && !containsFold(pr.Types, string(pp.Type)) {
		return nil
	}
	if len(pr.Versions) > 0 && !containsFold(pr.Versions, pp.Version) {
		return nil
	}

	endpoint := endpointForProtocol(c)

	if pr.ForbidStandaloneLegacyTLS {
		if pp.Type == cdx.CryptoProtocolTypeTLS {
			versions := idx.tlsVersionsByHost[endpoint]
			if !slices.Contains(versions, "1.3") {
				msg := fmt.Sprintf("TLS endpoint %s exposes legacy protocol TLS %s without TLS 1.3 support", labelOrRef(c), pp.Version)
				return newViolation(packName, rule, c, endpoint, msg)
			}
		}
		return nil
	}

	if pr.MinKexQuantumSecurityLevel != nil {
		reqQ := *pr.MinKexQuantumSecurityLevel
		kexComps := collectProtocolKexAlgorithms(idx, c)
		maxQ := 0
		kexNames := make([]string, 0, len(kexComps))
		for _, kc := range kexComps {
			kexNames = append(kexNames, kc.Name)
			q := idx.effectiveQuantumLevel(kc, 0)
			if q > maxQ {
				maxQ = q
			}
		}

		if len(kexComps) == 0 || maxQ < reqQ {
			summary := "none"
			if len(kexNames) > 0 {
				summary = strings.Join(kexNames, ", ")
			}
			msg := fmt.Sprintf(
				"%s %s endpoint %s lacks hybrid PQ key exchange (max KEX nistQuantumSecurityLevel=%d, required >= %d; advertised KEX: %s)",
				strings.ToUpper(string(pp.Type)),
				pp.Version,
				labelOrRef(c),
				maxQ,
				reqQ,
				summary,
			)
			return newViolation(packName, rule, c, endpoint, msg)
		}

		if pr.RequireHybridPreferred {
			if propVal(c, "qcbom:tls:hybrid_deprioritized") == "true" {
				defGrp := propVal(c, "qcbom:tls:default_group")
				msg := fmt.Sprintf(
					"TLS %s endpoint %s supports hybrid PQ key exchange but deprioritizes it behind classical group %q on default handshake",
					pp.Version,
					labelOrRef(c),
					defGrp,
				)
				return newViolation(packName, rule, c, endpoint, msg)
			}
			if depSSH := propVal(c, "qcbom:ssh:deprioritized_pqc_kex"); depSSH != "" {
				prefSSH := propVal(c, "qcbom:ssh:preferred_kex")
				if prefSSH != "" && !isKnownPQCKexName(prefSSH) {
					msg := fmt.Sprintf(
						"SSH %s endpoint %s deprioritizes hybrid PQ key exchange (%s) behind classical preferred KEX %q",
						pp.Version,
						labelOrRef(c),
						depSSH,
						prefSSH,
					)
					return newViolation(packName, rule, c, endpoint, msg)
				}
			}
		}
	}

	return nil
}

func evalAlgorithmRule(idx *bomIndex, packName string, rule Rule, c *cdx.Component) *Violation {
	ap := c.CryptoProperties.AlgorithmProperties
	if ap == nil {
		return nil
	}
	ar := rule.Algorithm

	if ar.OnlyWhenNoProtocolsPresent && idx.hasAnyProtocol {
		return nil
	}
	if len(ar.Primitives) > 0 && !containsFold(ar.Primitives, string(ap.Primitive)) {
		return nil
	}

	if len(ar.ForbidFamilies) > 0 {
		if containsFold(ar.ForbidFamilies, ap.AlgorithmFamily) || matchesForbiddenFamilyName(c.Name, ar.ForbidFamilies) {
			fam := ap.AlgorithmFamily
			if fam == "" {
				fam = c.Name
			}
			msg := fmt.Sprintf("Algorithm %s (%s) uses disallowed cryptographic family %q", c.Name, labelOrRef(c), fam)
			return newViolation(packName, rule, c, "", msg)
		}
	}

	if ar.MinQuantumSecurityLevel != nil {
		q := idx.effectiveQuantumLevel(c, 0)
		if q < *ar.MinQuantumSecurityLevel {
			msg := fmt.Sprintf(
				"Algorithm %s (%s) has nistQuantumSecurityLevel=%d (required >= %d)",
				c.Name,
				labelOrRef(c),
				q,
				*ar.MinQuantumSecurityLevel,
			)
			return newViolation(packName, rule, c, "", msg)
		}
	}

	if ar.MinRSAKeyBits != nil && isRSAFamily(ap.AlgorithmFamily, c.Name) {
		if bits := parseKeyBits(ap.ParameterSetIdentifier, c.Name); bits > 0 && bits < *ar.MinRSAKeyBits {
			msg := fmt.Sprintf(
				"RSA algorithm %s (%s) uses %d-bit modulus (required >= %d bits)",
				c.Name,
				labelOrRef(c),
				bits,
				*ar.MinRSAKeyBits,
			)
			return newViolation(packName, rule, c, "", msg)
		}
	}

	if ar.MinClassicalSecurityLevel != nil && ap.ClassicalSecurityLevel != nil {
		if *ap.ClassicalSecurityLevel < *ar.MinClassicalSecurityLevel {
			msg := fmt.Sprintf(
				"Algorithm %s (%s) provides %d-bit classical security (required >= %d bits)",
				c.Name,
				labelOrRef(c),
				*ap.ClassicalSecurityLevel,
				*ar.MinClassicalSecurityLevel,
			)
			return newViolation(packName, rule, c, "", msg)
		}
	}

	return nil
}

func evalCertificateRule(idx *bomIndex, packName string, rule Rule, c *cdx.Component) *Violation {
	certProps := c.CryptoProperties.CertificateProperties
	if certProps == nil {
		return nil
	}
	cr := rule.Certificate
	linkedAlgs, keySizeBits := collectCertificateAlgorithms(idx, c)

	role := "leaf"
	if propVal(c, "qcbom:cert:is_ca") == "true" {
		role = "CA"
	}

	if len(cr.ForbidEllipticCurves) > 0 {
		for _, algComp := range linkedAlgs {
			curve := resolveComponentCurve(algComp, keySizeBits)
			if curve == "" {
				continue
			}
			for _, forbidden := range cr.ForbidEllipticCurves {
				normForbidden := forbidden
				if nf, ok := schemas.NormalizeEllipticCurve(forbidden); ok {
					normForbidden = nf
				}
				if strings.EqualFold(curve, normForbidden) {
					msg := fmt.Sprintf(
						"X.509 %s certificate %q (%s) uses disallowed elliptic curve %s via algorithm %s ahead of March 2027 browser trust transitions",
						role,
						certSubjectOrName(c, certProps),
						labelOrRef(c),
						curve,
						algComp.Name,
					)
					return newViolation(packName, rule, c, "", msg)
				}
			}
		}
	}

	if cr.WhenQuantumVulnerable {
		quantumVulnerable := len(linkedAlgs) == 0
		for _, algComp := range linkedAlgs {
			if idx.effectiveQuantumLevel(algComp, 0) == 0 {
				quantumVulnerable = true
				break
			}
		}
		if !quantumVulnerable {
			return nil
		}

		notBefore, errBefore := time.Parse(time.RFC3339, certProps.NotValidBefore)
		notAfter, errAfter := time.Parse(time.RFC3339, certProps.NotValidAfter)

		var reasons []string
		if cr.MaxValidityDays > 0 && errBefore == nil && errAfter == nil {
			days := notAfter.Sub(notBefore).Hours() / 24.0
			if days > float64(cr.MaxValidityDays) {
				reasons = append(reasons, fmt.Sprintf("lifetime %.0f days exceeds %d-day maximum", days, cr.MaxValidityDays))
			}
		}
		if cr.NotAfterCutoff != "" && errAfter == nil {
			cutoff, errCut := time.Parse(time.RFC3339, cr.NotAfterCutoff)
			if errCut == nil && notAfter.After(cutoff) {
				reasons = append(reasons, fmt.Sprintf("expiration %s extends past %s cutoff", notAfter.UTC().Format(time.RFC3339), cutoff.UTC().Format(time.RFC3339)))
			}
		}
		if len(reasons) > 0 {
			msg := fmt.Sprintf(
				"Quantum-vulnerable X.509 %s certificate %q (%s): %s",
				role,
				certSubjectOrName(c, certProps),
				labelOrRef(c),
				strings.Join(reasons, "; "),
			)
			return newViolation(packName, rule, c, "", msg)
		}
	}

	return nil
}

func collectProtocolKexAlgorithms(idx *bomIndex, protoComp *cdx.Component) []*cdx.Component {
	pp := protoComp.CryptoProperties.ProtocolProperties
	var refs []string
	if pp.RelatedCryptographicAssets != nil {
		for _, rel := range *pp.RelatedCryptographicAssets {
			refs = appendUniqueStr(refs, rel.Ref)
		}
	}
	if pp.CipherSuites != nil {
		for _, cs := range *pp.CipherSuites {
			if cs.Algorithms != nil {
				for _, ar := range *cs.Algorithms {
					refs = appendUniqueStr(refs, string(ar))
				}
			}
		}
	}
	for _, dr := range idx.depsByRef[protoComp.BOMRef] {
		refs = appendUniqueStr(refs, dr)
	}

	var out []*cdx.Component
	for _, r := range refs {
		target := idx.byRef[r]
		if target == nil || target.CryptoProperties == nil || target.CryptoProperties.AlgorithmProperties == nil {
			continue
		}
		prim := target.CryptoProperties.AlgorithmProperties.Primitive
		if prim == cdx.CryptoPrimitiveCombiner || prim == cdx.CryptoPrimitiveKEM || prim == cdx.CryptoPrimitiveKeyAgree {
			out = append(out, target)
		}
	}
	return out
}

func collectCertificateAlgorithms(idx *bomIndex, certComp *cdx.Component) ([]*cdx.Component, int) {
	cp := certComp.CryptoProperties.CertificateProperties
	var directRefs []string
	if cp.RelatedCryptographicAssets != nil {
		for _, rel := range *cp.RelatedCryptographicAssets {
			directRefs = appendUniqueStr(directRefs, rel.Ref)
		}
	}
	for _, dr := range idx.depsByRef[certComp.BOMRef] {
		directRefs = appendUniqueStr(directRefs, dr)
	}

	var algRefs []string
	keyBits := 0
	for _, r := range directRefs {
		target := idx.byRef[r]
		if target == nil || target.CryptoProperties == nil {
			continue
		}
		switch target.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeAlgorithm:
			algRefs = appendUniqueStr(algRefs, r)
		case cdx.CryptoAssetTypeRelatedCryptoMaterial:
			if mat := target.CryptoProperties.RelatedCryptoMaterialProperties; mat != nil {
				if mat.Size != nil && *mat.Size > keyBits {
					keyBits = *mat.Size
				}
				if mat.RelatedCryptographicAssets != nil {
					for _, kr := range *mat.RelatedCryptographicAssets {
						algRefs = appendUniqueStr(algRefs, kr.Ref)
					}
				}
			}
			for _, kr := range idx.depsByRef[r] {
				algRefs = appendUniqueStr(algRefs, kr)
			}
		}
	}

	var out []*cdx.Component
	for _, ar := range algRefs {
		if target := idx.byRef[ar]; target != nil && target.CryptoProperties != nil && target.CryptoProperties.AlgorithmProperties != nil {
			out = append(out, target)
		}
	}
	return out, keyBits
}

func (idx *bomIndex) effectiveQuantumLevel(c *cdx.Component, depth int) int {
	if c == nil || c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil || depth > 4 {
		return 0
	}
	ap := c.CryptoProperties.AlgorithmProperties
	if ap.NistQuantumSecurityLevel != nil {
		return *ap.NistQuantumSecurityLevel
	}

	if ap.Primitive == cdx.CryptoPrimitiveCombiner {
		maxDep := 0
		for _, depRef := range idx.depsByRef[c.BOMRef] {
			if q := idx.effectiveQuantumLevel(idx.byRef[depRef], depth+1); q > maxDep {
				maxDep = q
			}
		}
		if maxDep > 0 {
			return maxDep
		}
	}

	upperName := strings.ToUpper(c.Name)
	upperFam := strings.ToUpper(ap.AlgorithmFamily)
	switch {
	case strings.Contains(upperName, "1024") && (upperFam == "ML-KEM" || strings.Contains(upperName, "ML-KEM") || strings.Contains(upperName, "MLKEM")):
		return 5
	case strings.Contains(upperName, "768") && (upperFam == "ML-KEM" || strings.Contains(upperName, "ML-KEM") || strings.Contains(upperName, "MLKEM")):
		return 3
	case strings.Contains(upperName, "SNTRUP761"):
		return 2
	case upperFam == "ML-KEM" || upperFam == "ML-DSA" || upperFam == "SLH-DSA" || upperFam == "XMSS" || upperFam == "LMS":
		return 1
	default:
		return 0
	}
}

func resolveComponentCurve(algComp *cdx.Component, keySizeBits int) string {
	ap := algComp.CryptoProperties.AlgorithmProperties
	if ap == nil {
		return ""
	}
	if ap.EllipticCurve != "" {
		if norm, ok := schemas.NormalizeEllipticCurve(ap.EllipticCurve); ok {
			return norm
		}
		return ap.EllipticCurve
	}
	if ap.Curve != "" {
		if norm, ok := schemas.NormalizeEllipticCurve(ap.Curve); ok {
			return norm
		}
	}
	if strings.EqualFold(ap.AlgorithmFamily, "ECDSA") && keySizeBits == 256 {
		return "nist/P-256"
	}
	return ""
}

func endpointForProtocol(c *cdx.Component) string {
	if t := propVal(c, "qcbom:target"); t != "" {
		return t
	}
	// Fallback: parse trailing <host>:<port> from deterministic ref proto:<type>:<ver>:<host>:<port>
	parts := strings.Split(c.BOMRef, ":")
	if len(parts) >= 5 && parts[0] == "proto" {
		return strings.Join(parts[3:], ":")
	}
	return c.BOMRef
}

func propVal(c *cdx.Component, key string) string {
	if c == nil || c.Properties == nil {
		return ""
	}
	for _, p := range *c.Properties {
		if p.Name == key {
			return p.Value
		}
	}
	return ""
}

func newViolation(packName string, rule Rule, c *cdx.Component, endpoint, message string) *Violation {
	assetType := ""
	if c.CryptoProperties != nil {
		assetType = string(c.CryptoProperties.AssetType)
	}
	return &Violation{
		PackName:      packName,
		RuleID:        rule.ID,
		RuleName:      rule.Name,
		Severity:      rule.Severity,
		ComponentRef:  labelOrRef(c),
		ComponentName: c.Name,
		AssetType:     assetType,
		Endpoint:      endpoint,
		Message:       message,
		Remediation:   rule.Remediation,
	}
}

func labelOrRef(c *cdx.Component) string {
	if c.BOMRef != "" {
		return c.BOMRef
	}
	return c.Name
}

func certSubjectOrName(c *cdx.Component, cp *cdx.CertificateProperties) string {
	if cp != nil && cp.SubjectName != "" {
		return cp.SubjectName
	}
	return c.Name
}

func containsFold(list []string, candidate string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(candidate)) {
			return true
		}
	}
	return false
}

func matchesForbiddenFamilyName(name string, forbidden []string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	for _, f := range forbidden {
		fu := strings.ToUpper(strings.TrimSpace(f))
		if upper == fu || strings.HasPrefix(upper, fu+"-") || strings.HasPrefix(upper, fu+"_") {
			return true
		}
	}
	return false
}

func isRSAFamily(family, name string) bool {
	uf := strings.ToUpper(family)
	un := strings.ToUpper(name)
	return strings.HasPrefix(uf, "RSA") || strings.HasPrefix(un, "RSA")
}

func parseKeyBits(paramSet, name string) int {
	if b, err := strconv.Atoi(strings.TrimSpace(paramSet)); err == nil && b > 0 {
		return b
	}
	for _, tok := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r == ' ' }) {
		if b, err := strconv.Atoi(tok); err == nil && b >= 512 {
			return b
		}
	}
	return 0
}

func isKnownPQCKexName(kex string) bool {
	k := strings.ToLower(kex)
	return strings.Contains(k, "mlkem") || strings.Contains(k, "ml-kem") || strings.Contains(k, "sntrup761")
}

func appendUniqueStr(list []string, val string) []string {
	if val == "" || slices.Contains(list, val) {
		return list
	}
	return append(list, val)
}
