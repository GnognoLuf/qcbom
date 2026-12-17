// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/GnognoLuf/qcbom/internal/model"
	"github.com/GnognoLuf/qcbom/schemas"
)

type probeGraphBuilder struct {
	componentsOrder []string
	componentsByRef map[string]cdx.Component
	depsByRef       map[string][]string
}

func newProbeGraphBuilder() *probeGraphBuilder {
	return &probeGraphBuilder{
		componentsByRef: make(map[string]cdx.Component),
		depsByRef:       make(map[string][]string),
	}
}

func (b *probeGraphBuilder) addComponent(comp cdx.Component) string {
	if _, exists := b.componentsByRef[comp.BOMRef]; !exists {
		b.componentsOrder = append(b.componentsOrder, comp.BOMRef)
		b.componentsByRef[comp.BOMRef] = comp
	}
	return comp.BOMRef
}

func (b *probeGraphBuilder) addDependency(fromRef string, toRefs ...string) {
	cur := b.depsByRef[fromRef]
	for _, r := range toRefs {
		if r == "" || r == fromRef {
			continue
		}
		if !slices.Contains(cur, r) {
			cur = append(cur, r)
		}
	}
	b.depsByRef[fromRef] = cur
}

func intPtr(v int) *int {
	return &v
}

// BuildFromProbeReport transforms live TLS and SSH probe findings into a deterministic
// CycloneDX 1.7 CBOM with normalized curves, hybrid combiners, dependency edges, and
// relatedCryptographicAssets links.
func BuildFromProbeReport(report *model.ProbeReport, toolVersion string) (*cdx.BOM, error) {
	if report == nil {
		return nil, fmt.Errorf("probe report is nil")
	}
	if toolVersion == "" {
		toolVersion = "0.2.0"
	}

	ts := report.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	bom := cdx.NewBOM()
	bom.SpecVersion = cdx.SpecVersion1_7

	rootRef := "app:qcbom-live-inventory"
	bom.Metadata = &cdx.Metadata{
		Timestamp: ts.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{
				{
					Type:    cdx.ComponentTypeApplication,
					Name:    "qcbom",
					Version: toolVersion,
				},
			},
		},
		Component: &cdx.Component{
			BOMRef:      rootRef,
			Type:        cdx.ComponentTypeApplication,
			Name:        "network-cryptographic-inventory",
			Description: "Automated live TLS and SSH cryptographic discovery inventory",
		},
	}

	gb := newProbeGraphBuilder()

	for _, tf := range report.TLS {
		emitTLSFinding(gb, rootRef, tf)
	}
	for _, sf := range report.SSH {
		emitSSHFinding(gb, rootRef, sf)
	}

	// Deterministic ordering of components and dependencies.
	slices.Sort(gb.componentsOrder)
	components := make([]cdx.Component, 0, len(gb.componentsOrder))
	for _, ref := range gb.componentsOrder {
		components = append(components, gb.componentsByRef[ref])
	}
	bom.Components = &components

	rootDeps := slices.Clone(gb.depsByRef[rootRef])
	slices.Sort(rootDeps)
	if rootDeps == nil {
		rootDeps = []string{}
	}
	deps := make([]cdx.Dependency, 0, len(gb.componentsOrder)+1)
	deps = append(deps, cdx.Dependency{
		Ref:          rootRef,
		Dependencies: &rootDeps,
	})
	for _, ref := range gb.componentsOrder {
		d := slices.Clone(gb.depsByRef[ref])
		slices.Sort(d)
		if d == nil {
			d = []string{}
		}
		deps = append(deps, cdx.Dependency{
			Ref:          ref,
			Dependencies: &d,
		})
	}
	bom.Dependencies = &deps

	return bom, nil
}

func sanitizeRefToken(s string) string {
	r := strings.NewReplacer("[", "", "]", "", " ", "_")
	return strings.ToLower(r.Replace(s))
}

func emitTLSFinding(gb *probeGraphBuilder, rootRef string, tf model.TLSFinding) {
	hostTok := sanitizeRefToken(tf.Host)
	portStr := strconv.Itoa(tf.Port)

	certRefs := make([]string, 0, len(tf.Certificates))
	for _, cert := range tf.Certificates {
		cRef := emitCertificate(gb, cert)
		certRefs = append(certRefs, cRef)
	}

	if tf.TLS13Supported {
		protoRef := fmt.Sprintf("proto:tls:1.3:%s:%s", hostTok, portStr)
		var related []cdx.RelatedCryptographicAsset
		var depRefs []string
		var tlsGroups []string

		addGroup := func(g string) {
			if g == "" {
				return
			}
			if !slices.Contains(tlsGroups, g) {
				tlsGroups = append(tlsGroups, g)
			}
			algRef := emitTLSGroupAlgorithm(gb, g)
			if algRef != "" {
				related = appendRelated(related, "algorithm", algRef)
				depRefs = appendUnique(depRefs, algRef)
			}
		}

		addGroup(tf.DefaultGroup)
		if tf.SupportsHybridMLKEM768 {
			addGroup("X25519MLKEM768")
		}
		for _, cg := range tf.ClassicalTLS13Groups {
			addGroup(cg)
		}

		var csList []cdx.CipherSuite
		suiteName := tf.CipherSuiteName
		if suiteName == "" {
			suiteName = tf.ClassicalCipherSuite
		}
		if suiteName != "" {
			suiteAlgRefs := emitTLSCipherSuiteAlgorithms(gb, suiteName)
			for _, r := range suiteAlgRefs {
				related = appendRelated(related, "algorithm", r)
				depRefs = appendUnique(depRefs, r)
			}
			cs := cdx.CipherSuite{
				Name: suiteName,
			}
			if len(suiteAlgRefs) > 0 {
				algCopy := toBOMRefs(suiteAlgRefs)
				cs.Algorithms = &algCopy
			}
			if len(tlsGroups) > 0 {
				grpCopy := slices.Clone(tlsGroups)
				cs.TLSGroups = &grpCopy
			}
			csList = append(csList, cs)
		}

		for _, cRef := range certRefs {
			related = appendRelated(related, "certificate", cRef)
			depRefs = appendUnique(depRefs, cRef)
		}

		props := []cdx.Property{
			{Name: "qcbom:target", Value: tf.Target},
			{Name: "qcbom:tls:prefers_hybrid_mlkem768", Value: strconv.FormatBool(tf.PrefersHybridMLKEM768)},
			{Name: "qcbom:tls:supports_hybrid_mlkem768", Value: strconv.FormatBool(tf.SupportsHybridMLKEM768)},
			{Name: "qcbom:tls:hybrid_deprioritized", Value: strconv.FormatBool(tf.HybridDeprioritized)},
			{Name: "qcbom:tls:supports_classical_tls13", Value: strconv.FormatBool(tf.SupportsClassicalTLS13)},
			{Name: "qcbom:tls:legacy_tls12_supported", Value: strconv.FormatBool(tf.LegacyTLS12Supported)},
		}
		if tf.DefaultGroup != "" {
			props = append(props, cdx.Property{Name: "qcbom:tls:default_group", Value: tf.DefaultGroup})
		}
		if len(tf.ClassicalTLS13Groups) > 0 {
			props = append(props, cdx.Property{Name: "qcbom:tls:classical_groups", Value: strings.Join(tf.ClassicalTLS13Groups, ",")})
		}

		protoProps := &cdx.CryptoProtocolProperties{
			Type:    cdx.CryptoProtocolTypeTLS,
			Version: "1.3",
		}
		if len(csList) > 0 {
			protoProps.CipherSuites = &csList
		}
		if len(related) > 0 {
			protoProps.RelatedCryptographicAssets = &related
		}

		gb.addComponent(cdx.Component{
			BOMRef: protoRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "TLS-1.3",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:          cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: protoProps,
			},
			Properties: &props,
		})
		gb.addDependency(rootRef, protoRef)
		gb.addDependency(protoRef, depRefs...)
	}

	if tf.LegacyTLS12Supported {
		ver := tf.LegacyProtocol
		if ver == "" {
			ver = "1.2"
		}
		legacyRef := fmt.Sprintf("proto:tls:%s:%s:%s", ver, hostTok, portStr)
		var related []cdx.RelatedCryptographicAsset
		var depRefs []string

		if tf.LegacyGroup != "" {
			if gRef := emitTLSGroupAlgorithm(gb, tf.LegacyGroup); gRef != "" {
				related = appendRelated(related, "algorithm", gRef)
				depRefs = appendUnique(depRefs, gRef)
			}
		}

		var csList []cdx.CipherSuite
		if tf.LegacyCipherSuite != "" {
			suiteAlgRefs := emitTLSCipherSuiteAlgorithms(gb, tf.LegacyCipherSuite)
			for _, r := range suiteAlgRefs {
				related = appendRelated(related, "algorithm", r)
				depRefs = appendUnique(depRefs, r)
			}
			cs := cdx.CipherSuite{
				Name: tf.LegacyCipherSuite,
			}
			if len(suiteAlgRefs) > 0 {
				algCopy := toBOMRefs(suiteAlgRefs)
				cs.Algorithms = &algCopy
			}
			if tf.LegacyGroup != "" {
				grps := []string{tf.LegacyGroup}
				cs.TLSGroups = &grps
			}
			csList = append(csList, cs)
		}

		for _, cRef := range certRefs {
			related = appendRelated(related, "certificate", cRef)
			depRefs = appendUnique(depRefs, cRef)
		}

		protoProps := &cdx.CryptoProtocolProperties{
			Type:    cdx.CryptoProtocolTypeTLS,
			Version: ver,
		}
		if len(csList) > 0 {
			protoProps.CipherSuites = &csList
		}
		if len(related) > 0 {
			protoProps.RelatedCryptographicAssets = &related
		}

		props := []cdx.Property{
			{Name: "qcbom:target", Value: tf.Target},
			{Name: "qcbom:tls:legacy_exposure", Value: "true"},
		}

		gb.addComponent(cdx.Component{
			BOMRef: legacyRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "TLS-" + ver,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:          cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: protoProps,
			},
			Properties: &props,
		})
		gb.addDependency(rootRef, legacyRef)
		gb.addDependency(legacyRef, depRefs...)
	}
}

func emitCertificate(gb *probeGraphBuilder, cert model.CertInfo) string {
	shortHash := cert.TBSSHA256
	if len(shortHash) > 16 {
		shortHash = shortHash[:16]
	}
	certRef := "cert:x509:" + shortHash
	pubKeyRef := "key:pub:" + shortHash

	pubAlgRef := emitPublicKeyAlgorithm(gb, cert.PublicKeyAlgorithm, cert.PublicKeySize, cert.PublicKeyCurve)
	sigAlgRef := emitSignatureAlgorithm(gb, cert.SignatureAlgorithm)

	var keyRelated []cdx.RelatedCryptographicAsset
	if pubAlgRef != "" {
		keyRelated = appendRelated(keyRelated, "algorithm", pubAlgRef)
	}
	keyMat := &cdx.RelatedCryptoMaterialProperties{
		Type: cdx.RelatedCryptoMaterialTypePublicKey,
	}
	if cert.PublicKeySize > 0 {
		sz := cert.PublicKeySize
		keyMat.Size = &sz
	}
	if len(keyRelated) > 0 {
		keyMat.RelatedCryptographicAssets = &keyRelated
	}
	gb.addComponent(cdx.Component{
		BOMRef: pubKeyRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   fmt.Sprintf("public-key:%s", shortHash),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: keyMat,
		},
	})
	if pubAlgRef != "" {
		gb.addDependency(pubKeyRef, pubAlgRef)
	}

	var certRelated []cdx.RelatedCryptographicAsset
	certRelated = appendRelated(certRelated, "publicKey", pubKeyRef)
	if sigAlgRef != "" {
		certRelated = appendRelated(certRelated, "algorithm", sigAlgRef)
	}

	certProps := &cdx.CertificateProperties{
		SerialNumber:               cert.SerialNumber,
		SubjectName:                cert.Subject,
		IssuerName:                 cert.Issuer,
		NotValidBefore:             cert.NotBefore.UTC().Format(time.RFC3339),
		NotValidAfter:              cert.NotAfter.UTC().Format(time.RFC3339),
		CertificateFormat:          "X.509",
		RelatedCryptographicAssets: &certRelated,
	}
	if len(cert.TBSSHA256) == 64 {
		certProps.Fingerprint = &cdx.Hash{
			Algorithm: cdx.HashAlgoSHA256,
			Value:     cert.TBSSHA256,
		}
	}

	props := []cdx.Property{
		{Name: "qcbom:cert:system_root_verified", Value: strconv.FormatBool(cert.SystemRootVerified)},
		{Name: "qcbom:cert:is_ca", Value: strconv.FormatBool(cert.IsCA)},
	}
	if cert.VerificationError != "" {
		props = append(props, cdx.Property{Name: "qcbom:cert:verification_error", Value: cert.VerificationError})
	}

	certName := cert.Subject
	if certName == "" {
		certName = "x509-certificate:" + shortHash
	}

	gb.addComponent(cdx.Component{
		BOMRef: certRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   certName,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:             cdx.CryptoAssetTypeCertificate,
			CertificateProperties: certProps,
		},
		Properties: &props,
	})
	gb.addDependency(certRef, pubKeyRef, sigAlgRef)
	return certRef
}

func emitSSHFinding(gb *probeGraphBuilder, rootRef string, sf model.SSHFinding) {
	hostTok := sanitizeRefToken(sf.Host)
	portStr := strconv.Itoa(sf.Port)
	protoRef := fmt.Sprintf("proto:ssh:2.0:%s:%s", hostTok, portStr)

	var related []cdx.RelatedCryptographicAsset
	var depRefs []string

	for _, kex := range sf.KexAlgorithms {
		if r := emitSSHKexAlgorithm(gb, kex); r != "" {
			related = appendRelated(related, "algorithm", r)
			depRefs = appendUnique(depRefs, r)
		}
	}
	for _, hk := range sf.ServerHostKeyAlgorithms {
		if r := emitSSHHostKeyAlgorithm(gb, hk); r != "" {
			related = appendRelated(related, "algorithm", r)
			depRefs = appendUnique(depRefs, r)
		}
	}

	props := []cdx.Property{
		{Name: "qcbom:target", Value: sf.Target},
		{Name: "qcbom:ssh:banner", Value: sf.ServerBanner},
	}
	if sf.PreferredKex != "" {
		props = append(props, cdx.Property{Name: "qcbom:ssh:preferred_kex", Value: sf.PreferredKex})
	}
	if len(sf.MissingPQCKex) > 0 {
		props = append(props, cdx.Property{Name: "qcbom:ssh:missing_pqc_kex", Value: strings.Join(sf.MissingPQCKex, ",")})
	}
	if len(sf.DeprioritizedPQCKex) > 0 {
		props = append(props, cdx.Property{Name: "qcbom:ssh:deprioritized_pqc_kex", Value: strings.Join(sf.DeprioritizedPQCKex, ",")})
	}
	if len(sf.PQCKexAssessment) > 0 {
		keys := make([]string, 0, len(sf.PQCKexAssessment))
		for k := range sf.PQCKexAssessment {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			props = append(props, cdx.Property{
				Name:  "qcbom:ssh:pqc_kex:" + k,
				Value: string(sf.PQCKexAssessment[k]),
			})
		}
	}

	protoProps := &cdx.CryptoProtocolProperties{
		Type:    cdx.CryptoProtocolTypeSSH,
		Version: "2.0",
	}
	if len(related) > 0 {
		protoProps.RelatedCryptographicAssets = &related
	}

	gb.addComponent(cdx.Component{
		BOMRef:      protoRef,
		Type:        cdx.ComponentTypeCryptographicAsset,
		Name:        "SSH-2.0",
		Description: sf.ServerBanner,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:          cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: protoProps,
		},
		Properties: &props,
	})
	gb.addDependency(rootRef, protoRef)
	gb.addDependency(protoRef, depRefs...)
}

// Canonical primitive / constituent algorithm emitters.

func emitMLKEM768(gb *probeGraphBuilder) string {
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:ml-kem-768",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "ML-KEM-768",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			OID:       "2.16.840.1.101.3.4.4.2",
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				AlgorithmFamily:          "ML-KEM",
				Primitive:                cdx.CryptoPrimitiveKEM,
				ParameterSetIdentifier:   "768",
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
				CryptoFunctions:          &fns,
				ClassicalSecurityLevel:   intPtr(192),
				NistQuantumSecurityLevel: intPtr(3),
			},
		},
	})
}

func emitMLKEM1024(gb *probeGraphBuilder) string {
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:ml-kem-1024",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "ML-KEM-1024",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			OID:       "2.16.840.1.101.3.4.4.3",
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				AlgorithmFamily:          "ML-KEM",
				Primitive:                cdx.CryptoPrimitiveKEM,
				ParameterSetIdentifier:   "1024",
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
				CryptoFunctions:          &fns,
				ClassicalSecurityLevel:   intPtr(256),
				NistQuantumSecurityLevel: intPtr(5),
			},
		},
	})
}

func emitSNTRUP761(gb *probeGraphBuilder) string {
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:sntrup761",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "sntrup761",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				Primitive:                cdx.CryptoPrimitiveKEM,
				ParameterSetIdentifier:   "761",
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
				CryptoFunctions:          &fns,
				ClassicalSecurityLevel:   intPtr(128),
				NistQuantumSecurityLevel: intPtr(2),
			},
		},
	})
}

func emitX25519(gb *probeGraphBuilder) string {
	curve, _ := schemas.NormalizeEllipticCurve("X25519")
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionKeyderive}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:x25519",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "X25519",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			OID:       "1.3.101.110",
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				AlgorithmFamily:          "ECDH",
				Primitive:                cdx.CryptoPrimitiveKeyAgree,
				EllipticCurve:            curve,
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
				CryptoFunctions:          &fns,
				ClassicalSecurityLevel:   intPtr(128),
				NistQuantumSecurityLevel: intPtr(0),
			},
		},
	})
}

func emitX448(gb *probeGraphBuilder) string {
	curve, _ := schemas.NormalizeEllipticCurve("X448")
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionKeyderive}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:x448",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "X448",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			OID:       "1.3.101.111",
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				AlgorithmFamily:          "ECDH",
				Primitive:                cdx.CryptoPrimitiveKeyAgree,
				EllipticCurve:            curve,
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
				CryptoFunctions:          &fns,
				ClassicalSecurityLevel:   intPtr(224),
				NistQuantumSecurityLevel: intPtr(0),
			},
		},
	})
}

func emitECDHCurve(gb *probeGraphBuilder, rawCurve string, classicalBits int) string {
	normCurve, ok := schemas.NormalizeEllipticCurve(rawCurve)
	slug := sanitizeRefToken(rawCurve)
	if ok {
		parts := strings.Split(normCurve, "/")
		slug = sanitizeRefToken(parts[len(parts)-1])
	}
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionKeyderive}
	ap := &cdx.CryptoAlgorithmProperties{
		AlgorithmFamily:          "ECDH",
		Primitive:                cdx.CryptoPrimitiveKeyAgree,
		ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
		CryptoFunctions:          &fns,
		ClassicalSecurityLevel:   intPtr(classicalBits),
		NistQuantumSecurityLevel: intPtr(0),
	}
	if ok {
		ap.EllipticCurve = normCurve
	}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:ecdh-" + slug,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "ECDH-" + strings.ToUpper(slug),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: ap,
		},
	})
}

func emitSHA2(gb *probeGraphBuilder, bits string, qLevel int) string {
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionDigest}
	return gb.addComponent(cdx.Component{
		BOMRef: "alg:sha-" + bits,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "SHA-" + bits,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				AlgorithmFamily:          "SHA-2",
				Primitive:                cdx.CryptoPrimitiveHash,
				ParameterSetIdentifier:   bits,
				ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
				CryptoFunctions:          &fns,
				NistQuantumSecurityLevel: intPtr(qLevel),
			},
		},
	})
}

func emitTLSGroupAlgorithm(gb *probeGraphBuilder, group string) string {
	switch group {
	case "X25519MLKEM768":
		mlkem := emitMLKEM768(gb)
		x25519 := emitX25519(gb)
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
		hybridRef := gb.addComponent(cdx.Component{
			BOMRef: "alg:hybrid:x25519mlkem768",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "X25519MLKEM768",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveCombiner,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					ClassicalSecurityLevel:   intPtr(192),
					NistQuantumSecurityLevel: intPtr(3),
				},
			},
		})
		gb.addDependency(hybridRef, mlkem, x25519)
		return hybridRef
	case "SecP256r1MLKEM768":
		mlkem := emitMLKEM768(gb)
		p256 := emitECDHCurve(gb, "P-256", 128)
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
		hybridRef := gb.addComponent(cdx.Component{
			BOMRef: "alg:hybrid:secp256r1mlkem768",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "SecP256r1MLKEM768",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveCombiner,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					ClassicalSecurityLevel:   intPtr(192),
					NistQuantumSecurityLevel: intPtr(3),
				},
			},
		})
		gb.addDependency(hybridRef, mlkem, p256)
		return hybridRef
	case "SecP384r1MLKEM1024":
		mlkem := emitMLKEM1024(gb)
		p384 := emitECDHCurve(gb, "P-384", 192)
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
		hybridRef := gb.addComponent(cdx.Component{
			BOMRef: "alg:hybrid:secp384r1mlkem1024",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "SecP384r1MLKEM1024",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveCombiner,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					ClassicalSecurityLevel:   intPtr(256),
					NistQuantumSecurityLevel: intPtr(5),
				},
			},
		})
		gb.addDependency(hybridRef, mlkem, p384)
		return hybridRef
	case "MLKEM1024":
		return emitMLKEM1024(gb)
	case "X25519":
		return emitX25519(gb)
	case "P-256":
		return emitECDHCurve(gb, "P-256", 128)
	case "P-384":
		return emitECDHCurve(gb, "P-384", 192)
	case "P-521":
		return emitECDHCurve(gb, "P-521", 256)
	default:
		if norm, ok := schemas.NormalizeEllipticCurve(group); ok {
			return emitECDHCurve(gb, norm, 128)
		}
		return ""
	}
}

func emitTLSCipherSuiteAlgorithms(gb *probeGraphBuilder, suite string) []string {
	upper := strings.ToUpper(suite)
	var refs []string

	fnsAE := []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt}
	switch {
	case strings.Contains(upper, "AES_128_GCM"):
		refs = append(refs, gb.addComponent(cdx.Component{
			BOMRef: "alg:aes-128-gcm",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "AES-128-GCM",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "AES",
					Primitive:                cdx.CryptoPrimitiveAE,
					ParameterSetIdentifier:   "128",
					Mode:                     cdx.CryptoAlgorithmModeGCM,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsAE,
					ClassicalSecurityLevel:   intPtr(128),
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		}))
	case strings.Contains(upper, "AES_256_GCM"):
		refs = append(refs, gb.addComponent(cdx.Component{
			BOMRef: "alg:aes-256-gcm",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "AES-256-GCM",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "AES",
					Primitive:                cdx.CryptoPrimitiveAE,
					ParameterSetIdentifier:   "256",
					Mode:                     cdx.CryptoAlgorithmModeGCM,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsAE,
					ClassicalSecurityLevel:   intPtr(256),
					NistQuantumSecurityLevel: intPtr(1),
				},
			},
		}))
	case strings.Contains(upper, "CHACHA20_POLY1305"):
		refs = append(refs, gb.addComponent(cdx.Component{
			BOMRef: "alg:chacha20-poly1305",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "ChaCha20-Poly1305",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "ChaCha20",
					Primitive:                cdx.CryptoPrimitiveAE,
					ParameterSetIdentifier:   "256",
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsAE,
					ClassicalSecurityLevel:   intPtr(256),
					NistQuantumSecurityLevel: intPtr(1),
				},
			},
		}))
	case strings.Contains(upper, "AES_128_CBC"):
		refs = append(refs, gb.addComponent(cdx.Component{
			BOMRef: "alg:aes-128-cbc",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "AES-128-CBC",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "AES",
					Primitive:                cdx.CryptoPrimitiveBlockCipher,
					ParameterSetIdentifier:   "128",
					Mode:                     cdx.CryptoAlgorithmModeCBC,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsAE,
					ClassicalSecurityLevel:   intPtr(128),
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		}))
	case strings.Contains(upper, "AES_256_CBC"):
		refs = append(refs, gb.addComponent(cdx.Component{
			BOMRef: "alg:aes-256-cbc",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "AES-256-CBC",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "AES",
					Primitive:                cdx.CryptoPrimitiveBlockCipher,
					ParameterSetIdentifier:   "256",
					Mode:                     cdx.CryptoAlgorithmModeCBC,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsAE,
					ClassicalSecurityLevel:   intPtr(256),
					NistQuantumSecurityLevel: intPtr(1),
				},
			},
		}))
	}

	switch {
	case strings.HasSuffix(upper, "_SHA256"):
		refs = append(refs, emitSHA2(gb, "256", 0))
	case strings.HasSuffix(upper, "_SHA384"):
		refs = append(refs, emitSHA2(gb, "384", 1))
	case strings.HasSuffix(upper, "_SHA"):
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionDigest}
		refs = append(refs, gb.addComponent(cdx.Component{
			BOMRef: "alg:sha-1",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "SHA-1",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "SHA-1",
					Primitive:                cdx.CryptoPrimitiveHash,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		}))
	}

	return refs
}

func emitPublicKeyAlgorithm(gb *probeGraphBuilder, alg string, bitSize int, rawCurve string) string {
	fnsSig := []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}
	switch strings.ToUpper(alg) {
	case "RSA":
		param := ""
		if bitSize > 0 {
			param = strconv.Itoa(bitSize)
		}
		ref := "alg:rsa"
		name := "RSA"
		if param != "" {
			ref += "-" + param
			name += "-" + param
		}
		return gb.addComponent(cdx.Component{
			BOMRef: ref,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   name,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "RSASSA-PKCS1",
					Primitive:                cdx.CryptoPrimitiveSignature,
					ParameterSetIdentifier:   param,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsSig,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	case "ECDSA":
		normCurve, ok := schemas.NormalizeEllipticCurve(rawCurve)
		slug := "unknown"
		if ok {
			parts := strings.Split(normCurve, "/")
			slug = sanitizeRefToken(parts[len(parts)-1])
		} else if rawCurve != "" {
			slug = sanitizeRefToken(rawCurve)
		}
		ap := &cdx.CryptoAlgorithmProperties{
			AlgorithmFamily:          "ECDSA",
			Primitive:                cdx.CryptoPrimitiveSignature,
			ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
			CryptoFunctions:          &fnsSig,
			NistQuantumSecurityLevel: intPtr(0),
		}
		if ok {
			ap.EllipticCurve = normCurve
		}
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:ecdsa-" + slug,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "ECDSA-" + strings.ToUpper(slug),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:           cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: ap,
			},
		})
	case "ED25519":
		normCurve, _ := schemas.NormalizeEllipticCurve("Ed25519")
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:ed25519",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "Ed25519",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				OID:       "1.3.101.112",
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "EdDSA",
					Primitive:                cdx.CryptoPrimitiveSignature,
					EllipticCurve:            normCurve,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fnsSig,
					ClassicalSecurityLevel:   intPtr(128),
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	default:
		return ""
	}
}

func emitSignatureAlgorithm(gb *probeGraphBuilder, sigAlg string) string {
	upper := strings.ToUpper(sigAlg)
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}

	switch {
	case strings.Contains(upper, "ED25519"):
		return emitPublicKeyAlgorithm(gb, "Ed25519", 256, "Ed25519")
	case strings.Contains(upper, "RSAPSS"):
		slug := sanitizeRefToken(sigAlg)
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:sig:" + slug,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   sigAlg,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "RSASSA-PSS",
					Primitive:                cdx.CryptoPrimitiveSignature,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	case strings.Contains(upper, "RSA"):
		slug := sanitizeRefToken(sigAlg)
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:sig:" + slug,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   sigAlg,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "RSASSA-PKCS1",
					Primitive:                cdx.CryptoPrimitiveSignature,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	case strings.Contains(upper, "ECDSA"):
		slug := sanitizeRefToken(sigAlg)
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:sig:" + slug,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   sigAlg,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "ECDSA",
					Primitive:                cdx.CryptoPrimitiveSignature,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	default:
		return ""
	}
}

func emitSSHKexAlgorithm(gb *probeGraphBuilder, kex string) string {
	switch kex {
	case "ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com":
		return ""
	case "mlkem768x25519-sha256":
		mlkem := emitMLKEM768(gb)
		x25519 := emitX25519(gb)
		sha := emitSHA2(gb, "256", 0)
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
		ref := gb.addComponent(cdx.Component{
			BOMRef: "alg:hybrid:mlkem768x25519-sha256",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "mlkem768x25519-sha256",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveCombiner,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					ClassicalSecurityLevel:   intPtr(192),
					NistQuantumSecurityLevel: intPtr(3),
				},
			},
		})
		gb.addDependency(ref, mlkem, x25519, sha)
		return ref
	case "mlkem1024-sha384":
		mlkem := emitMLKEM1024(gb)
		sha := emitSHA2(gb, "384", 1)
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
		ref := gb.addComponent(cdx.Component{
			BOMRef: "alg:kex:mlkem1024-sha384",
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   "mlkem1024-sha384",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "ML-KEM",
					Primitive:                cdx.CryptoPrimitiveKEM,
					ParameterSetIdentifier:   "1024",
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					ClassicalSecurityLevel:   intPtr(256),
					NistQuantumSecurityLevel: intPtr(5),
				},
			},
		})
		gb.addDependency(ref, mlkem, sha)
		return ref
	case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
		sntrup := emitSNTRUP761(gb)
		x25519 := emitX25519(gb)
		sha := emitSHA2(gb, "512", 1)
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate}
		refSlug := strings.ReplaceAll(kex, "@", "-")
		ref := gb.addComponent(cdx.Component{
			BOMRef: "alg:hybrid:" + refSlug,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   kex,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveCombiner,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					ClassicalSecurityLevel:   intPtr(128),
					NistQuantumSecurityLevel: intPtr(2),
				},
			},
		})
		gb.addDependency(ref, sntrup, x25519, sha)
		return ref
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		return emitX25519(gb)
	case "curve448-sha512":
		return emitX448(gb)
	case "ecdh-sha2-nistp256":
		return emitECDHCurve(gb, "nistp256", 128)
	case "ecdh-sha2-nistp384":
		return emitECDHCurve(gb, "nistp384", 192)
	case "ecdh-sha2-nistp521":
		return emitECDHCurve(gb, "nistp521", 256)
	default:
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionKeyderive}
		ap := &cdx.CryptoAlgorithmProperties{
			Primitive:                cdx.CryptoPrimitiveKeyAgree,
			ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
			CryptoFunctions:          &fns,
			NistQuantumSecurityLevel: intPtr(0),
		}
		if strings.HasPrefix(kex, "diffie-hellman-") {
			ap.AlgorithmFamily = "FFDH"
		}
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:kex:" + strings.ReplaceAll(kex, "@", "-"),
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   kex,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:           cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: ap,
			},
		})
	}
}

func emitSSHHostKeyAlgorithm(gb *probeGraphBuilder, hk string) string {
	switch {
	case strings.Contains(hk, "ed25519"):
		return emitPublicKeyAlgorithm(gb, "Ed25519", 256, "Ed25519")
	case strings.Contains(hk, "nistp256"):
		return emitPublicKeyAlgorithm(gb, "ECDSA", 256, "nistp256")
	case strings.Contains(hk, "nistp384"):
		return emitPublicKeyAlgorithm(gb, "ECDSA", 384, "nistp384")
	case strings.Contains(hk, "nistp521"):
		return emitPublicKeyAlgorithm(gb, "ECDSA", 521, "nistp521")
	case strings.HasPrefix(hk, "rsa-sha2-") || hk == "ssh-rsa":
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:hostkey:" + strings.ReplaceAll(hk, "@", "-"),
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   hk,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:          "RSASSA-PKCS1",
					Primitive:                cdx.CryptoPrimitiveSignature,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	default:
		fns := []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}
		return gb.addComponent(cdx.Component{
			BOMRef: "alg:hostkey:" + strings.ReplaceAll(hk, "@", "-"),
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   hk,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveSignature,
					ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentSoftwarePlainRAM,
					CryptoFunctions:          &fns,
					NistQuantumSecurityLevel: intPtr(0),
				},
			},
		})
	}
}

func appendRelated(list []cdx.RelatedCryptographicAsset, typ, ref string) []cdx.RelatedCryptographicAsset {
	if ref == "" {
		return list
	}
	for _, existing := range list {
		if existing.Type == typ && existing.Ref == ref {
			return list
		}
	}
	return append(list, cdx.RelatedCryptographicAsset{
		Type: typ,
		Ref:  ref,
	})
}

func appendUnique(list []string, val string) []string {
	if val == "" || slices.Contains(list, val) {
		return list
	}
	return append(list, val)
}

func toBOMRefs(refs []string) []cdx.BOMReference {
	out := make([]cdx.BOMReference, 0, len(refs))
	for _, r := range refs {
		out = append(out, cdx.BOMReference(r))
	}
	return out
}
