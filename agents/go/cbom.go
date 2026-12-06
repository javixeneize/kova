package kova

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	CBOMMaxAssets = 1000
	cbomInterval  = 10 * time.Second
)

// CryptoAsset describes one runtime cryptographic asset observation for POST /api/crypto and CycloneDX 1.6 CBOM.
type CryptoAsset struct {
	AssetType       string `json:"asset_type"`
	Name            string `json:"name,omitempty"`
	Algorithm       string `json:"algorithm"`
	Primitive       string `json:"primitive,omitempty"`
	Mode            string `json:"mode,omitempty"`
	KeyBits         int    `json:"key_bits,omitempty"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	CipherSuite     string `json:"cipher_suite,omitempty"`
	Target          string `json:"target,omitempty"`
	Library         string `json:"library,omitempty"`
	API             string `json:"api,omitempty"`
	File            string `json:"file,omitempty"`
	Line            int    `json:"line,omitempty"`
	Function        string `json:"function,omitempty"`
	Uses            int    `json:"uses"`
}

type cbomRegistry struct {
	mu            sync.Mutex
	pending       map[string]*CryptoAsset
	all           map[string]*CryptoAsset
	order         []string
	tickerStop    chan struct{}
	tickerRunning bool
}

var defaultCBOM = &cbomRegistry{
	pending: make(map[string]*CryptoAsset),
	all:     make(map[string]*CryptoAsset),
}

var cbomOIDs = map[string]string{
	"MD5":               "1.2.840.113549.2.5",
	"SHA-1":             "1.3.14.3.2.26",
	"SHA-224":           "2.16.840.1.101.3.4.2.4",
	"SHA-256":           "2.16.840.1.101.3.4.2.1",
	"SHA-384":           "2.16.840.1.101.3.4.2.2",
	"SHA-512":           "2.16.840.1.101.3.4.2.3",
	"SHA3-256":          "2.16.840.1.101.3.4.2.8",
	"SHA3-384":          "2.16.840.1.101.3.4.2.9",
	"SHA3-512":          "2.16.840.1.101.3.4.2.10",
	"HMAC-MD5":          "1.3.6.1.5.5.8.1.1",
	"HMAC-SHA1":         "1.2.840.113549.2.7",
	"HMAC-SHA256":       "1.2.840.113549.2.9",
	"HMAC-SHA384":       "1.2.840.113549.2.10",
	"HMAC-SHA512":       "1.2.840.113549.2.11",
	"AES-128-CBC":       "2.16.840.1.101.3.4.1.2",
	"AES-128-GCM":       "2.16.840.1.101.3.4.1.6",
	"AES-128-ECB":       "2.16.840.1.101.3.4.1.1",
	"AES-192-CBC":       "2.16.840.1.101.3.4.1.22",
	"AES-192-GCM":       "2.16.840.1.101.3.4.1.26",
	"AES-256-CBC":       "2.16.840.1.101.3.4.1.42",
	"AES-256-GCM":       "2.16.840.1.101.3.4.1.46",
	"AES-256-ECB":       "2.16.840.1.101.3.4.1.41",
	"3DES":              "1.2.840.113549.3.7",
	"DES":               "1.3.14.3.2.7",
	"RC4":               "1.2.840.113549.3.4",
	"CHACHA20-POLY1305": "1.2.840.113549.1.9.16.3.18",
	"RSA":               "1.2.840.113549.1.1.1",
	"ECDSA":             "1.2.840.10045.2.1",
	"ED25519":           "1.3.101.112",
	"ED448":             "1.3.101.113",
	"X25519":            "1.3.101.110",
	"X448":              "1.3.101.111",
	"PBKDF2":            "1.2.840.113549.1.5.12",
	"SCRYPT":            "1.3.6.1.4.1.11591.4.11",
}

var (
	cbomBitsRE        = regexp.MustCompile(`(?:^|[-_/])(56|64|112|128|160|192|224|256|384|512|1024|2048|3072|4096|8192)(?:$|[-_/])`)
	cbomPQCTokens     = []string{"ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa", "sphincs"}
	cbomWeakTLSSuites = []string{"rc4", "3des", "des_cbc", "_des_", "null", "export", "md5", "anon"}
)

func cbomKey(a CryptoAsset) string {
	return strings.Join([]string{
		a.AssetType,
		a.Algorithm,
		a.Primitive,
		a.Mode,
		strconv.Itoa(a.KeyBits),
		a.ProtocolVersion,
		a.CipherSuite,
		a.Target,
		a.Library,
		a.API,
		a.File,
		strconv.Itoa(a.Line),
		a.Function,
	}, "\x00")
}

// RecordCrypto records one runtime cryptographic observation, deduplicated by call-site.
func RecordCrypto(asset CryptoAsset) {
	recordCryptoInternal(asset, false)
}

func recordCryptoInternal(asset CryptoAsset, allowWhileBusy bool) {
	cfg := ActiveConfig()
	if !cfg.Enabled || !cfg.CBOMEnabled {
		return
	}
	if !allowWhileBusy && Busy() {
		return
	}
	asset.Algorithm = strings.TrimSpace(asset.Algorithm)
	if asset.Algorithm == "" {
		return
	}
	if asset.AssetType == "" {
		asset.AssetType = "algorithm"
	}
	if asset.Name == "" {
		asset.Name = asset.Algorithm
	}
	if asset.Primitive == "" {
		asset.Primitive = "other"
	}
	asset.Mode = strings.ToLower(strings.TrimSpace(asset.Mode))
	if asset.Uses <= 0 {
		asset.Uses = 1
	}
	if asset.File == "" && asset.Line == 0 && asset.Function == "" {
		loc, _ := AppLocation(cfg.AppPackages, 1)
		if loc.Relative != "" && loc.Relative != "?" {
			asset.File = loc.Relative
		}
		asset.Line = loc.Line
		if loc.Function != "" && loc.Function != "?" {
			asset.Function = loc.Function
		}
	}

	key := cbomKey(asset)
	defaultCBOM.mu.Lock()
	if cfg.Collector != "" && !cfg.FlushOnRequest {
		defaultCBOM.ensureTickerLocked()
	}
	if existing, ok := defaultCBOM.pending[key]; ok {
		existing.Uses += asset.Uses
	} else if len(defaultCBOM.pending) < CBOMMaxAssets {
		cp := asset
		defaultCBOM.pending[key] = &cp
	}
	if life, ok := defaultCBOM.all[key]; ok {
		life.Uses += asset.Uses
	} else if len(defaultCBOM.all) < CBOMMaxAssets {
		cp := asset
		defaultCBOM.all[key] = &cp
		defaultCBOM.order = append(defaultCBOM.order, key)
	}
	defaultCBOM.mu.Unlock()
}

func (r *cbomRegistry) ensureTickerLocked() {
	if r.tickerRunning {
		return
	}
	r.tickerRunning = true
	stop := make(chan struct{})
	r.tickerStop = stop
	go func() {
		ticker := time.NewTicker(cbomInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ReportCBOM(defaultTimeout)
			case <-stop:
				return
			}
		}
	}()
}

// RecordJWTAlgorithm records a JWT header `alg` observed on an accepted HTTP request.
func RecordJWTAlgorithm(rawAlg string, loc *Location) {
	clean := strings.TrimSpace(rawAlg)
	if clean == "" {
		return
	}
	low := strings.ToLower(clean)
	prim := "signature"
	bits := 0
	label := clean
	switch low {
	case "hs256", "hs384", "hs512":
		prim = "mac"
		bits, _ = strconv.Atoi(low[2:])
		label = strings.ToUpper(clean)
	case "es256", "es384", "es512":
		bits, _ = strconv.Atoi(low[2:])
		label = strings.ToUpper(clean)
	case "eddsa":
		bits = 256
		label = "EdDSA"
	case "none":
		label = "none"
	case "rs256", "rs384", "rs512", "ps256", "ps384", "ps512":
		label = strings.ToUpper(clean)
	}
	asset := CryptoAsset{
		AssetType: "algorithm",
		Name:      "JWT " + label,
		Algorithm: label,
		Primitive: prim,
		KeyBits:   bits,
		Library:   "jwt",
		API:       "JWT header.alg",
		Uses:      1,
	}
	if loc != nil {
		if loc.Relative != "" {
			asset.File = loc.Relative
		} else {
			asset.File = loc.File
		}
		asset.Line = loc.Line
		asset.Function = loc.Function
	}
	recordCryptoInternal(asset, true)
}

// RecordTLSConnectionState records a negotiated Go crypto/tls session (version + cipher suite).
func RecordTLSConnectionState(cs tls.ConnectionState, target string) {
	if cs.Version == 0 && cs.CipherSuite == 0 {
		return
	}
	ver := tlsVersionString(cs.Version)
	suite := ""
	if cs.CipherSuite != 0 {
		suite = tls.CipherSuiteName(cs.CipherSuite)
	}
	display := "TLS"
	if ver != "" {
		if ver[0] >= '0' && ver[0] <= '9' {
			display = "TLSv" + ver
		} else {
			display = ver
		}
	}
	if target == "" && cs.ServerName != "" {
		target = cs.ServerName
	}
	RecordCrypto(CryptoAsset{
		AssetType:       "protocol",
		Name:            display,
		Algorithm:       display,
		Primitive:       "tls",
		ProtocolVersion: ver,
		CipherSuite:     suite,
		Target:          target,
		Library:         "crypto/tls",
		API:             "tls.ConnectionState",
	})
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionSSL30:
		return "SSLv3"
	default:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

// TakeCBOMAssets atomically drains pending crypto assets queued for POST /api/crypto.
func TakeCBOMAssets() []CryptoAsset {
	defaultCBOM.mu.Lock()
	snap := defaultCBOM.pending
	defaultCBOM.pending = make(map[string]*CryptoAsset)
	defaultCBOM.mu.Unlock()
	if len(snap) == 0 {
		return nil
	}
	out := make([]CryptoAsset, 0, len(snap))
	for _, a := range snap {
		out = append(out, *a)
	}
	return out
}

// CBOMSnapshot returns a copy of all runtime cryptographic assets observed in this process.
func CBOMSnapshot() []CryptoAsset {
	defaultCBOM.mu.Lock()
	defer defaultCBOM.mu.Unlock()
	if len(defaultCBOM.all) == 0 {
		return nil
	}
	out := make([]CryptoAsset, 0, len(defaultCBOM.order))
	for _, k := range defaultCBOM.order {
		if a, ok := defaultCBOM.all[k]; ok {
			out = append(out, *a)
		}
	}
	return out
}

func putBackCBOMAssets(assets []CryptoAsset) {
	defaultCBOM.mu.Lock()
	for _, a := range assets {
		key := cbomKey(a)
		if existing, ok := defaultCBOM.pending[key]; ok {
			existing.Uses += a.Uses
		} else if len(defaultCBOM.pending) < CBOMMaxAssets {
			cp := a
			defaultCBOM.pending[key] = &cp
		}
	}
	defaultCBOM.mu.Unlock()
}

// ReportCBOM flushes pending runtime crypto observations to POST /api/crypto within timeout.
func ReportCBOM(timeout time.Duration) {
	cfg := ActiveConfig()
	if !cfg.CBOMEnabled || cfg.Collector == "" {
		return
	}
	assets := TakeCBOMAssets()
	if len(assets) == 0 {
		return
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if err := defaultSender.PostCrypto(ServiceName(), assets, timeout); err != nil {
		putBackCBOMAssets(assets)
		logDebug("could not send %d crypto asset(s) to collector: %v", len(assets), err)
	}
}

func resetCBOM() {
	defaultCBOM.mu.Lock()
	if defaultCBOM.tickerRunning && defaultCBOM.tickerStop != nil {
		close(defaultCBOM.tickerStop)
		defaultCBOM.tickerStop = nil
		defaultCBOM.tickerRunning = false
	}
	defaultCBOM.pending = make(map[string]*CryptoAsset)
	defaultCBOM.all = make(map[string]*CryptoAsset)
	defaultCBOM.order = nil
	defaultCBOM.mu.Unlock()
}

// ── CycloneDX 1.6 CBOM classifier & serializer ──

type cbomClassification struct {
	risk          string
	pqcStatus     string
	nistLevel     int
	classicalBits int
	reason        string
}

func classifyLocalCBOM(a CryptoAsset) cbomClassification {
	low := strings.ReplaceAll(strings.ToLower(a.Algorithm), "_", "-")
	suiteLow := strings.ToLower(a.CipherSuite)
	mode := strings.ToLower(a.Mode)

	if a.AssetType == "protocol" || a.Primitive == "tls" {
		for _, tok := range cbomPQCTokens {
			if strings.Contains(low, tok) || strings.Contains(suiteLow, tok) {
				return cbomClassification{"quantum-safe", "ready", 3, 256, fmt.Sprintf("Hybrid post-quantum TLS (%s).", a.Algorithm)}
			}
		}
		if a.ProtocolVersion == "1.0" || a.ProtocolVersion == "1.1" || strings.Contains(strings.ToLower(a.ProtocolVersion), "ssl") {
			return cbomClassification{"weak", "broken", 0, 0, fmt.Sprintf("Deprecated TLS/SSL protocol (%s) prohibited by RFC 8996.", a.ProtocolVersion)}
		}
		for _, tok := range cbomWeakTLSSuites {
			if strings.Contains(suiteLow, tok) {
				return cbomClassification{"weak", "broken", 0, 0, fmt.Sprintf("TLS negotiated a weak cipher suite (%s).", a.CipherSuite)}
			}
		}
		return cbomClassification{"quantum-vulnerable", "migrate", 0, 128,
			fmt.Sprintf("Classical TLS %s key exchange is vulnerable to harvest-now-decrypt-later.", a.ProtocolVersion)}
	}

	if low == "none" {
		return cbomClassification{"weak", "broken", 0, 0, "Unsigned algorithm ('none') provides no cryptographic protection."}
	}
	for _, tok := range cbomPQCTokens {
		if strings.Contains(low, tok) {
			return cbomClassification{"quantum-safe", "ready", 3, 256, fmt.Sprintf("NIST-standardized post-quantum algorithm (%s).", a.Algorithm)}
		}
	}
	if strings.Contains(low, "md5") || strings.Contains(low, "md4") || strings.Contains(low, "md2") ||
		low == "sha-1" || low == "sha1" || low == "hmac-sha1" || low == "hmac-sha-1" ||
		strings.HasPrefix(low, "pbkdf2-hmac-sha1") || strings.HasPrefix(low, "pbkdf2-hmac-md5") {
		return cbomClassification{"weak", "broken", 0, 0, fmt.Sprintf("Broken hash/MAC construction (%s).", a.Algorithm)}
	}
	if strings.Contains(low, "rc4") || strings.Contains(low, "arc4") || strings.Contains(low, "rc2") ||
		strings.Contains(low, "blowfish") || strings.Contains(low, "3des") || strings.Contains(low, "desede") ||
		low == "des" || strings.HasPrefix(low, "des-") {
		return cbomClassification{"weak", "broken", 0, 56, fmt.Sprintf("Deprecated or weak symmetric cipher (%s).", a.Algorithm)}
	}
	if mode == "ecb" {
		return cbomClassification{"weak", "broken", 0, 0, "ECB block mode leaks plaintext structure across identical blocks."}
	}
	if strings.Contains(low, "rsa") || strings.Contains(low, "ecdsa") || strings.Contains(low, "ed25519") ||
		strings.Contains(low, "ed448") || strings.Contains(low, "x25519") || strings.Contains(low, "x448") ||
		strings.Contains(low, "ecdh") || low == "rs256" || low == "rs384" || low == "rs512" ||
		low == "ps256" || low == "ps384" || low == "ps512" || low == "es256" || low == "es384" ||
		low == "es512" || low == "eddsa" {
		if strings.Contains(low, "rsa") && a.KeyBits > 0 && a.KeyBits < 2048 {
			return cbomClassification{"weak", "broken", 0, 80, fmt.Sprintf("RSA-%d is below the NIST 2048-bit minimum.", a.KeyBits)}
		}
		return cbomClassification{"quantum-vulnerable", "migrate", 0, 128,
			fmt.Sprintf("Classical public-key primitive (%s) is vulnerable to Shor's algorithm.", a.Algorithm)}
	}

	bits := a.KeyBits
	if bits <= 0 {
		switch {
		case strings.Contains(low, "512") || strings.Contains(low, "blake2b"):
			bits = 512
		case strings.Contains(low, "384"):
			bits = 384
		case strings.Contains(low, "224"):
			bits = 224
		case strings.Contains(low, "256") || strings.Contains(low, "blake2s"):
			bits = 256
		case strings.Contains(low, "192"):
			bits = 192
		case strings.Contains(low, "128"):
			bits = 128
		default:
			if m := cbomBitsRE.FindStringSubmatch(a.Algorithm); len(m) == 2 {
				bits, _ = strconv.Atoi(m[1])
			}
			if bits <= 0 {
				bits = 256
			}
		}
	}
	nist := 1
	if bits >= 256 {
		nist = 5
	}
	return cbomClassification{"quantum-safe", "ready", nist, bits,
		fmt.Sprintf("Modern symmetric/hash/KDF primitive (%s) retains security against Grover's algorithm.", a.Algorithm)}
}

func oidForAlgorithm(alg string) string {
	up := strings.ToUpper(alg)
	if oid, ok := cbomOIDs[up]; ok {
		return oid
	}
	if strings.HasPrefix(up, "RSA") {
		return cbomOIDs["RSA"]
	}
	if strings.HasPrefix(up, "ECDSA") {
		return cbomOIDs["ECDSA"]
	}
	if strings.HasPrefix(up, "PBKDF2") {
		return cbomOIDs["PBKDF2"]
	}
	return ""
}

func cdxCryptoFunctions(prim string) []string {
	switch prim {
	case "hash":
		return []string{"digest"}
	case "mac":
		return []string{"tag", "verify"}
	case "kdf", "key-agree":
		return []string{"keyderive"}
	case "ae":
		return []string{"encrypt", "decrypt", "tag"}
	case "block-cipher", "stream-cipher":
		return []string{"encrypt", "decrypt"}
	case "signature":
		return []string{"sign", "verify"}
	case "pke":
		return []string{"encrypt", "decrypt", "keygen"}
	default:
		return []string{"other"}
	}
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("00000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ToCycloneDX serializes observed runtime crypto assets into a CycloneDX 1.6 CBOM JSON object.
func ToCycloneDX(assets []CryptoAsset, service string) map[string]any {
	if assets == nil {
		assets = CBOMSnapshot()
	}
	svc := strings.TrimSpace(service)
	if svc == "" {
		svc = ServiceName()
	}
	cfg := ActiveConfig()
	components := make([]map[string]any, 0, len(assets))

	for _, a := range assets {
		assetType := a.AssetType
		if assetType == "" {
			assetType = "algorithm"
		}
		alg := a.Algorithm
		if alg == "" {
			alg = "UNKNOWN"
		}
		prim := a.Primitive
		if prim == "" {
			prim = "other"
		}
		cls := classifyLocalCBOM(a)

		seed := strings.Join([]string{
			svc, assetType, alg, prim, a.Mode, strconv.Itoa(a.KeyBits),
			a.ProtocolVersion, a.CipherSuite, a.File, strconv.Itoa(a.Line), a.Function,
		}, "|")
		sum := sha256.Sum256([]byte(seed))
		bomRef := "crypto-" + hex.EncodeToString(sum[:8])

		var displayName string
		var cryptoProps map[string]any
		if assetType == "protocol" || prim == "tls" {
			if a.ProtocolVersion != "" {
				displayName = "TLSv" + a.ProtocolVersion
			} else if a.Name != "" {
				displayName = a.Name
			} else {
				displayName = alg
			}
			protoProps := map[string]any{"type": "tls"}
			if a.ProtocolVersion != "" {
				protoProps["version"] = a.ProtocolVersion
			}
			if a.CipherSuite != "" {
				protoProps["cipherSuites"] = []map[string]any{{"name": a.CipherSuite}}
			}
			cryptoProps = map[string]any{
				"assetType":          "protocol",
				"protocolProperties": protoProps,
			}
		} else {
			displayName = a.Name
			if displayName == "" {
				displayName = alg
			}
			cdxPrim := prim
			switch prim {
			case "hash", "block-cipher", "stream-cipher", "ae", "mac", "kdf", "pke", "signature", "key-agree", "other":
			default:
				cdxPrim = "other"
			}
			algProps := map[string]any{
				"primitive":                cdxPrim,
				"cryptoFunctions":          cdxCryptoFunctions(cdxPrim),
				"nistQuantumSecurityLevel": cls.nistLevel,
			}
			if a.KeyBits > 0 {
				algProps["parameterSetIdentifier"] = strconv.Itoa(a.KeyBits)
			}
			if a.Mode != "" {
				algProps["mode"] = a.Mode
			}
			if cls.classicalBits > 0 {
				algProps["classicalSecurityLevel"] = cls.classicalBits
			}
			cryptoProps = map[string]any{
				"assetType":           "algorithm",
				"algorithmProperties": algProps,
			}
			if oid := oidForAlgorithm(alg); oid != "" {
				cryptoProps["oid"] = oid
			}
		}

		props := []map[string]string{
			{"name": "kova:risk", "value": cls.risk},
			{"name": "kova:pqc_status", "value": cls.pqcStatus},
			{"name": "kova:service", "value": svc},
			{"name": "kova:language", "value": Language},
		}
		if cfg.Environment != "" {
			props = append(props, map[string]string{"name": "kova:environment", "value": cfg.Environment})
		}
		if cfg.Release != "" {
			props = append(props, map[string]string{"name": "kova:release", "value": cfg.Release})
		}
		if a.Library != "" {
			props = append(props, map[string]string{"name": "kova:library", "value": a.Library})
		}
		if a.API != "" {
			props = append(props, map[string]string{"name": "kova:api", "value": a.API})
		}
		if a.Target != "" {
			props = append(props, map[string]string{"name": "kova:target", "value": a.Target})
		}
		props = append(props, map[string]string{"name": "kova:reason", "value": cls.reason})
		if a.Uses > 0 {
			props = append(props, map[string]string{"name": "kova:uses", "value": strconv.Itoa(a.Uses)})
		}

		comp := map[string]any{
			"type":             "cryptographic-asset",
			"bom-ref":          bomRef,
			"name":             displayName,
			"cryptoProperties": cryptoProps,
			"properties":       props,
		}
		if a.File != "" {
			occ := map[string]any{"location": a.File}
			if a.Line > 0 {
				occ["line"] = a.Line
			}
			if a.Function != "" {
				occ["symbol"] = a.Function
			}
			comp["evidence"] = map[string]any{"occurrences": []map[string]any{occ}}
		}
		components = append(components, comp)
	}

	return map[string]any{
		"$schema":      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + newUUIDv4(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
			"tools": map[string]any{
				"components": []map[string]any{
					{
						"type":        "application",
						"name":        "kova",
						"version":     AgentVersion,
						"description": "Zero-code Runtime IAST + RASP + CBOM agent",
					},
				},
			},
			"component": map[string]any{
				"type": "application",
				"name": svc,
			},
		},
		"components": components,
	}
}

// WriteCBOM writes a CycloneDX 1.6 CBOM JSON document atomically to outputPath.
func WriteCBOM(outputPath string) error {
	doc := ToCycloneDX(nil, "")
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dest, err := filepath.Abs(outputPath)
	if err != nil {
		dest = outputPath
	}
	if dir := filepath.Dir(dest); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := fmt.Sprintf("%s.%d.tmp", dest, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

// ── Compile-time -toolexec hooks for Go stdlib crypto/* and crypto/tls ──

// HookSHA256Sum256 replaces crypto/sha256.Sum256 in -toolexec builds.
func HookSHA256Sum256(data []byte) [sha256.Size]byte {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-256", Primitive: "hash", KeyBits: 256, Library: "crypto/sha256", API: "sha256.Sum256"})
	return sha256.Sum256(data)
}

// HookSHA256New replaces crypto/sha256.New in -toolexec builds.
func HookSHA256New() hash.Hash {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-256", Primitive: "hash", KeyBits: 256, Library: "crypto/sha256", API: "sha256.New"})
	return sha256.New()
}

// HookSHA256Sum224 replaces crypto/sha256.Sum224 in -toolexec builds.
func HookSHA256Sum224(data []byte) [sha256.Size224]byte {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-224", Primitive: "hash", KeyBits: 224, Library: "crypto/sha256", API: "sha256.Sum224"})
	return sha256.Sum224(data)
}

// HookSHA256New224 replaces crypto/sha256.New224 in -toolexec builds.
func HookSHA256New224() hash.Hash {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-224", Primitive: "hash", KeyBits: 224, Library: "crypto/sha256", API: "sha256.New224"})
	return sha256.New224()
}

// HookSHA512Sum512 replaces crypto/sha512.Sum512 in -toolexec builds.
func HookSHA512Sum512(data []byte) [sha512.Size]byte {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-512", Primitive: "hash", KeyBits: 512, Library: "crypto/sha512", API: "sha512.Sum512"})
	return sha512.Sum512(data)
}

// HookSHA512New replaces crypto/sha512.New in -toolexec builds.
func HookSHA512New() hash.Hash {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-512", Primitive: "hash", KeyBits: 512, Library: "crypto/sha512", API: "sha512.New"})
	return sha512.New()
}

// HookSHA512Sum384 replaces crypto/sha512.Sum384 in -toolexec builds.
func HookSHA512Sum384(data []byte) [sha512.Size384]byte {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-384", Primitive: "hash", KeyBits: 384, Library: "crypto/sha512", API: "sha512.Sum384"})
	return sha512.Sum384(data)
}

// HookSHA512New384 replaces crypto/sha512.New384 in -toolexec builds.
func HookSHA512New384() hash.Hash {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-384", Primitive: "hash", KeyBits: 384, Library: "crypto/sha512", API: "sha512.New384"})
	return sha512.New384()
}

// HookHMACNew replaces crypto/hmac.New in -toolexec builds.
func HookHMACNew(h func() hash.Hash, key []byte) hash.Hash {
	alg := "HMAC"
	bits := 0
	if h != nil {
		// Instantiate once inside Guard() so wrapped hash constructors aren't double-counted.
		var size int
		RunGuarded(func() {
			if inst := h(); inst != nil {
				size = inst.Size()
			}
		})
		switch size {
		case 16:
			alg = "HMAC-MD5"
			bits = 128
		case 20:
			alg = "HMAC-SHA1"
			bits = 160
		case 28:
			alg = "HMAC-SHA224"
			bits = 224
		case 32:
			alg = "HMAC-SHA256"
			bits = 256
		case 48:
			alg = "HMAC-SHA384"
			bits = 384
		case 64:
			alg = "HMAC-SHA512"
			bits = 512
		}
	}
	RecordCrypto(CryptoAsset{Algorithm: alg, Primitive: "mac", KeyBits: bits, Library: "crypto/hmac", API: "hmac.New"})
	var mac hash.Hash
	RunGuarded(func() {
		mac = hmac.New(h, key)
	})
	return mac
}

// HookAESNewCipher replaces crypto/aes.NewCipher in -toolexec builds.
func HookAESNewCipher(key []byte) (cipher.Block, error) {
	bits := len(key) * 8
	alg := "AES"
	if bits == 128 || bits == 192 || bits == 256 {
		alg = fmt.Sprintf("AES-%d", bits)
	}
	RecordCrypto(CryptoAsset{Algorithm: alg, Primitive: "block-cipher", KeyBits: bits, Library: "crypto/aes", API: "aes.NewCipher"})
	return aes.NewCipher(key)
}

// HookCipherNewGCM replaces crypto/cipher.NewGCM in -toolexec builds.
func HookCipherNewGCM(block cipher.Block) (cipher.AEAD, error) {
	RecordCrypto(CryptoAsset{Algorithm: "AES-GCM", Primitive: "ae", Mode: "gcm", Library: "crypto/cipher", API: "cipher.NewGCM"})
	return cipher.NewGCM(block)
}

// HookCipherNewCBCEncrypter replaces crypto/cipher.NewCBCEncrypter in -toolexec builds.
func HookCipherNewCBCEncrypter(b cipher.Block, iv []byte) cipher.BlockMode {
	RecordCrypto(CryptoAsset{Algorithm: "AES-CBC", Primitive: "block-cipher", Mode: "cbc", Library: "crypto/cipher", API: "cipher.NewCBCEncrypter"})
	return cipher.NewCBCEncrypter(b, iv)
}

// HookCipherNewCBCDecrypter replaces crypto/cipher.NewCBCDecrypter in -toolexec builds.
func HookCipherNewCBCDecrypter(b cipher.Block, iv []byte) cipher.BlockMode {
	RecordCrypto(CryptoAsset{Algorithm: "AES-CBC", Primitive: "block-cipher", Mode: "cbc", Library: "crypto/cipher", API: "cipher.NewCBCDecrypter"})
	return cipher.NewCBCDecrypter(b, iv)
}

// HookDESNewCipher replaces crypto/des.NewCipher in -toolexec builds.
func HookDESNewCipher(key []byte) (cipher.Block, error) {
	RecordCrypto(CryptoAsset{Algorithm: "DES", Primitive: "block-cipher", KeyBits: 56, Library: "crypto/des", API: "des.NewCipher"})
	return des.NewCipher(key)
}

// HookDESNewTripleDESCipher replaces crypto/des.NewTripleDESCipher in -toolexec builds.
func HookDESNewTripleDESCipher(key []byte) (cipher.Block, error) {
	RecordCrypto(CryptoAsset{Algorithm: "3DES", Primitive: "block-cipher", KeyBits: 168, Library: "crypto/des", API: "des.NewTripleDESCipher"})
	return des.NewTripleDESCipher(key)
}

// HookRC4NewCipher replaces crypto/rc4.NewCipher in -toolexec builds.
func HookRC4NewCipher(key []byte) (*rc4.Cipher, error) {
	RecordCrypto(CryptoAsset{Algorithm: "RC4", Primitive: "stream-cipher", KeyBits: len(key) * 8, Library: "crypto/rc4", API: "rc4.NewCipher"})
	return rc4.NewCipher(key)
}

// HookRSAGenerateKey replaces crypto/rsa.GenerateKey in -toolexec builds.
func HookRSAGenerateKey(random io.Reader, bits int) (*rsa.PrivateKey, error) {
	alg := "RSA"
	if bits > 0 {
		alg = fmt.Sprintf("RSA-%d", bits)
	}
	RecordCrypto(CryptoAsset{Algorithm: alg, Primitive: "pke", KeyBits: bits, Library: "crypto/rsa", API: "rsa.GenerateKey"})
	return rsa.GenerateKey(random, bits)
}

// HookECDSAGenerateKey replaces crypto/ecdsa.GenerateKey in -toolexec builds.
func HookECDSAGenerateKey(c elliptic.Curve, randReader io.Reader) (*ecdsa.PrivateKey, error) {
	alg := "ECDSA"
	bits := 0
	if c != nil && c.Params() != nil {
		bits = c.Params().BitSize
		if c.Params().Name != "" {
			alg = "ECDSA-" + c.Params().Name
		} else if bits > 0 {
			alg = fmt.Sprintf("ECDSA-%d", bits)
		}
	}
	RecordCrypto(CryptoAsset{Algorithm: alg, Primitive: "signature", KeyBits: bits, Library: "crypto/ecdsa", API: "ecdsa.GenerateKey"})
	return ecdsa.GenerateKey(c, randReader)
}

// HookEd25519GenerateKey replaces crypto/ed25519.GenerateKey in -toolexec builds.
func HookEd25519GenerateKey(randReader io.Reader) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	RecordCrypto(CryptoAsset{Algorithm: "Ed25519", Primitive: "signature", KeyBits: 256, Library: "crypto/ed25519", API: "ed25519.GenerateKey"})
	return ed25519.GenerateKey(randReader)
}

// HookTLSDial replaces crypto/tls.Dial in -toolexec builds and records the negotiated TLS protocol & cipher suite.
func HookTLSDial(network, addr string, config *tls.Config) (*tls.Conn, error) {
	conn, err := tls.Dial(network, addr, config)
	if err == nil && conn != nil {
		RecordTLSConnectionState(conn.ConnectionState(), addr)
	}
	return conn, err
}

// HookTLSDialWithDialer replaces crypto/tls.DialWithDialer in -toolexec builds.
func HookTLSDialWithDialer(dialer *net.Dialer, network, addr string, config *tls.Config) (*tls.Conn, error) {
	conn, err := tls.DialWithDialer(dialer, network, addr, config)
	if err == nil && conn != nil {
		RecordTLSConnectionState(conn.ConnectionState(), addr)
	}
	return conn, err
}
