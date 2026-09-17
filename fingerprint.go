package tlsfingerprint

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Fingerprint represents a TLS client fingerprint extracted from a ClientHello message.
// It contains the negotiated TLS version, cipher suites, extensions, and other parameters
// used to uniquely identify TLS clients.
type Fingerprint struct {
	// Version is the negotiated TLS version, potentially from the supported_versions extension.
	Version uint16
	// CipherSuites is the list of cipher suites advertised by the client.
	CipherSuites []uint16
	// Extensions is the list of TLS extensions present in the ClientHello.
	Extensions []uint16
	// SupportedGroups is the list of elliptic curves and DH groups supported by the client.
	SupportedGroups []uint16
	// SupportedPoints is the list of EC point formats supported by the client.
	SupportedPoints []uint8
	// RawVersion is the TLS version from the ClientHello header (will never be > TLS 1.2).
	RawVersion uint16
	// ALPNProtocols is the list of ALPN protocols advertised by the client.
	ALPNProtocols []string
	// SignatureAlgorithms is the list of signature algorithms supported by the client.
	SignatureAlgorithms []uint16
	// HasSNI indicates whether the SNI extension is present.
	HasSNI bool
}

// ParseClientHello parses a TLS ClientHello message and extracts fingerprint information.
// The data parameter should contain the complete TLS record including the record header.
// It returns a Fingerprint containing the client's TLS parameters, or an error if parsing fails.
func ParseClientHello(data []byte) (*Fingerprint, error) {
	if len(data) < 5 {
		return nil, fmt.Errorf("data too short for TLS record header")
	}

	if data[0] != 0x16 {
		return nil, fmt.Errorf("not a handshake record")
	}

	recordLen := int(data[3])<<8 | int(data[4])
	if len(data) < 5+recordLen {
		return nil, fmt.Errorf("incomplete TLS record")
	}

	payload := data[5 : 5+recordLen]

	if len(payload) < 1 || payload[0] != 0x01 {
		return nil, fmt.Errorf("not a ClientHello message")
	}

	if len(payload) < 4 {
		return nil, fmt.Errorf("ClientHello too short")
	}

	helloLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+helloLen {
		return nil, fmt.Errorf("incomplete ClientHello")
	}

	hello := payload[4 : 4+helloLen]

	fp := &Fingerprint{}
	err := parseClientHelloBody(hello, fp)
	if err != nil {
		return nil, err
	}

	return fp, nil
}

func parseClientHelloBody(data []byte, fp *Fingerprint) error {
	if len(data) < 2 {
		return fmt.Errorf("ClientHello body too short")
	}

	fp.RawVersion = uint16(data[0])<<8 | uint16(data[1])
	fp.Version = fp.RawVersion
	offset := 2

	if len(data) < offset+32 {
		return fmt.Errorf("ClientHello missing random")
	}
	offset += 32

	if len(data) < offset+1 {
		return fmt.Errorf("ClientHello missing session ID length")
	}
	sessionIDLen := int(data[offset])
	offset++

	if len(data) < offset+sessionIDLen {
		return fmt.Errorf("ClientHello session ID truncated")
	}
	offset += sessionIDLen

	if len(data) < offset+2 {
		return fmt.Errorf("ClientHello missing cipher suites length")
	}
	cipherSuitesLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2

	if len(data) < offset+cipherSuitesLen {
		return fmt.Errorf("ClientHello cipher suites truncated")
	}

	for i := 0; i+1 < cipherSuitesLen; i += 2 {
		cs := uint16(data[offset+i])<<8 | uint16(data[offset+i+1])
		fp.CipherSuites = append(fp.CipherSuites, cs)
	}
	offset += cipherSuitesLen

	if len(data) < offset+1 {
		return fmt.Errorf("ClientHello missing compression methods length")
	}
	compressionLen := int(data[offset])
	offset++

	if len(data) < offset+compressionLen {
		return fmt.Errorf("ClientHello compression methods truncated")
	}
	offset += compressionLen

	if len(data) < offset+2 {
		return nil
	}
	extensionsLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2

	if len(data) < offset+extensionsLen {
		return fmt.Errorf("ClientHello extensions truncated")
	}

	extensionsData := data[offset : offset+extensionsLen]
	return parseExtensions(extensionsData, fp)
}

func parseExtensions(data []byte, fp *Fingerprint) error {
	offset := 0
	for offset < len(data) {
		if len(data) < offset+4 {
			return fmt.Errorf("extension header truncated")
		}

		extType := uint16(data[offset])<<8 | uint16(data[offset+1])
		extLen := int(data[offset+2])<<8 | int(data[offset+3])
		offset += 4

		if len(data) < offset+extLen {
			return fmt.Errorf("extension data truncated")
		}

		fp.Extensions = append(fp.Extensions, extType)

		extData := data[offset : offset+extLen]

		switch extType {
		case 0x0000:
			fp.HasSNI = true
		case 0x000a:
			parseSupportedGroups(extData, fp)
		case 0x000b:
			parseSupportedPoints(extData, fp)
		case 0x000d:
			parseSignatureAlgorithms(extData, fp)
		case 0x0010:
			parseALPN(extData, fp)
		case 0x002b:
			parseSupportedVersions(extData, fp)
		}

		offset += extLen
	}

	return nil
}

func parseSupportedVersions(data []byte, fp *Fingerprint) {
	if len(data) < 1 {
		return
	}
	listLen := int(data[0])
	if len(data) < 1+listLen {
		return
	}

	for i := 1; i+1 < 1+listLen; i += 2 {
		version := uint16(data[i])<<8 | uint16(data[i+1])
		if !isGREASE16(version) && version > fp.Version {
			fp.Version = version
		}
	}
}

func parseSupportedGroups(data []byte, fp *Fingerprint) {
	if len(data) < 2 {
		return
	}
	listLen := int(data[0])<<8 | int(data[1])
	if len(data) < 2+listLen {
		return
	}

	for i := 2; i+1 < 2+listLen; i += 2 {
		group := uint16(data[i])<<8 | uint16(data[i+1])
		fp.SupportedGroups = append(fp.SupportedGroups, group)
	}
}

func parseSupportedPoints(data []byte, fp *Fingerprint) {
	if len(data) < 1 {
		return
	}
	listLen := int(data[0])
	if len(data) < 1+listLen {
		return
	}

	for i := 1; i < 1+listLen; i++ {
		fp.SupportedPoints = append(fp.SupportedPoints, data[i])
	}
}

func parseSignatureAlgorithms(data []byte, fp *Fingerprint) {
	if len(data) < 2 {
		return
	}
	listLen := int(data[0])<<8 | int(data[1])
	if len(data) < 2+listLen {
		return
	}

	for i := 2; i+1 < 2+listLen; i += 2 {
		sigAlg := uint16(data[i])<<8 | uint16(data[i+1])
		fp.SignatureAlgorithms = append(fp.SignatureAlgorithms, sigAlg)
	}
}

func parseALPN(data []byte, fp *Fingerprint) {
	if len(data) < 2 {
		return
	}
	listLen := int(data[0])<<8 | int(data[1])
	if len(data) < 2+listLen {
		return
	}

	offset := 2
	for offset < 2+listLen {
		if offset >= len(data) {
			return
		}
		protoLen := int(data[offset])
		offset++
		if len(data) < offset+protoLen {
			return
		}
		protocol := string(data[offset : offset+protoLen])
		fp.ALPNProtocols = append(fp.ALPNProtocols, protocol)
		offset += protoLen
	}
}

func isGREASE16(value uint16) bool {
	return (value&0x0f0f) == 0x0a0a && ((value>>8)&0x0f) == (value&0x0f)
}

// JA3String generates the JA3 fingerprint string for this TLS fingerprint.
// The JA3 string is a comma-separated list of TLS parameters in the format:
// SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats.
// GREASE values are filtered out per the JA3 specification.
func (f *Fingerprint) JA3String() string {
	var parts []string

	parts = append(parts, strconv.Itoa(int(f.RawVersion)))

	var ciphers []string
	for _, cs := range f.CipherSuites {
		if !isGREASE16(cs) {
			ciphers = append(ciphers, strconv.Itoa(int(cs)))
		}
	}
	parts = append(parts, strings.Join(ciphers, "-"))

	var extensions []string
	for _, ext := range f.Extensions {
		if !isGREASE16(ext) {
			extensions = append(extensions, strconv.Itoa(int(ext)))
		}
	}
	parts = append(parts, strings.Join(extensions, "-"))

	var groups []string
	for _, g := range f.SupportedGroups {
		if !isGREASE16(g) {
			groups = append(groups, strconv.Itoa(int(g)))
		}
	}
	parts = append(parts, strings.Join(groups, "-"))

	var points []string
	for _, p := range f.SupportedPoints {
		points = append(points, strconv.Itoa(int(p)))
	}
	parts = append(parts, strings.Join(points, "-"))

	return strings.Join(parts, ",")
}

// JA3Hash computes the MD5 hash of the JA3 fingerprint string.
// This produces a 32-character hexadecimal string that uniquely identifies
// the client's TLS configuration in a compact form.
func (f *Fingerprint) JA3Hash() string {
	ja3String := f.JA3String()
	hash := md5.Sum([]byte(ja3String))
	return hex.EncodeToString(hash[:])
}

// JA4String generates the JA4 fingerprint string for this TLS fingerprint.
// The JA4 string follows the format:
// [protocol][version][sni][cipher_count][extension_count][alpn]_[cipher_hash]_[extension_hash]
// For example: t13d1516h2_8daaf6152771_e5627efa2ab1
func (f *Fingerprint) JA4String() string {
	protocol := "t"

	version := ja4Version(f.Version)

	sni := "i"
	if f.HasSNI {
		sni = "d"
	}

	cipherCount := 0
	for _, cs := range f.CipherSuites {
		if !isGREASE16(cs) {
			cipherCount++
		}
	}
	if cipherCount > 99 {
		cipherCount = 99
	}

	extensionCount := 0
	for _, ext := range f.Extensions {
		if !isGREASE16(ext) {
			extensionCount++
		}
	}
	if extensionCount > 99 {
		extensionCount = 99
	}

	alpn := ja4ALPNChars(f.ALPNProtocols)

	cipherHash := ja4CipherHash(f.CipherSuites)
	extensionHash := ja4ExtensionHash(f.Extensions, f.SignatureAlgorithms)

	return fmt.Sprintf("%s%s%s%02d%02d%s_%s_%s",
		protocol, version, sni, cipherCount, extensionCount, alpn,
		cipherHash, extensionHash)
}

func ja4Version(version uint16) string {
	switch version {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	default:
		return "00"
	}
}

func ja4ALPNChars(alpnProtocols []string) string {
	if len(alpnProtocols) == 0 {
		return "00"
	}

	firstALPN := alpnProtocols[0]
	if len(firstALPN) == 0 {
		return "00"
	}

	var alphanumeric []rune
	for _, r := range firstALPN {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			alphanumeric = append(alphanumeric, r)
		}
	}

	if len(alphanumeric) == 0 {
		return "00"
	} else if len(alphanumeric) == 1 {
		return string(alphanumeric[0]) + string(alphanumeric[0])
	} else {
		return string(alphanumeric[0]) + string(alphanumeric[len(alphanumeric)-1])
	}
}

func ja4CipherHash(cipherSuites []uint16) string {
	var ciphers []string
	for _, cs := range cipherSuites {
		if !isGREASE16(cs) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", cs))
		}
	}

	if len(ciphers) == 0 {
		return "000000000000"
	}

	sort.Strings(ciphers)
	cipherString := strings.Join(ciphers, ",")
	hash := sha256.Sum256([]byte(cipherString))
	return hex.EncodeToString(hash[:])[:12]
}

func ja4ExtensionHash(extensions []uint16, signatureAlgorithms []uint16) string {
	var exts []string
	for _, ext := range extensions {
		if !isGREASE16(ext) && ext != 0x0000 && ext != 0x0010 {
			exts = append(exts, fmt.Sprintf("%04x", ext))
		}
	}

	if len(exts) == 0 && len(signatureAlgorithms) == 0 {
		return "000000000000"
	}

	sort.Strings(exts)
	extensionString := strings.Join(exts, ",")

	if len(signatureAlgorithms) > 0 {
		var sigAlgs []string
		for _, sa := range signatureAlgorithms {
			sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", sa))
		}
		extensionString += "_" + strings.Join(sigAlgs, ",")
	}

	hash := sha256.Sum256([]byte(extensionString))
	return hex.EncodeToString(hash[:])[:12]
}

type fingerprintJSON struct {
	Version             uint16          `json:"version"`
	VersionName         string          `json:"version_name"`
	RawVersion          uint16          `json:"raw_version"`
	RawVersionName      string          `json:"raw_version_name"`
	CipherSuites        []cipherJSON    `json:"cipher_suites"`
	Extensions          []extensionJSON `json:"extensions"`
	SupportedGroups     []groupJSON     `json:"supported_groups"`
	SupportedPoints     []uint8         `json:"supported_points"`
	ALPNProtocols       []string        `json:"alpn_protocols,omitempty"`
	SignatureAlgorithms []sigAlgJSON    `json:"signature_algorithms,omitempty"`
	HasSNI              bool            `json:"has_sni"`
	JA3                 ja3JSON         `json:"ja3"`
	JA4                 string          `json:"ja4"`
}

type cipherJSON struct {
	Value    uint16 `json:"value"`
	Name     string `json:"name"`
	IsGREASE bool   `json:"is_grease,omitempty"`
}

type extensionJSON struct {
	Value    uint16 `json:"value"`
	Name     string `json:"name"`
	IsGREASE bool   `json:"is_grease,omitempty"`
}

type groupJSON struct {
	Value    uint16 `json:"value"`
	Name     string `json:"name"`
	IsGREASE bool   `json:"is_grease,omitempty"`
}

type ja3JSON struct {
	String string `json:"string"`
	Hash   string `json:"hash"`
}

type sigAlgJSON struct {
	Value uint16 `json:"value"`
	Name  string `json:"name"`
}

// MarshalJSON implements json.Marshaler for Fingerprint.
// It produces a JSON representation with human-readable names for cipher suites,
// extensions, and supported groups, along with JA3 and JA4 fingerprints.
func (f *Fingerprint) MarshalJSON() ([]byte, error) {
	result := fingerprintJSON{
		Version:         f.Version,
		VersionName:     versionName(f.Version),
		RawVersion:      f.RawVersion,
		RawVersionName:  versionName(f.RawVersion),
		SupportedPoints: f.SupportedPoints,
		ALPNProtocols:   f.ALPNProtocols,
		HasSNI:          f.HasSNI,
		JA3: ja3JSON{
			String: f.JA3String(),
			Hash:   f.JA3Hash(),
		},
		JA4: f.JA4String(),
	}

	for _, cs := range f.CipherSuites {
		result.CipherSuites = append(result.CipherSuites, cipherJSON{
			Value:    cs,
			Name:     cipherSuiteName(cs),
			IsGREASE: isGREASE16(cs),
		})
	}

	for _, ext := range f.Extensions {
		result.Extensions = append(result.Extensions, extensionJSON{
			Value:    ext,
			Name:     extensionName(ext),
			IsGREASE: isGREASE16(ext),
		})
	}

	for _, g := range f.SupportedGroups {
		result.SupportedGroups = append(result.SupportedGroups, groupJSON{
			Value:    g,
			Name:     groupName(g),
			IsGREASE: isGREASE16(g),
		})
	}

	for _, sa := range f.SignatureAlgorithms {
		result.SignatureAlgorithms = append(result.SignatureAlgorithms, sigAlgJSON{
			Value: sa,
			Name:  signatureAlgorithmName(sa),
		})
	}

	return json.Marshal(result)
}

func versionName(version uint16) string {
	names := map[uint16]string{
		0x0300: "SSL 3.0",
		0x0301: "TLS 1.0",
		0x0302: "TLS 1.1",
		0x0303: "TLS 1.2",
		0x0304: "TLS 1.3",
	}
	if name, ok := names[version]; ok {
		return name
	}
	return "unknown"
}

func cipherSuiteName(cs uint16) string {
	names := map[uint16]string{
		0x0000: "TLS_NULL_WITH_NULL_NULL",
		0x0001: "TLS_RSA_WITH_NULL_MD5",
		0x0002: "TLS_RSA_WITH_NULL_SHA",
		0x0004: "TLS_RSA_WITH_RC4_128_MD5",
		0x0005: "TLS_RSA_WITH_RC4_128_SHA",
		0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
		0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
		0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
		0x003d: "TLS_RSA_WITH_AES_256_CBC_SHA256",
		0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
		0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
		0xc007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
		0xc009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		0xc00a: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
		0xc011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
		0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		0xc023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
		0xc024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
		0xc027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
		0xc028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
		0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0x1304: "TLS_AES_128_CCM_SHA256",
		0x1305: "TLS_AES_128_CCM_8_SHA256",
	}
	if name, ok := names[cs]; ok {
		return name
	}
	return "unknown"
}

func extensionName(ext uint16) string {
	names := map[uint16]string{
		0x0000: "server_name",
		0x0001: "max_fragment_length",
		0x0002: "client_certificate_url",
		0x0003: "trusted_ca_keys",
		0x0004: "truncated_hmac",
		0x0005: "status_request",
		0x0006: "user_mapping",
		0x0007: "client_authz",
		0x0008: "server_authz",
		0x0009: "cert_type",
		0x000a: "supported_groups",
		0x000b: "ec_point_formats",
		0x000c: "srp",
		0x000d: "signature_algorithms",
		0x000e: "use_srtp",
		0x000f: "heartbeat",
		0x0010: "application_layer_protocol_negotiation",
		0x0011: "status_request_v2",
		0x0012: "signed_certificate_timestamp",
		0x0013: "client_certificate_type",
		0x0014: "server_certificate_type",
		0x0015: "padding",
		0x0016: "encrypt_then_mac",
		0x0017: "extended_master_secret",
		0x0018: "token_binding",
		0x0019: "cached_info",
		0x001a: "tls_lts",
		0x001b: "compress_certificate",
		0x001c: "record_size_limit",
		0x001d: "pwd_protect",
		0x001e: "pwd_clear",
		0x001f: "password_salt",
		0x0020: "ticket_pinning",
		0x0021: "tls_cert_with_extern_psk",
		0x0022: "delegated_credentials",
		0x0023: "session_ticket",
		0x002b: "supported_versions",
		0x002c: "cookie",
		0x002d: "psk_key_exchange_modes",
		0x002e: "ticket_early_data_info",
		0x002f: "certificate_authorities",
		0x0030: "oid_filters",
		0x0031: "post_handshake_auth",
		0x0032: "signature_algorithms_cert",
		0x0033: "key_share",
		0x0034: "transparency_info",
		0x0035: "connection_id_deprecated",
		0x0036: "connection_id",
		0x0037: "external_id_hash",
		0x0038: "external_session_id",
		0x0039: "quic_transport_parameters",
		0x003a: "ticket_request",
		0x003b: "dnssec_chain",
		0xff01: "renegotiation_info",
	}

	if name, ok := names[ext]; ok {
		return name
	}
	return "unknown"
}

func groupName(group uint16) string {
	names := map[uint16]string{
		0x0017: "secp256r1",
		0x0018: "secp384r1",
		0x0019: "secp521r1",
		0x001d: "x25519",
		0x001e: "x448",
		0x0100: "ffdhe2048",
		0x0101: "ffdhe3072",
		0x0102: "ffdhe4096",
		0x0103: "ffdhe6144",
		0x0104: "ffdhe8192",
		0x11ec: "x25519kyber768draft00",
	}

	if name, ok := names[group]; ok {
		return name
	}
	return "unknown"
}

func signatureAlgorithmName(sigAlg uint16) string {
	names := map[uint16]string{
		0x0201: "rsa_pkcs1_sha1",
		0x0203: "ecdsa_sha1",
		0x0401: "rsa_pkcs1_sha256",
		0x0403: "ecdsa_secp256r1_sha256",
		0x0420: "rsa_pss_rsae_sha256",
		0x0501: "rsa_pkcs1_sha384",
		0x0503: "ecdsa_secp384r1_sha384",
		0x0520: "rsa_pss_rsae_sha384",
		0x0601: "rsa_pkcs1_sha512",
		0x0603: "ecdsa_secp521r1_sha512",
		0x0620: "rsa_pss_rsae_sha512",
		0x0804: "rsa_pss_pss_sha256",
		0x0805: "rsa_pss_pss_sha384",
		0x0806: "rsa_pss_pss_sha512",
		0x0807: "ed25519",
		0x0808: "ed448",
	}

	if name, ok := names[sigAlg]; ok {
		return name
	}
	return "unknown"
}
