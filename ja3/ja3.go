package ja3

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

type JA3 struct {
	Hash   string
	String string
}

type ClientHelloInfo struct {
	Version         uint16
	CipherSuites    []uint16
	Extensions      []uint16
	SupportedGroups []uint16
	SupportedPoints []uint8
}

func ParseClientHello(data []byte) (JA3, error) {
	if len(data) < 5 {
		return JA3{}, fmt.Errorf("data too short for TLS record header")
	}

	if data[0] != 0x16 {
		return JA3{}, fmt.Errorf("not a handshake record")
	}

	recordLen := int(data[3])<<8 | int(data[4])
	if len(data) < 5+recordLen {
		return JA3{}, fmt.Errorf("incomplete TLS record")
	}

	payload := data[5 : 5+recordLen]

	if len(payload) < 1 || payload[0] != 0x01 {
		return JA3{}, fmt.Errorf("not a ClientHello message")
	}

	if len(payload) < 4 {
		return JA3{}, fmt.Errorf("ClientHello too short")
	}

	helloLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+helloLen {
		return JA3{}, fmt.Errorf("incomplete ClientHello")
	}

	hello := payload[4 : 4+helloLen]

	info, err := parseClientHelloBody(hello)
	if err != nil {
		return JA3{}, err
	}

	return buildJA3(info), nil
}

func parseClientHelloBody(data []byte) (ClientHelloInfo, error) {
	var info ClientHelloInfo

	if len(data) < 2 {
		return info, fmt.Errorf("ClientHello body too short")
	}

	info.Version = uint16(data[0])<<8 | uint16(data[1])
	offset := 2

	if len(data) < offset+32 {
		return info, fmt.Errorf("ClientHello missing random")
	}
	offset += 32

	if len(data) < offset+1 {
		return info, fmt.Errorf("ClientHello missing session ID length")
	}
	sessionIDLen := int(data[offset])
	offset++

	if len(data) < offset+sessionIDLen {
		return info, fmt.Errorf("ClientHello session ID truncated")
	}
	offset += sessionIDLen

	if len(data) < offset+2 {
		return info, fmt.Errorf("ClientHello missing cipher suites length")
	}
	cipherSuitesLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2

	if len(data) < offset+cipherSuitesLen {
		return info, fmt.Errorf("ClientHello cipher suites truncated")
	}

	for i := 0; i < cipherSuitesLen; i += 2 {
		cs := uint16(data[offset+i])<<8 | uint16(data[offset+i+1])
		info.CipherSuites = append(info.CipherSuites, cs)
	}
	offset += cipherSuitesLen

	if len(data) < offset+1 {
		return info, fmt.Errorf("ClientHello missing compression methods length")
	}
	compressionLen := int(data[offset])
	offset++

	if len(data) < offset+compressionLen {
		return info, fmt.Errorf("ClientHello compression methods truncated")
	}
	offset += compressionLen

	if len(data) < offset+2 {
		return info, nil
	}
	extensionsLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2

	if len(data) < offset+extensionsLen {
		return info, fmt.Errorf("ClientHello extensions truncated")
	}

	extensionsData := data[offset : offset+extensionsLen]
	err := parseExtensions(extensionsData, &info)
	if err != nil {
		return info, err
	}

	return info, nil
}

func parseExtensions(data []byte, info *ClientHelloInfo) error {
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

		info.Extensions = append(info.Extensions, extType)

		extData := data[offset : offset+extLen]

		switch extType {
		case 0x000a:
			parseSupportedGroups(extData, info)
		case 0x000b:
			parseSupportedPoints(extData, info)
		case 0x002b:
			parseSupportedVersions(extData, info)
		}

		offset += extLen
	}

	return nil
}

func parseSupportedVersions(data []byte, info *ClientHelloInfo) {
	if len(data) < 1 {
		return
	}
	listLen := int(data[0])
	if len(data) < 1+listLen {
		return
	}

	for i := 1; i < 1+listLen; i += 2 {
		version := uint16(data[i])<<8 | uint16(data[i+1])
		if version > info.Version {
			info.Version = version
		}
	}
}

func parseSupportedGroups(data []byte, info *ClientHelloInfo) {
	if len(data) < 2 {
		return
	}
	listLen := int(data[0])<<8 | int(data[1])
	if len(data) < 2+listLen {
		return
	}

	for i := 2; i < 2+listLen; i += 2 {
		group := uint16(data[i])<<8 | uint16(data[i+1])
		info.SupportedGroups = append(info.SupportedGroups, group)
	}
}

func parseSupportedPoints(data []byte, info *ClientHelloInfo) {
	if len(data) < 1 {
		return
	}
	listLen := int(data[0])
	if len(data) < 1+listLen {
		return
	}

	for i := 1; i < 1+listLen; i++ {
		info.SupportedPoints = append(info.SupportedPoints, data[i])
	}
}

func buildJA3(info ClientHelloInfo) JA3 {
	var parts []string

	parts = append(parts, strconv.Itoa(int(info.Version)))

	var ciphers []string
	for _, cs := range info.CipherSuites {
		if !isGREASE16(cs) {
			ciphers = append(ciphers, strconv.Itoa(int(cs)))
		}
	}
	parts = append(parts, strings.Join(ciphers, "-"))

	var extensions []string
	for _, ext := range info.Extensions {
		if !isGREASE16(ext) && ext != 0x0015 {
			extensions = append(extensions, strconv.Itoa(int(ext)))
		}
	}
	parts = append(parts, strings.Join(extensions, "-"))

	var groups []string
	for _, g := range info.SupportedGroups {
		if !isGREASE16(g) {
			groups = append(groups, strconv.Itoa(int(g)))
		}
	}
	parts = append(parts, strings.Join(groups, "-"))

	var points []string
	for _, p := range info.SupportedPoints {
		points = append(points, strconv.Itoa(int(p)))
	}
	parts = append(parts, strings.Join(points, "-"))

	ja3String := strings.Join(parts, ",")

	hash := md5.Sum([]byte(ja3String))
	ja3Hash := hex.EncodeToString(hash[:])

	return JA3{
		Hash:   ja3Hash,
		String: ja3String,
	}
}

func isGREASE16(value uint16) bool {
	return (value&0x0f0f) == 0x0a0a && ((value>>8)&0x0f) == (value&0x0f)
}
