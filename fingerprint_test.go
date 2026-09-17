package tlsfingerprint

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseGoClientHello(t *testing.T) {
	for _, tc := range clientCaptures {
		t.Run(tc.Name, func(t *testing.T) {

			fp, err := ParseClientHello(tc.RawClientHello)
			if err != nil {
				t.Fatalf("Failed to parse ClientHello: %v", err)
			}

			if fp.JA3Hash() != tc.JA3Hash {
				t.Errorf("JA3 hash mismatch:\n  got:  %s\n  want: %s", fp.JA3Hash(), tc.JA3Hash)
			}

			if fp.JA3String() != tc.JA3String {
				t.Errorf("JA3 string mismatch:\n  got:  %s\n  want: %s", fp.JA3String(), tc.JA3String)
			}

			if fp.JA4String() != tc.JA4String {
				t.Errorf("JA4 string mismatch:\n  got:  %s\n  want: %s", fp.JA4String(), tc.JA4String)
			}

		})
	}
}

func TestJA4Basic(t *testing.T) {
	fp := &Fingerprint{
		Version:             0x0304,
		CipherSuites:        []uint16{0x1301, 0x1302, 0x1303},
		Extensions:          []uint16{0x0000, 0x000a, 0x000b, 0x000d, 0x0010, 0x002b},
		SupportedGroups:     []uint16{0x001d, 0x0017},
		SignatureAlgorithms: []uint16{0x0403, 0x0804},
		ALPNProtocols:       []string{"h2", "http/1.1"},
		HasSNI:              true,
	}

	ja4 := fp.JA4String()

	if !strings.HasPrefix(ja4, "t13d") {
		t.Errorf("JA4 should start with 't13d', got %s", ja4)
	}

	if !strings.HasPrefix(ja4, "t13d0306h2_") {
		t.Errorf("JA4 prefix incorrect, got %s", ja4)
	}

	parts := strings.Split(ja4, "_")
	if len(parts) != 3 {
		t.Errorf("JA4 should have 3 underscore-separated parts, got %d", len(parts))
	}

	if len(parts[0]) != 10 {
		t.Errorf("JA4 first part should be 10 chars, got %d", len(parts[0]))
	}

	if len(parts[1]) != 12 {
		t.Errorf("JA4 cipher hash should be 12 chars, got %d", len(parts[1]))
	}

	if len(parts[2]) != 12 {
		t.Errorf("JA4 extension hash should be 12 chars, got %d", len(parts[2]))
	}
}

func TestJA4NoALPN(t *testing.T) {
	fp := &Fingerprint{
		Version:      0x0303,
		CipherSuites: []uint16{0xc02f, 0xc030},
		Extensions:   []uint16{0x000a, 0x000b},
		HasSNI:       false,
	}

	ja4 := fp.JA4String()

	if !strings.Contains(ja4, "00_") {
		t.Errorf("JA4 without ALPN should contain '00', got %s", ja4)
	}

	if !strings.HasPrefix(ja4, "t12i") {
		t.Errorf("JA4 should start with 't12i' (TLS 1.2, no SNI), got %s", ja4)
	}
}

var testCert = []byte(`-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw
DgYDVQQKEwdBY21lIENvMB4XDTE3MTAyMDE5NDMwNloXDTE4MTAyMDE5NDMwNlow
EjEQMA4GA1UEChMHQWNtZSBDbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD0d
7VNhbWvZLWPuj/RtHFjvtJBEwOkhbN/BnnE8rnZR8+sbwnc/KhCk3FhnpHZnQz7B
5aETbbIgmuvewdjvSBSjYzBhMA4GA1UdDwEB/wQEAwICpDATBgNVHSUEDDAKBggr
BgEFBQcDATAPBgNVHRMBAf8EBTADAQH/MCkGA1UdEQQiMCCCDmxvY2FsaG9zdDo1
NDUzgg4xMjcuMC4wLjE6NTQ1MzAKBggqhkjOPQQDAgNIADBFAiEA2zpJEPQyz6/l
Wf86aX6PepsntZv2GYlA5UpabfT2EZICICpJ5h/iI+i341gBmLiAFQOyTDT+/wQc
6MF9+Yw1Yy0t
-----END CERTIFICATE-----`)

var testKey = []byte(`-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49
AwEHoUQDQgAEPR3tU2Fta9ktY+6P9G0cWO+0kETA6SFs38GecTyudlHz6xvCdz8q
EKTcWGekdmdDPsHloRNtsiCa697B2O9IFA==
-----END EC PRIVATE KEY-----`)

func TestFingerprintIntegration(t *testing.T) {
	var capturedFingerprint Fingerprint

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cert, err := tls.X509KeyPair(testCert, testKey)
	if err != nil {
		t.Fatal(err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	serverDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}

		fp, wrappedConn, err := FingerprintConn(conn)
		if err != nil {
			conn.Close()
			serverDone <- err
			return
		}

		capturedFingerprint = *fp

		tlsConn := tls.Server(wrappedConn, tlsConfig)
		err = tlsConn.Handshake()
		if err != nil {
			tlsConn.Close()
			serverDone <- err
			return
		}

		buf := make([]byte, 1024)
		n, err := tlsConn.Read(buf)
		if err != nil {
			tlsConn.Close()
			serverDone <- err
			return
		}

		_, err = tlsConn.Write(buf[:n])
		tlsConn.Close()
		serverDone <- err
	}()

	time.Sleep(10 * time.Millisecond)

	clientConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	testMessage := []byte("hello world")
	_, err = clientConn.Write(testMessage)
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 1024)
	n, err := clientConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}

	if string(buf[:n]) != string(testMessage) {
		t.Errorf("echo mismatch: got %q, want %q", buf[:n], testMessage)
	}

	clientConn.Close()

	err = <-serverDone
	if err != nil {
		t.Fatalf("Server error: %v", err)
	}

	if capturedFingerprint.JA3Hash() == "" {
		t.Error("Failed to capture fingerprint")
	}

	if len(capturedFingerprint.JA3Hash()) != 32 {
		t.Errorf("JA3 hash should be 32 hex chars, got %d", len(capturedFingerprint.JA3String()))
	}

	parts := strings.Split(capturedFingerprint.JA3String(), ",")
	if len(parts) != 5 {
		t.Errorf("JA3 string should have 5 comma-separated parts, got %d", len(parts))
	}
}

// helloRecord wraps a ClientHello body in the handshake and record headers.
func helloRecord(hello []byte) []byte {
	rec := []byte{
		0x16, 0x03, 0x01,
		byte((len(hello) + 4) >> 8), byte(len(hello) + 4),
		0x01,
		byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello)),
	}
	return append(rec, hello...)
}

// helloHead is the fixed part of a ClientHello body: version, random and an
// empty session ID.
func helloHead() []byte {
	head := []byte{0x03, 0x03}
	head = append(head, make([]byte, 32)...)
	return append(head, 0x00)
}

// helloWithExtension builds a ClientHello carrying a single extension.
func helloWithExtension(extType uint16, body []byte) []byte {
	hello := helloHead()
	hello = append(hello, 0x00, 0x02, 0x13, 0x01) // cipher suites
	hello = append(hello, 0x01, 0x00)             // compression methods
	ext := []byte{byte(extType >> 8), byte(extType), byte(len(body) >> 8), byte(len(body))}
	ext = append(ext, body...)
	hello = append(hello, byte(len(ext)>>8), byte(len(ext)))
	return helloRecord(append(hello, ext...))
}

// helloTruncatedAfterCipherSuites builds a ClientHello that ends immediately
// after the cipher suites list.
func helloTruncatedAfterCipherSuites(suites []byte) []byte {
	hello := helloHead()
	hello = append(hello, byte(len(suites)>>8), byte(len(suites)))
	return helloRecord(append(hello, suites...))
}

// TestParseClientHelloOddListLength covers lists whose declared length is not a
// multiple of the element size. The pair loops used to read one byte past the
// bounds check and panic, which is reachable pre-handshake from any peer.
func TestParseClientHelloOddListLength(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"cipher suites", helloTruncatedAfterCipherSuites([]byte{0x13})},
		{"supported_versions", helloWithExtension(0x002b, []byte{0x01, 0x30})},
		{"supported_groups", helloWithExtension(0x000a, []byte{0x00, 0x03, 0x00, 0x1d, 0x00})},
		{"signature_algorithms", helloWithExtension(0x000d, []byte{0x00, 0x03, 0x04, 0x03, 0x08})},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A panic here fails the test; a parse error is acceptable.
			fp, err := ParseClientHello(tc.data)
			if err == nil && fp == nil {
				t.Error("ParseClientHello returned no fingerprint and no error")
			}
		})
	}
}
