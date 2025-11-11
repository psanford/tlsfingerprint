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

			parts := strings.Split(fp.JA3String(), ",")
			if len(parts) != 5 {
				t.Errorf("JA3 string should have 5 comma-separated parts, got %d", len(parts))
			}
		})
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
