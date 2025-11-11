package httpfingerprint

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHTTPFingerprint(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cert, err := tls.X509KeyPair(testCert, testKey)
	if err != nil {
		t.Fatal(err)
	}

	var capturedJA3Hash string
	var capturedJA3String string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp := FingerprintFromContext(r.Context())
		if fp == nil {
			http.Error(w, "no fingerprint", http.StatusInternalServerError)
			return
		}

		capturedJA3Hash = fp.JA3Hash()
		capturedJA3String = fp.JA3String()

		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	server := NewServer()
	server.HTTPServer = &http.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		},
	}

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Serve(ln)
	}()

	resp, err := dialRetryHTTPS("https://"+ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
	}, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	if string(body) != "ok" {
		t.Errorf("expected body 'ok', got %q", body)
	}

	if capturedJA3Hash == "" {
		t.Error("failed to capture JA3 hash")
	}

	if len(capturedJA3Hash) != 32 {
		t.Errorf("JA3 hash should be 32 hex chars, got %d: %s", len(capturedJA3Hash), capturedJA3Hash)
	}

	if capturedJA3String == "" {
		t.Error("failed to capture JA3 string")
	}

	parts := strings.Split(capturedJA3String, ",")
	if len(parts) != 5 {
		t.Errorf("JA3 string should have 5 comma-separated parts, got %d: %s", len(parts), capturedJA3String)
	}

	ln.Close()
}

func TestListenAndServeTLS(t *testing.T) {
	certFile := t.TempDir() + "/cert.pem"
	keyFile := t.TempDir() + "/key.pem"

	if err := os.WriteFile(certFile, testCert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, testKey, 0600); err != nil {
		t.Fatal(err)
	}

	var capturedJA3Hash string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp := FingerprintFromContext(r.Context())
		if fp != nil {
			capturedJA3Hash = fp.JA3Hash()
		}
		w.WriteHeader(http.StatusOK)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	go func() {
		ListenAndServeTLS(addr, certFile, keyFile, handler)
	}()

	resp, err := dialRetryHTTPS("https://"+addr, &tls.Config{
		InsecureSkipVerify: true,
	}, 10)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if capturedJA3Hash == "" {
		t.Error("failed to capture JA3 hash via ListenAndServeTLS")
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

func dialRetryHTTPS(url string, tlsConfig *tls.Config, maxAttempts int) (*http.Response, error) {
	var lastErr error
	backoff := 1 * time.Millisecond

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}

	for i := 0; i < maxAttempts; i++ {
		resp, err := client.Get(url)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		time.Sleep(backoff)
		backoff *= 2
		if backoff > 100*time.Millisecond {
			backoff = 100 * time.Millisecond
		}
	}

	return nil, lastErr
}
