package fingerprintlistener

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

var _ net.Listener = (*listener)(nil)
var _ net.Conn = (*fpConn)(nil)
var _ Conn = (*fpConn)(nil)

func TestFingerprintListener(t *testing.T) {
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseLn.Close()

	fpLn := NewListener(baseLn)

	if fpLn.Addr().String() != baseLn.Addr().String() {
		t.Errorf("Listener Addr() mismatch: got %s, want %s", fpLn.Addr().String(), baseLn.Addr().String())
	}

	cert, err := tls.X509KeyPair(testCert, testKey)
	if err != nil {
		t.Fatal(err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	type serverResult struct {
		ja3Hash   string
		ja3String string
		err       error
	}

	serverDone := make(chan serverResult, 1)
	go func() {
		conn, err := fpLn.Accept()
		if err != nil {
			serverDone <- serverResult{err: err}
			return
		}
		defer conn.Close()

		fpConn, ok := conn.(Conn)
		if !ok {
			serverDone <- serverResult{err: err}
			return
		}

		fp := fpConn.Fingerprint()
		if fp == nil {
			serverDone <- serverResult{err: err}
			return
		}

		result := serverResult{
			ja3Hash:   fp.JA3Hash(),
			ja3String: fp.JA3String(),
		}

		tlsConn := tls.Server(conn, tlsConfig)
		err = tlsConn.Handshake()
		if err != nil {
			result.err = err
			serverDone <- result
			return
		}

		buf := make([]byte, 1024)
		n, err := tlsConn.Read(buf)
		if err != nil {
			result.err = err
			serverDone <- result
			return
		}

		_, err = tlsConn.Write(buf[:n])
		result.err = err
		serverDone <- result
	}()

	clientConn, err := dialRetryTLS("tcp", fpLn.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
	}, 10)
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

	result := <-serverDone
	if result.err != nil {
		t.Fatalf("Server error: %v", result.err)
	}

	if result.ja3Hash == "" {
		t.Error("Failed to capture fingerprint hash")
	}

	if len(result.ja3Hash) != 32 {
		t.Errorf("JA3 hash should be 32 hex chars, got %d: %s", len(result.ja3Hash), result.ja3Hash)
	}

	if result.ja3String == "" {
		t.Error("Failed to capture fingerprint string")
	}

	parts := strings.Split(result.ja3String, ",")
	if len(parts) != 5 {
		t.Errorf("JA3 string should have 5 comma-separated parts, got %d: %s", len(parts), result.ja3String)
	}
}

func TestListenerClose(t *testing.T) {
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	fpLn := NewListener(baseLn)

	err = fpLn.Close()
	if err != nil {
		t.Errorf("Close() returned error: %v", err)
	}

	_, err = fpLn.Accept()
	if err == nil {
		t.Error("Accept() should fail after Close()")
	}
}

func TestFingerprintConnInterface(t *testing.T) {
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseLn.Close()

	fpLn := NewListener(baseLn)

	cert, err := tls.X509KeyPair(testCert, testKey)
	if err != nil {
		t.Fatal(err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	type serverResult struct {
		conn net.Conn
		err  error
	}

	acceptDone := make(chan serverResult, 1)
	go func() {
		conn, err := fpLn.Accept()
		if err != nil {
			acceptDone <- serverResult{err: err}
			return
		}

		tlsConn := tls.Server(conn, tlsConfig)
		err = tlsConn.Handshake()
		if err != nil {
			conn.Close()
			acceptDone <- serverResult{err: err}
			return
		}

		acceptDone <- serverResult{conn: conn}
	}()

	clientConn, err := dialRetryTLS("tcp", fpLn.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
	}, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	result := <-acceptDone
	if result.err != nil {
		t.Fatalf("Server error: %v", result.err)
	}
	if result.conn == nil {
		t.Fatal("Accept returned nil connection")
	}
	defer result.conn.Close()

	fpConn, ok := result.conn.(Conn)
	if !ok {
		t.Fatal("Connection does not implement FingerprintConn interface")
	}

	fp := fpConn.Fingerprint()
	if fp == nil {
		t.Error("Fingerprint() returned nil")
	}
}

func dialRetry(network, address string, maxAttempts int) (net.Conn, error) {
	var lastErr error
	backoff := 1 * time.Millisecond

	for i := 0; i < maxAttempts; i++ {
		conn, err := net.Dial(network, address)
		if err == nil {
			return conn, nil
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

func dialRetryTLS(network, address string, config *tls.Config, maxAttempts int) (*tls.Conn, error) {
	var lastErr error
	backoff := 1 * time.Millisecond

	for i := 0; i < maxAttempts; i++ {
		conn, err := tls.Dial(network, address, config)
		if err == nil {
			return conn, nil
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
