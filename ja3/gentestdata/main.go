package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/psanford/tlsfingerprint/ja3"
)

var (
	outFile     = flag.String("out", "", "Output Go source file (default: stdout)")
	checkAPI    = flag.Bool("check", false, "Check against external API (tools.scrapfly.io)")
	client      = flag.String("client", "go", "Client to capture (go, self)")
	showDetails = flag.Bool("details", false, "Show detailed parsing information")
	pkgName     = flag.String("pkg", "ja3", "Package name for generated Go code")
	varName     = flag.String("var", "", "Variable name (default: clientTestData)")
)

func main() {
	flag.Parse()

	if *varName == "" {
		*varName = *client + "TestData"
	}

	switch *client {
	case "go":
		captureGoClient()
	case "self":
		captureSelfViaAPI()
	default:
		fmt.Fprintf(os.Stderr, "Unknown client: %s\n", *client)
		fmt.Fprintf(os.Stderr, "Supported clients: go, self\n")
		os.Exit(1)
	}
}

func captureGoClient() {
	var capturedClientHello []byte

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}))

	cert, err := tls.X509KeyPair(testCert, testKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create test certificate: %v\n", err)
		os.Exit(1)
	}

	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	server.Listener = &capturingListener{
		Listener: server.Listener,
		onAccept: func(conn net.Conn) net.Conn {
			return &capturingConn{
				Conn: conn,
				onFirstRead: func(data []byte) {
					capturedClientHello = append([]byte(nil), data...)
				},
			}
		},
	}

	server.StartTLS()
	defer server.Close()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(server.URL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect: %v\n", err)
		os.Exit(1)
	}
	resp.Body.Close()

	if len(capturedClientHello) == 0 {
		fmt.Fprintf(os.Stderr, "Failed to capture ClientHello\n")
		os.Exit(1)
	}

	saveAndAnalyze("go_http_client", capturedClientHello)
}

func captureSelfViaAPI() {
	if !*checkAPI {
		fmt.Fprintf(os.Stderr, "The 'self' client requires -check flag to capture via external API\n")
		os.Exit(1)
	}

	resp, err := http.Get("https://tools.scrapfly.io/api/tls")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to fetch from API: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	var result struct {
		JA3       string `json:"ja3"`
		JA3Digest string `json:"ja3_digest"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse API response: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("This client's JA3 from external API:\n")
	fmt.Printf("  String: %s\n", result.JA3)
	fmt.Printf("  Hash:   %s\n", result.JA3Digest)
}

func saveAndAnalyze(name string, data []byte) {
	fp, err := ja3.ParseClientHello(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse ClientHello: %v\n", err)
		os.Exit(1)
	}

	var out io.Writer = os.Stdout
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create output file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		out = f
	}

	generateGoCode(out, name, data, fp)

	if *outFile != "" {
		fmt.Fprintf(os.Stderr, "Generated %s\n", *outFile)
	}

	fmt.Fprintf(os.Stderr, "Captured %d bytes\n", len(data))
	fmt.Fprintf(os.Stderr, "JA3 Hash:   %s\n", fp.Hash)
	fmt.Fprintf(os.Stderr, "JA3 String: %s\n", fp.String)

	if *showDetails {
		debug, err := ja3.ParseClientHelloDebug(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to parse for debug: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "\n%s\n", debug.String())
	}

	if *checkAPI {
		fmt.Fprintf(os.Stderr, "\nChecking against external API...\n")
		resp, err := http.Get("https://tools.scrapfly.io/api/tls")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to check API: %v\n", err)
			return
		}
		defer resp.Body.Close()

		var result struct {
			JA3       string `json:"ja3"`
			JA3Digest string `json:"ja3_digest"`
		}

		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to parse API response: %v\n", err)
			return
		}

		fmt.Fprintf(os.Stderr, "External API result:\n")
		fmt.Fprintf(os.Stderr, "  String: %s\n", result.JA3)
		fmt.Fprintf(os.Stderr, "  Hash:   %s\n", result.JA3Digest)

		if fp.Hash == result.JA3Digest {
			fmt.Fprintf(os.Stderr, "✓ Hashes match!\n")
		} else {
			fmt.Fprintf(os.Stderr, "✗ Hash mismatch\n")
			fmt.Fprintf(os.Stderr, "  Our hash:    %s\n", fp.Hash)
			fmt.Fprintf(os.Stderr, "  API hash:    %s\n", result.JA3Digest)
		}

		if fp.String == result.JA3 {
			fmt.Fprintf(os.Stderr, "✓ Strings match!\n")
		} else {
			fmt.Fprintf(os.Stderr, "✗ String mismatch\n")
			fmt.Fprintf(os.Stderr, "  Our string:  %s\n", fp.String)
			fmt.Fprintf(os.Stderr, "  API string:  %s\n", result.JA3)
		}
	}
}

func generateGoCode(w io.Writer, name string, data []byte, fp ja3.JA3) {
	fmt.Fprintf(w, "package %s\n\n", *pkgName)
	fmt.Fprintf(w, "// Generated by capture tool\n")
	fmt.Fprintf(w, "// Client: %s\n", name)
	fmt.Fprintf(w, "// JA3: %s\n\n", fp.Hash)

	fmt.Fprintf(w, "type ClientHelloTestData struct {\n")
	fmt.Fprintf(w, "\tName           string\n")
	fmt.Fprintf(w, "\tRawClientHello []byte\n")
	fmt.Fprintf(w, "\tJA3Hash        string\n")
	fmt.Fprintf(w, "\tJA3String      string\n")
	fmt.Fprintf(w, "}\n\n")

	fmt.Fprintf(w, "var %s = ClientHelloTestData{\n", *varName)
	fmt.Fprintf(w, "\tName: %q,\n", name)
	fmt.Fprintf(w, "\tJA3Hash: %q,\n", fp.Hash)
	fmt.Fprintf(w, "\tJA3String: %q,\n", fp.String)
	fmt.Fprintf(w, "\tRawClientHello: []byte{\n")

	for i := 0; i < len(data); i += 16 {
		fmt.Fprintf(w, "\t\t")
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		for j := i; j < end; j++ {
			fmt.Fprintf(w, "0x%02x, ", data[j])
		}
		fmt.Fprintf(w, "\n")
	}

	fmt.Fprintf(w, "\t},\n")
	fmt.Fprintf(w, "}\n")
}

type capturingListener struct {
	net.Listener
	onAccept func(net.Conn) net.Conn
}

func (l *capturingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.onAccept != nil {
		return l.onAccept(conn), nil
	}
	return conn, nil
}

type capturingConn struct {
	net.Conn
	onFirstRead func([]byte)
	captured    bool
	reader      io.Reader
}

func (c *capturingConn) Read(b []byte) (int, error) {
	if !c.captured {
		br := bufio.NewReader(c.Conn)

		hdr, err := br.Peek(5)
		if err != nil {
			return 0, err
		}

		recordLen := int(hdr[3])<<8 | int(hdr[4])
		totalLen := 5 + recordLen

		data, err := br.Peek(totalLen)
		if err != nil {
			return 0, err
		}

		if c.onFirstRead != nil {
			c.onFirstRead(data)
		}
		c.captured = true
		c.reader = br
	}

	return c.reader.Read(b)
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
