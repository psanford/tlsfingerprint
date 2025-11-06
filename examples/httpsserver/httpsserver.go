package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/psanford/tlsfingerprint/ja3"
)

var (
	addr       = flag.String("addr", ":8443", "Address to listen on")
	certFile   = flag.String("cert", "", "TLS certificate file (empty to generate an ephemeral key/cert)")
	keyFile    = flag.String("key", "", "TLS key file (empty to generate an ephemeral key/cert)")
	verbose    = flag.Bool("verbose", false, "Show detailed ClientHello debug information")
	captureDir = flag.String("capture", "", "Directory to save captured ClientHello messages")
)

func main() {
	flag.Parse()

	var cert tls.Certificate
	var err error

	if *certFile == "" || *keyFile == "" {
		log.Printf("Generating ephemeral ed25519 certificate")
		cert, err = generateED25519Certificate()
		if err != nil {
			log.Fatalf("Failed to generate certificate: %v", err)
		}
	} else {
		cert, err = tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			log.Fatalf("Failed to load certificate: %v", err)
		}
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	defer ln.Close()

	log.Printf("JA3 fingerprinting server listening on %s", *addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		go handleConnection(conn, tlsConfig)
	}
}

func handleConnection(conn net.Conn, tlsConfig *tls.Config) {
	fp, wrappedConn, err := ja3.FingerprintConn(conn)
	defer conn.Close()
	if err != nil {
		log.Printf("Fingerprint error from %s: %v", conn.RemoteAddr(), err)
		return
	}

	ja3Hash := fp.JA3Hash()
	ja3String := fp.JA3String()

	log.Printf("Client %s - JA3: %s, %s", conn.RemoteAddr(), ja3Hash, ja3String)

	if *verbose {
		j, _ := json.MarshalIndent(fp, "", "  ")
		log.Printf("JA3 Info: %s", j)
	}

	if *captureDir != "" {
		filename := fmt.Sprintf("%s/%s-%s.bin", *captureDir, conn.RemoteAddr().String(), ja3Hash)
		err = os.WriteFile(filename, fp.ClientHelloData, 0644)
		if err != nil {
			log.Printf("Failed to save ClientHello: %v", err)
		} else {
			log.Printf("Saved ClientHello to %s", filename)
		}
	}

	tlsConn := tls.Server(wrappedConn, tlsConfig)
	err = tlsConn.Handshake()
	if err != nil {
		log.Printf("TLS handshake error from %s: %v", conn.RemoteAddr(), err)
		return
	}
	defer tlsConn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		response := fmt.Sprintf("Your JA3 fingerprint: %s\nJA3 string: %s\n", ja3Hash, ja3String)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, response)
	})

	server := &http.Server{
		Handler: mux,
	}

	serveDone := make(chan struct{})
	go func() {
		server.Serve(&singleConnListener{conn: tlsConn})
		close(serveDone)
	}()

	<-serveDone
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server.Shutdown(ctx)
}

type singleConnListener struct {
	conn net.Conn
	done bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.done {
		return nil, io.EOF
	}
	l.done = true
	return l.conn, nil
}

func (l *singleConnListener) Close() error {
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

func generateED25519Certificate() (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Ephemeral"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})

	return tls.X509KeyPair(certPEM, keyPEM)
}
