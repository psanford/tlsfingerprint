package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/psanford/tlsfingerprint/httpfingerprint"
)

var (
	addr     = flag.String("addr", ":8443", "Address to listen on")
	certFile = flag.String("cert", "", "TLS certificate file (empty to generate an ephemeral key/cert)")
	keyFile  = flag.String("key", "", "TLS key file (empty to generate an ephemeral key/cert)")
)

func main() {
	flag.Parse()

	var cert tls.Certificate
	var err error

	if *certFile == "" || *keyFile == "" {
		log.Printf("Generating ephemeral ECDSA certificate")
		cert, err = generateECDSACertificate()
		if err != nil {
			log.Fatalf("Failed to generate certificate: %v", err)
		}
	} else {
		cert, err = tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			log.Fatalf("Failed to load certificate: %v", err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", indexHandler)

	s := httpfingerprint.NewServer()
	s.HTTPServer = &http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		},
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	log.Printf("JA3 fingerprinting server listening on %s", *addr)
	err = s.Serve(ln)
	if err != nil {
		log.Fatal("serve error:", err)
	}
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	fp := httpfingerprint.FingerprintFromContext(r.Context())
	if fp == nil {
		log.Println("No fingerprint on request context, something went wrong!")
		http.Error(w, "no fingerprint", http.StatusInternalServerError)
		return
	}

	log.Printf("JA3: %s (%s)", fp.JA3Hash(), fp.JA3String())
	log.Printf("JA4: %s", fp.JA4String())
	jsonfp, err := json.MarshalIndent(fp, "", "  ")
	if err != nil {
		log.Fatalf("failed to marshal fingerprint to json: %s", err)
	}
	fmt.Fprintf(w, "%s\n", jsonfp)
}

func generateECDSACertificate() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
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
