package tlsfingerprint_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"time"

	"github.com/psanford/tlsfingerprint"
)

func Example() {
	cert, err := generateCertificate()
	if err != nil {
		log.Fatal(err)
	}

	ln, err := net.Listen("tcp", ":8443")
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handleConnection(conn, cert)
	}
}

func handleConnection(conn net.Conn, cert tls.Certificate) {
	defer conn.Close()

	fp, wrappedConn, err := tlsfingerprint.FingerprintConn(conn)
	if err != nil {
		log.Printf("Fingerprint error: %v", err)
		return
	}

	fmt.Printf("JA3 Hash: %s\n", fp.JA3Hash())
	fmt.Printf("JA3 String: %s\n", fp.JA3String())
	fmt.Printf("JA4: %s\n", fp.JA4String())
	fmt.Printf("TLS Version: 0x%04x\n", fp.Version)
	fmt.Printf("Cipher Suites: %d\n", len(fp.CipherSuites))
	fmt.Printf("Extensions: %d\n", len(fp.Extensions))

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}
	tlsConn := tls.Server(wrappedConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("TLS handshake error: %v", err)
		return
	}
}

func generateCertificate() (tls.Certificate, error) {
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
			Organization: []string{"Example"},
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
