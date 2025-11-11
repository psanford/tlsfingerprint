package httpfingerprint

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"github.com/psanford/tlsfingerprint"
	"github.com/psanford/tlsfingerprint/fingerprintlistener"
)

// ListenAndServeTLS creates an HTTPS server with automatic TLS fingerprinting.
// It listens on the TCP network address addr and uses the certificate and private key
// from certFile and keyFile. The handler is called for incoming HTTP requests, and the
// TLS fingerprint can be retrieved from the request context using FingerprintFromContext.
func ListenAndServeTLS(addr, certFile, keyFile string, handler http.Handler) error {
	if addr == "" {
		addr = ":https"
	}

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}

	s := NewServer()
	s.HTTPServer = &http.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		},
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	return s.Serve(ln)
}

// Server wraps an http.Server to provide automatic TLS fingerprinting.
// The TLS fingerprint is extracted from each connection and added to the
// request context, where it can be retrieved using FingerprintFromContext.
type Server struct {
	// HTTPServer is the underlying HTTP server. Configure this before calling Serve.
	HTTPServer *http.Server

	nextConnContext func(ctx context.Context, c net.Conn) context.Context
}

// NewServer creates a new Server with default settings.
// Configure the HTTPServer field before calling Serve.
func NewServer() *Server {
	return &Server{}
}

// Serve accepts incoming connections on the listener and serves HTTP requests.
// Each connection's TLS fingerprint is extracted and made available through
// the request context. If HTTPServer.TLSConfig is set, connections are handled
// as TLS; otherwise, they are handled as plain HTTP.
func (s *Server) Serve(l net.Listener) error {
	if s.HTTPServer == nil {
		s.HTTPServer = &http.Server{}
	}

	if s.HTTPServer.ConnContext != nil {
		s.nextConnContext = s.HTTPServer.ConnContext
	}
	s.HTTPServer.ConnContext = s.connContext

	fpln := fingerprintlistener.NewListener(l)

	if s.HTTPServer.TLSConfig != nil {
		return s.HTTPServer.ServeTLS(fpln, "", "")
	}

	return s.HTTPServer.Serve(fpln)
}

func (s *Server) connContext(ctx context.Context, c net.Conn) context.Context {
	var fp *tlsfingerprint.Fingerprint

	if tlsConn, ok := c.(*tls.Conn); ok {
		c = tlsConn.NetConn()
	}

	if fpConn, ok := c.(fingerprintlistener.Conn); ok {
		fp = fpConn.Fingerprint()
	}

	childCtx := withFpContext(ctx, fp)

	if s.nextConnContext != nil {
		return s.nextConnContext(childCtx, c)
	}

	return childCtx
}
