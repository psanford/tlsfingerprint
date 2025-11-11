package httpfingerprint

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"github.com/psanford/tlsfingerprint"
	"github.com/psanford/tlsfingerprint/fingerprintlistener"
)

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

type Server struct {
	HTTPServer *http.Server

	nextConnContext func(ctx context.Context, c net.Conn) context.Context
}

func NewServer() *Server {
	return &Server{}
}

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
