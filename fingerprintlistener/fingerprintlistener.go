package fingerprintlistener

import (
	"net"

	"github.com/psanford/tlsfingerprint"
)

// Conn represents a network connection with an associated TLS fingerprint.
// It extends net.Conn with the ability to retrieve the client's TLS fingerprint.
type Conn interface {
	net.Conn
	// Fingerprint returns the TLS fingerprint extracted from this connection.
	Fingerprint() *tlsfingerprint.Fingerprint
}

type listener struct {
	innerListener net.Listener
}

func (l *listener) Accept() (net.Conn, error) {
	conn, err := l.innerListener.Accept()
	if err != nil {
		return nil, err
	}

	fp, wrappedConn, err := tlsfingerprint.FingerprintConn(conn)
	if err != nil {
		return nil, err
	}

	return &fpConn{
		Conn:        wrappedConn,
		fingerprint: fp,
	}, nil
}

func (l *listener) Close() error {
	return l.innerListener.Close()
}

func (l *listener) Addr() net.Addr {
	return l.innerListener.Addr()
}

type fpConn struct {
	net.Conn
	fingerprint *tlsfingerprint.Fingerprint
}

func (c *fpConn) Fingerprint() *tlsfingerprint.Fingerprint {
	return c.fingerprint
}

// NewListener wraps a net.Listener to automatically extract TLS fingerprints
// from accepted connections. Connections returned by Accept will implement the
// Conn interface, providing access to the TLS fingerprint via the Fingerprint method.
func NewListener(l net.Listener) net.Listener {
	return &listener{
		innerListener: l,
	}
}
