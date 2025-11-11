package fingerprintlistener

import (
	"net"

	"github.com/psanford/tlsfingerprint"
)

type Conn interface {
	net.Conn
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

func NewListener(l net.Listener) net.Listener {
	return &listener{
		innerListener: l,
	}
}
