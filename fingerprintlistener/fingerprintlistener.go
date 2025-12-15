package fingerprintlistener

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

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
	for {
		conn, err := l.innerListener.Accept()
		if err != nil {
			return nil, err
		}

		fp, wrappedConn, err := tlsfingerprint.FingerprintConn(conn)
		if err != nil {
			if errors.Is(err, io.EOF) {
				// Not a TLS ClientHello, send a response back to client
				// to upgrade their connection
				err = writeUseHTTPSResponse(conn)
				if err != nil {
					return nil, fmt.Errorf("failed to write http response: %w", err)
				}
				_ = conn.Close() //nolint:errcheck

				continue
			}
			return nil, err
		}

		return &fpConn{
			Conn:        wrappedConn,
			fingerprint: fp,
		}, nil
	}
}

func writeUseHTTPSResponse(conn net.Conn) error {
	body := fmt.Sprintf("This endpoint requires HTTPS. Please use https://%s/ instead.\n", conn.LocalAddr().String())

	resp := fmt.Sprintf(
		"HTTP/1.1 400 Bad Request\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"Connection: close\r\n"+
			"Content-Length: %d\r\n"+
			"\r\n%s",
		len(body), body,
	)

	err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return err
	}

	_, err = io.WriteString(conn, resp)
	return err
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
