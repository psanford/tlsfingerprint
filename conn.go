package tlsfingerprint

import (
	"bufio"
	"io"
	"net"
)

// FingerprintConn reads and parses the TLS ClientHello from a connection without consuming it.
// It returns the extracted Fingerprint, a wrapped connection that replays the buffered data,
// and any error encountered. The returned connection can be used for the TLS handshake as if
// nothing was read from it.
func FingerprintConn(conn net.Conn) (*Fingerprint, net.Conn, error) {
	br := bufio.NewReader(conn)

	hdr, err := br.Peek(5)
	if err != nil {
		return nil, nil, err
	}

	if hdr[0] != 0x16 {
		return nil, nil, io.EOF
	}

	recordLen := int(hdr[3])<<8 | int(hdr[4])
	totalLen := 5 + recordLen

	clientHelloData, err := br.Peek(totalLen)
	if err != nil {
		return nil, nil, err
	}

	fp, err := ParseClientHello(clientHelloData)
	if err != nil {
		return nil, nil, err
	}

	wrappedConn := &replayConn{
		Conn:   conn,
		reader: br,
	}

	return fp, wrappedConn, nil
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}
