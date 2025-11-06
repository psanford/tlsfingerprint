package ja3

import (
	"bufio"
	"io"
	"net"
)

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

	fp, err := Parse(clientHelloData)
	if err != nil {
		return nil, nil, err
	}

	fp.ClientHelloData = append([]byte(nil), clientHelloData...)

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
