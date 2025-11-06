package ja3

import (
	"bufio"
	"io"
	"net"
)

type Fingerprint struct {
	JA3             JA3
	ClientHelloData []byte
}

func FingerprintConn(conn net.Conn) (Fingerprint, net.Conn, error) {
	br := bufio.NewReader(conn)

	hdr, err := br.Peek(5)
	if err != nil {
		return Fingerprint{}, nil, err
	}

	if hdr[0] != 0x16 {
		return Fingerprint{}, nil, io.EOF
	}

	recordLen := int(hdr[3])<<8 | int(hdr[4])
	totalLen := 5 + recordLen

	clientHelloData, err := br.Peek(totalLen)
	if err != nil {
		return Fingerprint{}, nil, err
	}

	fp, err := ParseClientHello(clientHelloData)
	if err != nil {
		return Fingerprint{}, nil, err
	}

	wrappedConn := &replayConn{
		Conn:   conn,
		reader: br,
	}

	result := Fingerprint{
		JA3:             fp,
		ClientHelloData: append([]byte(nil), clientHelloData...),
	}

	return result, wrappedConn, nil
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}
