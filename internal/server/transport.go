package server

import (
	"errors"
	"io"
	"net"
)

type Responder = func(originalConn net.Conn, sessionKey [32]byte, randSource io.Reader) (preparedConn net.Conn, err error)
type Transport interface {
	processFirstPacket(reqPacket []byte, keyExchanger KeyExchanger) (authFragments, Responder, error)
}

var ErrCiphertextLength = errors.New("ciphertext has the wrong length")
