package server

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/cbeuw/Cloak/internal/ecdh"
)

type Responder = func(originalConn net.Conn, sessionKey [32]byte, randSource io.Reader) (preparedConn net.Conn, err error)
type Transport interface {
	processFirstPacket(reqPacket []byte, keyExchanger KeyExchanger) (authFragments, Responder, error)
}

var ErrInvalidPubKey = errors.New("public key is invalid")
var ErrCiphertextLength = errors.New("ciphertext has the wrong length")

func toSharedSecret(b []byte) [32]byte {
	if len(b) != 32 {
		panic(fmt.Sprintf("shared secret length must be 32, got %v", len(b)))
	}
	var sharedSecret [32]byte
	copy(sharedSecret[:], b)
	return sharedSecret
}

// KeyExchanger contains methods that allows the shared secret to be derived
type KeyExchanger interface {
	SharedSecretFromClientHello(ch *ClientHello) ([32]byte, error)
	SharedSecretFromPubKey(pub []byte) ([32]byte, error)
}

type X25519KeyExchanger struct {
	staticPv [32]byte
}

// SharedSecretFromClientHello derives shared secret from a ClientHello handshake message
func (x *X25519KeyExchanger) SharedSecretFromClientHello(ch *ClientHello) ([32]byte, error) {
	return x.SharedSecretFromPubKey(ch.random)
}

// SharedSecretFromPubKey derives shared secret from the public key share material
func (x *X25519KeyExchanger) SharedSecretFromPubKey(pub []byte) ([32]byte, error) {
	ephPub, ok := ecdh.Unmarshal(pub)
	if !ok {
		return [32]byte{}, ErrInvalidPubKey
	}

	var sharedSecret []byte
	sharedSecret, err := ecdh.GenerateSharedSecret(&x.staticPv, ephPub)
	if err != nil {
		return [32]byte{}, err
	}
	return toSharedSecret(sharedSecret), nil
}
