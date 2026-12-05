package server

import (
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/cbeuw/Cloak/internal/common"
	"github.com/cbeuw/Cloak/internal/ecdh"
)

var (
	errInvalidSecretLength = errors.New("invalid server secret length")
)

// ServerSecret contains the key exchange algorithm along with the static secret,
// from which the static private key for the algorithm can be derived
type ServerSecret struct {
	Type   common.KEMScheme `json:"type"`
	Secret []byte           `json:"secret"`
}

// ServerSecretFromConfig parses the bytes in config to the [ServerSecret] struct
// It can parse both the legacy raw X25519 format and the new discriminated format
func ServerSecretFromConfig(b []byte) (*ServerSecret, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: secret is empty", errInvalidSecretLength)
	}

	var keyStruct ServerSecret
	err := json.Unmarshal(b, &keyStruct)
	if err != nil {
		if len(b) == 32 {
			// Treat this as legacy X25519 key
			return &ServerSecret{
				Type:   common.X25519,
				Secret: b,
			}, nil
		} else {
			return nil, fmt.Errorf("%w: x25519 private key must be 32 bytes, got %v", errInvalidSecretLength, len(b))
		}
	}

	err = keyStruct.Type.Validate()
	if err != nil {
		return nil, err
	}

	return &keyStruct, nil
}

// ToKeyExchanger creates a [KeyExchanger] from the server secret
func (serverSecret *ServerSecret) ToKeyExchanger() (KeyExchanger, error) {
	switch serverSecret.Type {
	case common.X25519:
		pv, err := ecdh.UnmarshalPriv(serverSecret.Secret)
		if err != nil {
			return nil, fmt.Errorf("creating key exchanger: %w", err)
		}

		return &X25519KeyExchanger{staticPv: pv}, nil
	default:
		return nil, fmt.Errorf("%w: %v", common.ErrUnknownKEMType, serverSecret.Type)
	}
}

// KeyExchanger contains methods that allows the shared secret to be derived
type KeyExchanger interface {
	SharedSecretFromClientHello(ch *ClientHello) ([32]byte, error)
	SharedSecretFromPubKey(pub []byte) ([32]byte, error)
}

type X25519KeyExchanger struct {
	staticPv ecdh.X25519PrivateKey
}

// SharedSecretFromClientHello derives shared secret from a ClientHello handshake message
func (x *X25519KeyExchanger) SharedSecretFromClientHello(ch *ClientHello) ([32]byte, error) {
	return x.SharedSecretFromPubKey(ch.random)
}

// SharedSecretFromPubKey derives shared secret from the public key share material
func (x *X25519KeyExchanger) SharedSecretFromPubKey(pub []byte) ([32]byte, error) {
	ephPub, err := ecdh.UnmarshalPub(pub)
	if err != nil {
		return [32]byte{}, err
	}

	var sharedSecret []byte
	sharedSecret, err = ecdh.GenerateSharedSecret(x.staticPv, ephPub)
	if err != nil {
		return [32]byte{}, err
	}
	return common.ToSharedSecret(sharedSecret), nil
}
