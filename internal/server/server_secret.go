package server

import (
	"crypto/ecdh"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/cbeuw/Cloak/internal/common"
	utls "github.com/refraction-networking/utls"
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
		pv, err := ecdh.X25519().NewPrivateKey(serverSecret.Secret)
		if err != nil {
			return nil, fmt.Errorf("creating key exchanger: %w", err)
		}

		return &X25519KeyExchanger{staticPv: pv}, nil
	default:
		return nil, fmt.Errorf("%w: %v", common.ErrUnknownKEMType, serverSecret.Type)
	}
}

// KeyExchanger contains methods that extract authFragments and derive the shared secret
// from handshake messages
type KeyExchanger interface {
	AuthFragmentFromClientHello(ch *ClientHello) (authFragments, error)
	AuthFragmentFromWSHidden(hidden []byte) (authFragments, error)
}

type X25519KeyExchanger struct {
	staticPv *ecdh.PrivateKey
}

// sharedSecretFromPubKey derives shared secret from the public key share material
func (x *X25519KeyExchanger) sharedSecretFromPubKey(pub []byte) ([32]byte, error) {
	ephPub, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return [32]byte{}, err
	}

	sharedSecret, err := x.staticPv.ECDH(ephPub)
	if err != nil {
		return [32]byte{}, err
	}
	return common.ToSharedSecret(sharedSecret), nil
}

// AuthFragmentFromClientHello extracts authFragments from a ClientHello handshake message
func (x *X25519KeyExchanger) AuthFragmentFromClientHello(ch *ClientHello) (authFragments, error) {
	var fragments authFragments
	copy(fragments.random[:], ch.random)

	keyShares, err := ch.parseKeyShare()
	if err != nil {
		return fragments, err
	}
	keyShare, ok := keyShares[utls.X25519]
	if !ok {
		return fragments, errors.New("x25519 does not exist")
	}
	if len(keyShare) != 32 {
		return fragments, fmt.Errorf("key share length should be 32, instead of %v", len(keyShare))
	}

	if len(ch.sessionId) != 32 {
		return fragments, fmt.Errorf("session id length should be 32, instead of %v", len(ch.sessionId))
	}

	copy(fragments.ciphertextWithTag[:32], ch.sessionId)
	copy(fragments.ciphertextWithTag[32:64], keyShare)

	sharedSecret, err := x.sharedSecretFromPubKey(ch.random)
	if err != nil {
		return fragments, err
	}

	fragments.sharedSecret = sharedSecret

	return fragments, nil
}

// AuthFragmentFromWSHidden extracts authFragments from the decoded WebSocket hidden header
func (x *X25519KeyExchanger) AuthFragmentFromWSHidden(hidden []byte) (authFragments, error) {
	var fragments authFragments

	if len(hidden) < 96 {
		return fragments, fmt.Errorf("%w: hidden is too short, length: %v", ErrBadGET, len(hidden))
	}

	copy(fragments.random[:], hidden[0:32])
	sharedSecret, err := x.sharedSecretFromPubKey(fragments.random[:])
	if err != nil {
		return fragments, fmt.Errorf("%w: failed to derive shared secret from public key", err)
	}

	fragments.sharedSecret = sharedSecret

	if len(hidden[32:]) != 64 {
		return fragments, fmt.Errorf("%w: %v", ErrCiphertextLength, len(hidden[32:]))
	}

	copy(fragments.ciphertextWithTag[:], hidden[32:])
	return fragments, nil
}
