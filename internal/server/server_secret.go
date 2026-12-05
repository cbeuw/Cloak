package server

import (
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/cbeuw/Cloak/internal/ecdh"
)

type ServerKeyType string

const (
	X25519 ServerKeyType = "x25519"
)

func (keyType ServerKeyType) Validate() error {
	switch keyType {
	case X25519:
		return nil
	default:
		return errUnknownKeyType
	}
}

var (
	errUnknownKeyType      = errors.New("unknown private key type")
	errInvalidSecretLength = errors.New("invalid server secret length")
)

// ServerSecret contains the key exchange algorithm along with the secret,
// from which the private key for the algorithm can be derived
type ServerSecret struct {
	Type   ServerKeyType `json:"type"`
	Secret []byte        `json:"secret"`
}

// ServerSecretFromConfig parses the bytes in config to the [ServerSecret] struct
// It can parse both the legacy raw X25519 format and the new discriminated format
func ServerSecretFromConfig(b []byte) (*ServerSecret, error) {
	var keyStruct ServerSecret
	err := json.Unmarshal(b, &keyStruct)
	if err != nil {
		if len(b) == 32 {
			// Treat this as legacy X25519 key
			return &ServerSecret{
				Type:   X25519,
				Secret: b,
			}, nil
		} else {
			return nil, fmt.Errorf("%w: x25519 private key must be 32 bytes, got %v", errInvalidSecretLength, len(b))
		}
	}

	err = keyStruct.Type.Validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnknownKeyType, err)
	}

	return &keyStruct, nil
}

// ToKeyExchanger creates a [KeyExchanger] from the server secret
func (serverSecret *ServerSecret) ToKeyExchanger() (KeyExchanger, error) {
	switch serverSecret.Type {
	case X25519:
		pv, err := ecdh.UnmarshalPriv(serverSecret.Secret)
		if err != nil {
			return nil, fmt.Errorf("creating key exchanger: %w", err)
		}

		return &X25519KeyExchanger{staticPv: pv}, nil
	default:
		return nil, fmt.Errorf("%w: %v", errUnknownKeyType, serverSecret.Type)
	}
}
