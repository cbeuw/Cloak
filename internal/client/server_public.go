package client

import (
	"crypto/ecdh"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"

	"github.com/cbeuw/Cloak/internal/common"
)

var (
	errInvalidPublicLength = errors.New("invalid server public length")
)

// ServerPublic contains the key exchange algorithm along with the static public key
type ServerPublic struct {
	Type   common.KEMScheme `json:"type"`
	Public []byte           `json:"public"`
}

// ServerPublicFromConfig parses the bytes in config to the [ServerPublic] struct
// It can parse both the legacy raw X25519 format and the new discriminated format
func ServerPublicFromConfig(b []byte) (*ServerPublic, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: public key is empty", errInvalidPublicLength)
	}

	var keyStruct ServerPublic
	err := json.Unmarshal(b, &keyStruct)
	if err != nil {
		// Treat this as legacy X25519 key
		if len(b) == 32 {
			return &ServerPublic{
				Type:   common.X25519,
				Public: b,
			}, nil
		} else {
			return nil, fmt.Errorf("%w: x25519 public key must be 32 bytes, got %v", errInvalidPublicLength, len(b))
		}
	}

	err = keyStruct.Type.Validate()
	if err != nil {
		return nil, err
	}

	return &keyStruct, nil
}

func (serverPublic *ServerPublic) ToKeyExchanger() (KeyExchanger, error) {
	switch serverPublic.Type {
	case common.X25519:
		pub, err := ecdh.X25519().NewPublicKey(serverPublic.Public)
		if err != nil {
			return nil, fmt.Errorf("creating key exchanger: %w", err)
		}
		return &X25519KeyExchanger{serverPublic: pub}, nil
	default:
		return nil, fmt.Errorf("%w: unknown key exchange algorithm: %s", common.ErrUnknownKEMType, serverPublic.Type)
	}
}

// KeyExchanger contains function to generate an ephemeral keypair whose
// public key will be sent to the server, and the shared secret
type KeyExchanger interface {
	GenerateSharedSecret(io.Reader) ([32]byte, []byte, error)
}

type X25519KeyExchanger struct {
	serverPublic *ecdh.PublicKey
}

func (x *X25519KeyExchanger) GenerateSharedSecret(rand io.Reader) ([32]byte, []byte, error) {
	// Read from rand and use NewPrivateKey rather than GenerateKey so deterministic
	// WorldState.Rand readers (e.g. in tests) are respected; Go 1.26+ ignores the
	// rand argument to GenerateKey.
	var ephPvBytes [32]byte
	if _, err := io.ReadFull(rand, ephPvBytes[:]); err != nil {
		return [32]byte{}, nil, fmt.Errorf("failed to generate ephemeral key pair: %w", err)
	}
	ephPv, err := ecdh.X25519().NewPrivateKey(ephPvBytes[:])
	if err != nil {
		return [32]byte{}, nil, fmt.Errorf("failed to generate ephemeral key pair: %w", err)
	}

	secret, err := ephPv.ECDH(x.serverPublic)
	if err != nil {
		return [32]byte{}, nil, fmt.Errorf("failed to generate shared secret: %w", err)
	}
	return common.ToSharedSecret(secret), ephPv.PublicKey().Bytes(), nil
}
