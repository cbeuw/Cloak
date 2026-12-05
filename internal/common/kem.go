package common

import (
	"errors"
	"fmt"
)

var ErrUnknownKEMType = errors.New("unknown key exchange type")

type KEMScheme string

const (
	X25519 KEMScheme = "x25519"
)

func (scheme KEMScheme) Validate() error {
	switch scheme {
	case X25519:
		return nil
	default:
		return ErrUnknownKEMType
	}
}

func ToSharedSecret(b []byte) [32]byte {
	if len(b) != 32 {
		panic(fmt.Sprintf("shared secret length must be 32, got %v", len(b)))
	}
	var sharedSecret [32]byte
	copy(sharedSecret[:], b)
	return sharedSecret
}
