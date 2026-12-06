package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"

	"github.com/cbeuw/Cloak/internal/client"
	"github.com/cbeuw/Cloak/internal/common"
	"github.com/cbeuw/Cloak/internal/server"
)

func generateUID() string {
	UID := make([]byte, 16)
	common.CryptoRandRead(UID)
	return base64.StdEncoding.EncodeToString(UID)
}

func generateX25519KeyPair() (string, string, error) {
	staticPv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}

	serverSecret := server.ServerSecret{
		Type:   common.X25519,
		Secret: staticPv.Bytes(),
	}

	serverSecretJson, err := json.Marshal(serverSecret)
	if err != nil {
		return "", "", fmt.Errorf("%w: failed to marshal ServerSecret", err)
	}

	serverPublic := client.ServerPublic{
		Type:   common.X25519,
		Public: staticPv.PublicKey().Bytes(),
	}

	serverPublicJson, err := json.Marshal(serverPublic)
	if err != nil {
		return "", "", fmt.Errorf("%w: failed to marshal ServerPublic", err)
	}

	return base64.StdEncoding.EncodeToString(serverPublicJson), base64.StdEncoding.EncodeToString(serverSecretJson), nil
}
