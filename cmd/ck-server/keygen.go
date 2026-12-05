package main

import (
	"crypto/rand"
	"encoding/base64"

	"github.com/cbeuw/Cloak/internal/common"
	"github.com/cbeuw/Cloak/internal/ecdh"
)

func generateUID() string {
	UID := make([]byte, 16)
	common.CryptoRandRead(UID)
	return base64.StdEncoding.EncodeToString(UID)
}

func generateKeyPair() (string, string) {
	staticPv, staticPub, _ := ecdh.GenerateKey(rand.Reader)
	return base64.StdEncoding.EncodeToString(staticPub[:]), base64.StdEncoding.EncodeToString(staticPv[:])
}
