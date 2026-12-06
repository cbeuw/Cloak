package client

import (
	"encoding/binary"
	"strings"

	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"

	"github.com/cbeuw/Cloak/internal/common"
)

const (
	UNORDERED_FLAG = 0x01 // 0000 0001
)

func makeEncryptedAuth(authInfo AuthInfo) (ephPub []byte, ciphertextWithTag []byte, sharedSecret [32]byte) {
	/*
		Authentication data:
		+----------+----------------+---------------------+-------------+--------------+--------+------------+
		|  _UID_   | _Proxy Method_ | _Encryption Method_ | _Timestamp_ | _Session Id_ | _Flag_ | _reserved_ |
		+----------+----------------+---------------------+-------------+--------------+--------+------------+
		| 16 bytes | 12 bytes       | 1 byte              | 8 bytes     | 4 bytes      | 1 byte | 6 bytes    |
		+----------+----------------+---------------------+-------------+--------------+--------+------------+
	*/

	plaintext := make([]byte, 48)
	copy(plaintext, authInfo.UID)
	copy(plaintext[16:28], authInfo.ProxyMethod)
	plaintext[28] = authInfo.EncryptionMethod
	binary.BigEndian.PutUint64(plaintext[29:37], uint64(authInfo.WorldState.Now().UTC().Unix()))
	binary.BigEndian.PutUint32(plaintext[37:41], authInfo.SessionId)

	if authInfo.Unordered {
		plaintext[41] |= UNORDERED_FLAG
	}

	var err error
	sharedSecret, ephPub, err = authInfo.KeyExchanger.GenerateSharedSecret(authInfo.WorldState.Rand)
	if err != nil {
		log.Panicf("failed to generate shared secret: %v", err)
	}

	ciphertextWithTag, _ = common.AESGCMEncrypt(ephPub[:12], sharedSecret[:], plaintext)
	return
}

// makeClientHelloFields generates the ephemeral key pair, calculates the shared secret, and composes the
// clientHelloFields with the encrypted authentication data.
func makeClientHelloFields(groups []utls.CurveID, authInfo AuthInfo) (fields clientHelloFields, sharedSecret [32]byte) {
	ephPub, ciphertextWithTag, sharedSecret := makeEncryptedAuth(authInfo)

	serverName := authInfo.MockDomain
	if strings.EqualFold(serverName, "random") {
		serverName = randomServerName()
	}

	fields = clientHelloFields{
		random:    ephPub,
		sessionId: ciphertextWithTag[0:32],
		keyShares: []keyShare{
			{
				group: utls.X25519,
				key:   ciphertextWithTag[32:64],
			},
		},
		serverName: serverName,
	}
	return
}

// makeWSHidden generates the ephemeral key pair, calculates the shared secret, and returns the raw
// WebSocket hidden header payload.
func makeWSHidden(authInfo AuthInfo) (hidden []byte, sharedSecret [32]byte) {
	ephPub, ciphertextWithTag, sharedSecret := makeEncryptedAuth(authInfo)
	hidden = make([]byte, 0, len(ephPub)+len(ciphertextWithTag))
	hidden = append(hidden, ephPub...)
	hidden = append(hidden, ciphertextWithTag...)
	return
}
