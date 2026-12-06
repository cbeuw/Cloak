package server

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/cbeuw/Cloak/internal/common"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
)

const appDataMaxLength = 16401

type TLS struct{}

var ErrBadClientHello = errors.New("non (or malformed) ClientHello")

func (TLS) String() string { return "TLS" }

func (TLS) processFirstPacket(clientHello []byte, keyExchanger KeyExchanger) (fragments authFragments, respond Responder, err error) {
	ch, err := parseClientHello(clientHello)
	if err != nil {
		log.Debug(err)
		err = ErrBadClientHello
		return
	}

	fragments, err = TLS{}.unmarshalClientHello(ch, keyExchanger)
	if err != nil {
		err = fmt.Errorf("failed to unmarshal ClientHello into authFragments: %v", err)
		return
	}

	respond = TLS{}.makeResponder(ch.sessionId, fragments.sharedSecret)

	return
}

func (TLS) makeResponder(clientHelloSessionId []byte, sharedSecret [32]byte) Responder {
	respond := func(originalConn net.Conn, sessionKey [32]byte, randSource io.Reader) (preparedConn net.Conn, err error) {
		// the cert length needs to be the same for all handshakes belonging to the same session
		// we can use sessionKey as a seed here to ensure consistency
		possibleCertLengths := []int{42, 27, 68, 59, 36, 44, 46}
		cert := make([]byte, possibleCertLengths[common.RandInt(len(possibleCertLengths))])
		common.RandRead(randSource, cert)

		var nonce [12]byte
		common.RandRead(randSource, nonce[:])
		encryptedSessionKey, err := common.AESGCMEncrypt(nonce[:], sharedSecret[:], sessionKey[:])
		if err != nil {
			return
		}
		var encryptedSessionKeyArr [48]byte
		copy(encryptedSessionKeyArr[:], encryptedSessionKey)

		reply := composeReply(clientHelloSessionId, nonce, encryptedSessionKeyArr, cert)
		_, err = originalConn.Write(reply)
		if err != nil {
			err = fmt.Errorf("failed to write TLS reply: %v", err)
			originalConn.Close()
			return
		}
		preparedConn = common.NewTLSConn(originalConn)
		return
	}
	return respond
}

func (TLS) unmarshalClientHello(ch *ClientHello, keyExchanger KeyExchanger) (authFragments, error) {
	var fragments authFragments
	copy(fragments.random[:], ch.random)

	sharedSecret, err := keyExchanger.SharedSecretFromClientHello(ch)
	if err != nil {
		return fragments, err
	}

	fragments.sharedSecret = sharedSecret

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

	ctxTag := append(ch.sessionId, keyShare...)
	if len(ctxTag) != 64 {
		err = fmt.Errorf("%w: %v", ErrCiphertextLength, len(ctxTag))
		return fragments, err
	}
	copy(fragments.ciphertextWithTag[:], ctxTag)
	return fragments, nil
}
