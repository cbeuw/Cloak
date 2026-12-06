package server

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/cbeuw/Cloak/internal/common"
)

var ErrBadGET = errors.New("non (or malformed) HTTP GET")

type WebSocket struct{}

func (WebSocket) String() string { return "WebSocket" }

func (WebSocket) processFirstPacket(reqPacket []byte, keyExchanger KeyExchanger) (authFragments, Responder, error) {
	var fragments authFragments

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewBuffer(reqPacket)))
	if err != nil {
		return fragments, nil, fmt.Errorf("%w: failed to parse first HTTP GET: %w", ErrBadGET, err)
	}

	hiddenStr := req.Header.Get("hidden")
	if len(hiddenStr) == 0 {
		return fragments, nil, fmt.Errorf("%w: no hidden header", ErrBadGET)
	}

	hiddenData, err := base64.StdEncoding.DecodeString(hiddenStr)
	if err != nil {
		return fragments, nil, fmt.Errorf("%w: failed to decode hidden data: %w", ErrBadGET, err)
	}

	fragments, err = WebSocket{}.unmarshalHidden(hiddenData, keyExchanger)
	if err != nil {
		return fragments, nil, fmt.Errorf("%w: failed to unmarshal hidden data from WS into authFragments", err)
	}

	respond := WebSocket{}.makeResponder(reqPacket, fragments.sharedSecret)

	return fragments, respond, nil
}

func (WebSocket) makeResponder(reqPacket []byte, sharedSecret [32]byte) Responder {
	respond := func(originalConn net.Conn, sessionKey [32]byte, randSource io.Reader) (preparedConn net.Conn, err error) {
		handler := newWsHandshakeHandler()

		// For an explanation of the following 3 lines, see the comments in websocketAux.go
		http.Serve(newWsAcceptor(originalConn, reqPacket), handler)

		<-handler.finished
		preparedConn = handler.conn
		nonce := make([]byte, 12)
		common.RandRead(randSource, nonce)

		// reply: [12 bytes nonce][32 bytes encrypted session key][16 bytes authentication tag]
		encryptedKey, err := common.AESGCMEncrypt(nonce, sharedSecret[:], sessionKey[:]) // 32 + 16 = 48 bytes
		if err != nil {
			err = fmt.Errorf("failed to encrypt reply: %v", err)
			return
		}
		reply := append(nonce, encryptedKey...)
		_, err = preparedConn.Write(reply)
		if err != nil {
			err = fmt.Errorf("failed to write reply: %v", err)
			preparedConn.Close()
			return
		}
		return
	}
	return respond
}

func (WebSocket) unmarshalHidden(hidden []byte, keyExchanger KeyExchanger) (authFragments, error) {
	var fragments authFragments

	if len(hidden) < 96 {
		return fragments, fmt.Errorf("%w: hidden is too short, length: %v", ErrBadGET, len(hidden))
	}

	copy(fragments.random[:], hidden[0:32])
	sharedSecret, err := keyExchanger.SharedSecretFromPubKey(fragments.random[:])
	if err != nil {
		return fragments, fmt.Errorf("%w: failed to derive shared secret from public key", err)
	}

	fragments.sharedSecret = sharedSecret

	if len(hidden[32:]) != 64 {
		return fragments, fmt.Errorf("%v: %v", ErrCiphertextLength, len(hidden[32:]))
	}

	copy(fragments.ciphertextWithTag[:], hidden[32:])
	return fragments, nil
}
