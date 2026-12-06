package client

import (
	"bytes"
	"errors"
	"fmt"
	"net"

	"github.com/cbeuw/Cloak/internal/common"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
)

const appDataMaxLength = 16401

type keyShare struct {
	group utls.CurveID
	key   []byte
}

type clientHelloFields struct {
	random     []byte
	sessionId  []byte
	keyShares  []keyShare
	serverName string
}

type browser int

const (
	chrome = iota
	firefox
	safari
)

type DirectTLS struct {
	*common.TLSConn
	browser browser
}

var topLevelDomains = []string{"com", "net", "org", "it", "fr", "me", "ru", "cn", "es", "tr", "top", "xyz", "info"}

func randomServerName() string {
	/*
		Copyright: Proton AG
		https://github.com/ProtonVPN/wireguard-go/commit/bcf344b39b213c1f32147851af0d2a8da9266883

		Permission is hereby granted, free of charge, to any person obtaining a copy of
		this software and associated documentation files (the "Software"), to deal in
		the Software without restriction, including without limitation the rights to
		use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
		of the Software, and to permit persons to whom the Software is furnished to do
		so, subject to the following conditions:

		The above copyright notice and this permission notice shall be included in all
		copies or substantial portions of the Software.

		THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
		IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
		FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
		AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
		LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
		OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
		SOFTWARE.
	*/
	charNum := int('z') - int('a') + 1
	size := 3 + common.RandInt(10)
	name := make([]byte, size)
	for i := range name {
		name[i] = byte(int('a') + common.RandInt(charNum))
	}
	return string(name) + "." + common.RandItem(topLevelDomains)
}

func buildClientHello(helloID utls.ClientHelloID, fields clientHelloFields) ([]byte, error) {
	// We don't use utls to handle connections (as it'll attempt a real TLS negotiation)
	// We only want it to build the ClientHello locally
	fakeConn := net.TCPConn{}
	uclient := utls.UClient(&fakeConn, &utls.Config{ServerName: fields.serverName}, helloID)
	if err := uclient.BuildHandshakeState(); err != nil {
		return []byte{}, err
	}
	if err := uclient.SetClientRandom(fields.random); err != nil {
		return []byte{}, err
	}

	uclient.HandshakeState.Hello.SessionId = make([]byte, 32)
	copy(uclient.HandshakeState.Hello.SessionId, fields.sessionId)

	// Overwrite the requested key shares
	if len(fields.keyShares) > 0 {
		var keyShareExt *utls.KeyShareExtension
		for _, ext := range uclient.Extensions {
			if ksExt, ok := ext.(*utls.KeyShareExtension); ok {
				keyShareExt = ksExt
				break
			}
		}
		if keyShareExt == nil {
			return []byte{}, errors.New("key share extension not found")
		}

		keyShareMap := make(map[utls.CurveID]*utls.KeyShare, len(keyShareExt.KeyShares))
		for i := range keyShareExt.KeyShares {
			ks := &keyShareExt.KeyShares[i]
			keyShareMap[ks.Group] = ks
		}

		// Detect whether the browser preset aliases the classical X25519 share
		// with the trailing 32 bytes of X25519MLKEM768 (e.g. Firefox).
		hybridKs, hasHybrid := keyShareMap[utls.X25519MLKEM768]
		x25519Ks, hasX25519 := keyShareMap[utls.X25519]
		x25519Aliased := hasHybrid && hasX25519 &&
			len(hybridKs.Data) >= 32 && len(x25519Ks.Data) == 32 &&
			bytes.Equal(hybridKs.Data[len(hybridKs.Data)-32:], x25519Ks.Data)

		overridden := make(map[utls.CurveID]bool, len(fields.keyShares))
		for _, ks := range fields.keyShares {
			utlsKs, ok := keyShareMap[ks.group]
			if !ok {
				return []byte{}, fmt.Errorf("key share group %v not found", ks.group)
			}
			if len(ks.key) != len(utlsKs.Data) {
				return []byte{}, fmt.Errorf("key share length mismatch for group %v: got %d, want %d", ks.group, len(ks.key), len(utlsKs.Data))
			}
			copy(utlsKs.Data, ks.key)
			overridden[ks.group] = true
		}

		if x25519Aliased {
			if overridden[utls.X25519] && !overridden[utls.X25519MLKEM768] {
				copy(hybridKs.Data[len(hybridKs.Data)-32:], x25519Ks.Data)
			} else if overridden[utls.X25519MLKEM768] && !overridden[utls.X25519] {
				copy(x25519Ks.Data, hybridKs.Data[len(hybridKs.Data)-32:])
			}
		}
	}

	if err := uclient.BuildHandshakeState(); err != nil {
		return []byte{}, err
	}
	return uclient.HandshakeState.Hello.Raw, nil
}

func getCurveGroups(helloID utls.ClientHelloID) ([]utls.CurveID, error) {
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		return nil, err
	}

	for _, ext := range spec.Extensions {
		if ksExt, ok := ext.(*utls.KeyShareExtension); ok {
			var curves []utls.CurveID
			for _, ks := range ksExt.KeyShares {
				if ks.Group == utls.GREASE_PLACEHOLDER {
					continue
				}
				curves = append(curves, ks.Group)
			}
			return curves, nil
		}
	}

	return nil, errors.New("key share extension not found")
}

// Handshake handles the TLS handshake for a given conn and returns the sessionKey
// if the server proceed with Cloak authentication
func (tls *DirectTLS) Handshake(rawConn net.Conn, authInfo AuthInfo) (sessionKey [32]byte, err error) {
	var helloID utls.ClientHelloID
	switch tls.browser {
	case chrome:
		helloID = utls.HelloChrome_Auto
	case firefox:
		helloID = utls.HelloFirefox_Auto
	case safari:
		helloID = utls.HelloSafari_Auto
	}

	groups, err := getCurveGroups(helloID)
	if err != nil {
		return
	}

	fields, sharedSecret := makeClientHelloFields(groups, authInfo)

	var ch []byte
	ch, err = buildClientHello(helloID, fields)
	if err != nil {
		return
	}
	chWithRecordLayer := common.AddRecordLayer(ch, common.Handshake, common.VersionTLS11)
	_, err = rawConn.Write(chWithRecordLayer)
	if err != nil {
		return
	}
	log.Trace("client hello sent successfully")
	tls.TLSConn = common.NewTLSConn(rawConn)

	buf := make([]byte, 1024)
	log.Trace("waiting for ServerHello")
	_, err = tls.Read(buf)
	if err != nil {
		return
	}

	encrypted := append(buf[6:38], buf[84:116]...)
	nonce := encrypted[0:12]
	ciphertextWithTag := encrypted[12:60]
	sessionKeySlice, err := common.AESGCMDecrypt(nonce, sharedSecret[:], ciphertextWithTag)
	if err != nil {
		return
	}
	copy(sessionKey[:], sessionKeySlice)

	for i := 0; i < 2; i++ {
		// ChangeCipherSpec and EncryptedCert (in the format of application data)
		_, err = tls.Read(buf)
		if err != nil {
			return
		}
	}
	return sessionKey, nil

}
