package client

import (
	"bytes"
	"encoding/binary"
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parseKeySharesFromRawClientHello(t *testing.T, raw []byte) map[utls.CurveID][]byte {
	t.Helper()
	// Handshake header: 1 byte type (0x01) + 3 bytes length
	require.GreaterOrEqual(t, len(raw), 4+2+32+1)
	require.Equal(t, byte(0x01), raw[0])

	pos := 4 + 2 + 32 // skip handshake header, legacy_version, random
	sessionIDLen := int(raw[pos])
	pos += 1 + sessionIDLen

	cipherSuitesLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2 + cipherSuitesLen

	compMethodsLen := int(raw[pos])
	pos += 1 + compMethodsLen

	extsLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	require.LessOrEqual(t, extsEnd, len(raw))

	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(raw[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		pos += 4
		require.LessOrEqual(t, pos+extLen, extsEnd)
		if extType == 0x0033 { // key_share
			extData := raw[pos : pos+extLen]
			require.GreaterOrEqual(t, len(extData), 2)
			sharesLen := int(binary.BigEndian.Uint16(extData[0:2]))
			require.Equal(t, len(extData), 2+sharesLen)

			shares := make(map[utls.CurveID][]byte)
			off := 2
			for off < len(extData) {
				group := utls.CurveID(binary.BigEndian.Uint16(extData[off : off+2]))
				keyLen := int(binary.BigEndian.Uint16(extData[off+2 : off+4]))
				off += 4
				shares[group] = append([]byte(nil), extData[off:off+keyLen]...)
				off += keyLen
			}
			return shares
		}
		pos += extLen
	}

	t.Fatal("key_share extension not found in ClientHello")
	return nil
}

func TestBuildClientHelloKeyShares(t *testing.T) {
	browsers := []struct {
		name    string
		browser utls.ClientHelloID
		aliased bool
	}{
		{"chrome", utls.HelloChrome_Auto, false},
		{"firefox", utls.HelloFirefox_Auto, true},
		{"safari", utls.HelloSafari_Auto, false},
	}

	random := bytes.Repeat([]byte{0x11}, 32)
	sessionID := bytes.Repeat([]byte{0x22}, 32)
	x25519Key := bytes.Repeat([]byte{0x33}, 32)
	mlkemKey := bytes.Repeat([]byte{0x44}, 1216)

	for _, b := range browsers {
		t.Run(b.name+"/single X25519 keyShare", func(t *testing.T) {
			raw, err := buildClientHello(b.browser, clientHelloFields{
				random:    random,
				sessionId: sessionID,
				keyShares: []keyShare{
					{group: utls.X25519, key: x25519Key},
				},
				serverName: "www.example.com",
			})
			require.NoError(t, err)

			shares := parseKeySharesFromRawClientHello(t, raw)
			assert.Equal(t, x25519Key, shares[utls.X25519])

			hybrid := shares[utls.X25519MLKEM768]
			require.Len(t, hybrid, 1216)
			if b.aliased {
				assert.Equal(t, x25519Key, hybrid[1184:1216])
			} else {
				assert.NotEqual(t, x25519Key, hybrid[1184:1216])
			}
		})

		t.Run(b.name+"/single X25519MLKEM768 keyShare", func(t *testing.T) {
			raw, err := buildClientHello(b.browser, clientHelloFields{
				random:    random,
				sessionId: sessionID,
				keyShares: []keyShare{
					{group: utls.X25519MLKEM768, key: mlkemKey},
				},
				serverName: "www.example.com",
			})
			require.NoError(t, err)

			shares := parseKeySharesFromRawClientHello(t, raw)
			assert.Equal(t, mlkemKey, shares[utls.X25519MLKEM768])
			if b.aliased {
				assert.Equal(t, mlkemKey[1184:1216], shares[utls.X25519])
			} else {
				assert.NotEqual(t, mlkemKey[1184:1216], shares[utls.X25519])
			}
		})

		t.Run(b.name+"/multiple keyShares", func(t *testing.T) {
			raw, err := buildClientHello(b.browser, clientHelloFields{
				random:    random,
				sessionId: sessionID,
				keyShares: []keyShare{
					{group: utls.X25519MLKEM768, key: mlkemKey},
					{group: utls.X25519, key: x25519Key},
				},
				serverName: "www.example.com",
			})
			require.NoError(t, err)

			shares := parseKeySharesFromRawClientHello(t, raw)
			assert.Equal(t, mlkemKey, shares[utls.X25519MLKEM768])
			assert.Equal(t, x25519Key, shares[utls.X25519])
		})
	}

	t.Run("missing key share group returns error", func(t *testing.T) {
		_, err := buildClientHello(utls.HelloChrome_Auto, clientHelloFields{
			random:    random,
			sessionId: sessionID,
			keyShares: []keyShare{
				{group: utls.CurveP521, key: bytes.Repeat([]byte{0x55}, 133)},
			},
			serverName: "www.example.com",
		})
		require.Error(t, err)
	})

	t.Run("mismatched key share length returns error", func(t *testing.T) {
		_, err := buildClientHello(utls.HelloChrome_Auto, clientHelloFields{
			random:    random,
			sessionId: sessionID,
			keyShares: []keyShare{
				{group: utls.X25519, key: bytes.Repeat([]byte{0x55}, 16)},
			},
			serverName: "www.example.com",
		})
		require.Error(t, err)
	})
}
