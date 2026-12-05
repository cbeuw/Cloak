package client

import (
	"encoding/base64"
	"testing"

	"github.com/cbeuw/Cloak/internal/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerPublicFromConfig(t *testing.T) {
	t.Parallel()

	pub, err := base64.StdEncoding.DecodeString("MMJtnFRbIB9qaUBkkzBuZ00oZODtPBGVhK9FCF2AzWI=")
	require.NoError(t, err)
	t.Run("can parse new format", func(t *testing.T) {
		t.Parallel()

		serverPublic, err := ServerPublicFromConfig([]byte(`{"type":"x25519","public":"MMJtnFRbIB9qaUBkkzBuZ00oZODtPBGVhK9FCF2AzWI="}`))
		require.NoError(t, err)

		assert.Equal(t, &ServerPublic{
			Type:   common.X25519,
			Public: pub,
		}, serverPublic)
	})

	t.Run("can parse old format", func(t *testing.T) {
		t.Parallel()

		serverPublic, err := ServerPublicFromConfig(pub)
		require.NoError(t, err)

		assert.Equal(t, &ServerPublic{
			Type:   common.X25519,
			Public: pub,
		}, serverPublic)
	})
}
