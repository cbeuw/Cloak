package server

import (
	"encoding/base64"
	"testing"

	"github.com/cbeuw/Cloak/internal/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerSecretFromConfig(t *testing.T) {
	t.Parallel()

	secret, err := base64.StdEncoding.DecodeString("AM5gsFBOp7dIsGwHd9gEiClZBpgMtG7oXl1R9H8soVQ=")
	require.NoError(t, err)
	t.Run("can parse new format", func(t *testing.T) {
		t.Parallel()

		serverSecret, err := ServerSecretFromConfig([]byte(`{"type":"x25519","secret":"AM5gsFBOp7dIsGwHd9gEiClZBpgMtG7oXl1R9H8soVQ="}`))
		require.NoError(t, err)

		assert.Equal(t, &ServerSecret{
			Type:   common.X25519,
			Secret: secret,
		}, serverSecret)
	})

	t.Run("can parse old format", func(t *testing.T) {
		t.Parallel()

		serverSecret, err := ServerSecretFromConfig(secret)
		require.NoError(t, err)

		assert.Equal(t, &ServerSecret{
			Type:   common.X25519,
			Secret: secret,
		}, serverSecret)
	})
}
