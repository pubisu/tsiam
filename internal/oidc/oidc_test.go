package oidc

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pubisu/tsiam/internal/signing"
)

func TestBuild(t *testing.T) {
	rs, err := signing.GenerateKey("RS256", signing.GenerateOptions{RSABits: 2048})
	require.NoError(t, err)
	es, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)

	docs, err := Build("https://oidc.example.com/tsiam", []string{"tailscale", "caller"}, []*signing.Key{rs, es})
	require.NoError(t, err)

	var disc map[string]any
	require.NoError(t, json.Unmarshal(docs.Discovery, &disc))
	assert.Equal(t, "https://oidc.example.com/tsiam", disc["issuer"])
	assert.Equal(t, "https://oidc.example.com/tsiam/.well-known/jwks.json", disc["jwks_uri"])
	// The members AWS requires
	assert.Equal(t, []any{"id_token"}, disc["response_types_supported"])
	assert.Equal(t, []any{"public"}, disc["subject_types_supported"])
	assert.Equal(t, []any{"RS256", "ES256"}, disc["id_token_signing_alg_values_supported"])
	assert.Subset(t, disc["claims_supported"], []any{"aud", "iat", "iss", "sub", "tailscale", "caller"})

	var jwks struct {
		Keys []signing.JWK `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(docs.JWKS, &jwks))
	require.Len(t, jwks.Keys, 2)
	assert.Equal(t, rs.ID(), jwks.Keys[0].Kid)
	assert.Equal(t, es.ID(), jwks.Keys[1].Kid)
}
