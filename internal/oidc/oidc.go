// Package oidc builds the OpenID Connect discovery document and the JWKS that relying parties use to verify tokens.
package oidc

import (
	"encoding/json"
	"fmt"

	"github.com/pubisu/tsiam/internal/signing"
)

// Paths of the documents, relative to the issuer URL
const (
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/.well-known/jwks.json"
)

// Documents are the encoded discovery document and JWKS.
type Documents struct {
	Discovery []byte
	JWKS      []byte
}

// discovery holds the members AWS requires, which also satisfy the other relying parties
type discovery struct {
	Issuer          string   `json:"issuer"`
	JWKSURI         string   `json:"jwks_uri"`
	ResponseTypes   []string `json:"response_types_supported"`
	SubjectTypes    []string `json:"subject_types_supported"`
	SigningAlgs     []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported []string `json:"claims_supported"`
}

// Build encodes the documents for the issuer URL, the names of the claims tsiam adds (the identity and caller claims),
// and the issuer's keys.
func Build(issuerURL string, claims []string, keys []*signing.Key) (Documents, error) {
	algs := make([]string, len(keys))
	for i, k := range keys {
		algs[i] = k.Algorithm()
	}

	disc, err := json.Marshal(discovery{
		Issuer:          issuerURL,
		JWKSURI:         issuerURL + JWKSPath,
		ResponseTypes:   []string{"id_token"},
		SubjectTypes:    []string{"public"},
		SigningAlgs:     algs,
		ClaimsSupported: append([]string{"aud", "exp", "iat", "iss", "jti", "nbf", "sub"}, claims...),
	})
	if err != nil {
		return Documents{}, fmt.Errorf("failed to encode discovery document: %w", err)
	}
	jwks, err := signing.JWKS(keys...)
	if err != nil {
		return Documents{}, fmt.Errorf("failed to encode JWKS: %w", err)
	}
	return Documents{Discovery: disc, JWKS: jwks}, nil
}
