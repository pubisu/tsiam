// Package signing holds the keys that sign tokens, issues tokens, and publishes the public keys as a JWKS.
package signing

import (
	"crypto/elliptic"
	"crypto/mldsa"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// DefaultAlgorithm is accepted by every major relying party, including Microsoft Entra ID, which only supports RS256.
const DefaultAlgorithm = "RS256"

// DefaultRSABits is the size of new RSA keys.
const DefaultRSABits = 3072

// MinRSABits is the smallest RSA key tsiam signs with.
const MinRSABits = 2048

type family int

const (
	familyRSA family = iota + 1
	familyRSAPSS
	familyECDSA
	familyMLDSA
)

// The key type (kty) of the family's JWKs
func (f family) kty() string {
	switch f {
	case familyRSA, familyRSAPSS:
		return "RSA"
	case familyECDSA:
		return "EC"
	case familyMLDSA:
		return "AKP"
	default:
		return ""
	}
}

type algorithm struct {
	name   string
	family family
	curve  elliptic.Curve
	params mldsa.Parameters
	method jwt.SigningMethod
}

var algorithms = []algorithm{
	{name: "RS256", family: familyRSA, method: jwt.SigningMethodRS256},
	{name: "RS384", family: familyRSA, method: jwt.SigningMethodRS384},
	{name: "RS512", family: familyRSA, method: jwt.SigningMethodRS512},
	{name: "PS256", family: familyRSAPSS, method: jwt.SigningMethodPS256},
	{name: "PS384", family: familyRSAPSS, method: jwt.SigningMethodPS384},
	{name: "PS512", family: familyRSAPSS, method: jwt.SigningMethodPS512},
	{name: "ES256", family: familyECDSA, curve: elliptic.P256(), method: jwt.SigningMethodES256},
	{name: "ES384", family: familyECDSA, curve: elliptic.P384(), method: jwt.SigningMethodES384},
	{name: "ES512", family: familyECDSA, curve: elliptic.P521(), method: jwt.SigningMethodES512},
	{name: "ML-DSA-44", family: familyMLDSA, params: mldsa.MLDSA44(), method: MLDSA44},
	{name: "ML-DSA-65", family: familyMLDSA, params: mldsa.MLDSA65(), method: MLDSA65},
	{name: "ML-DSA-87", family: familyMLDSA, params: mldsa.MLDSA87(), method: MLDSA87},
}

// Algorithms returns the names of the supported JWS algorithms.
func Algorithms() []string {
	names := make([]string, len(algorithms))
	for i, a := range algorithms {
		names[i] = a.name
	}
	return names
}

// IsMLDSA reports whether alg is an ML-DSA algorithm, which few relying parties support.
func IsMLDSA(alg string) bool {
	a, err := lookup(alg)
	return err == nil && a.family == familyMLDSA
}

func lookup(name string) (algorithm, error) {
	for _, a := range algorithms {
		if a.name == name {
			return a, nil
		}
	}
	return algorithm{}, fmt.Errorf("unsupported algorithm %q: use one of %s", name, strings.Join(Algorithms(), ", "))
}
