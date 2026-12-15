package signing

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// JWK is a public JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use"`
	Alg string `json:"alg"`

	// RSA
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// EC
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// AKP (ML-DSA), from draft-ietf-cose-dilithium
	Pub string `json:"pub,omitempty"`
}

// JWK returns the public key as a JWK.
func (k *Key) JWK() JWK {
	j := k.pub
	j.Kid = k.id
	return j
}

// The public key as a JWK, without kid
func publicJWK(a algorithm, priv any) (JWK, error) {
	j := JWK{Use: "sig", Alg: a.name}
	switch p := priv.(type) {
	case *rsa.PrivateKey:
		j.Kty = "RSA"
		j.N = b64(p.N.Bytes())
		j.E = b64(big.NewInt(int64(p.E)).Bytes())
	case *ecdsa.PrivateKey:
		// Uncompressed point: 0x04, then X and Y at the curve's size
		pt, err := p.PublicKey.Bytes()
		if err != nil {
			return JWK{}, fmt.Errorf("invalid ECDSA public key: %w", err)
		}
		if len(pt) < 3 || len(pt)%2 != 1 || pt[0] != 4 {
			return JWK{}, errors.New("invalid ECDSA public key encoding")
		}
		size := (len(pt) - 1) / 2
		j.Kty = "EC"
		j.Crv = p.Curve.Params().Name
		j.X = b64(pt[1 : 1+size])
		j.Y = b64(pt[1+size:])
	case *mldsa.PrivateKey:
		j.Kty = "AKP"
		j.Pub = b64(p.PublicKey().Bytes())
	default:
		return JWK{}, fmt.Errorf("unsupported key type %T", priv)
	}
	return j, nil
}

// JWKS encodes the public keys as a JSON Web Key Set.
func JWKS(keys ...*Key) ([]byte, error) {
	set := struct {
		Keys []JWK `json:"keys"`
	}{Keys: make([]JWK, 0, len(keys))}
	for _, k := range keys {
		set.Keys = append(set.Keys, k.JWK())
	}
	return json.Marshal(set)
}

// RFC 7638: SHA-256 of the key type's required members, in lexicographic order, without whitespace
func thumbprint(j JWK) (string, error) {
	var canonical string
	switch j.Kty {
	case "RSA":
		canonical = `{"e":"` + j.E + `","kty":"RSA","n":"` + j.N + `"}`
	case "EC":
		canonical = `{"crv":"` + j.Crv + `","kty":"EC","x":"` + j.X + `","y":"` + j.Y + `"}`
	case "AKP":
		canonical = `{"alg":"` + j.Alg + `","kty":"AKP","pub":"` + j.Pub + `"}`
	default:
		return "", fmt.Errorf("no thumbprint for key type %q", j.Kty)
	}
	sum := sha256.Sum256([]byte(canonical))
	return b64(sum[:]), nil
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}
