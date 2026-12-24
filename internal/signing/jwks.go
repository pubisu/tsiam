package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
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

// PublicKey decodes the public key, for Alg: an *rsa.PublicKey, *ecdsa.PublicKey, or *mldsa.PublicKey.
// It refuses keys that tsiam wouldn't sign with: of another type or curve than Alg's, RSA keys under MinRSABits, and points off their curve.
// Errors don't include any part of the key.
func (j JWK) PublicKey() (crypto.PublicKey, error) {
	a, err := lookup(j.Alg)
	if err != nil {
		return nil, err
	}
	kty := a.family.kty()
	if j.Kty != kty {
		return nil, fmt.Errorf("%s needs a key of type %s", a.name, kty)
	}
	switch a.family {
	case familyRSA, familyRSAPSS:
		return j.rsaKey(a)
	case familyECDSA:
		return j.ecdsaKey(a)
	case familyMLDSA:
		pub, err := base64.RawURLEncoding.DecodeString(j.Pub)
		if err != nil {
			return nil, fmt.Errorf("%s key isn't valid base64url: %w", a.name, err)
		}
		key, err := mldsa.NewPublicKey(a.params, pub)
		if err != nil {
			return nil, fmt.Errorf("invalid %s key: %w", a.name, err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("%s has no public keys", a.name)
	}
}

func (j JWK) rsaKey(a algorithm) (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(j.N)
	if err != nil {
		return nil, fmt.Errorf("RSA modulus isn't valid base64url: %w", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(j.E)
	if err != nil {
		return nil, fmt.Errorf("RSA exponent isn't valid base64url: %w", err)
	}
	modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)
	if modulus.BitLen() < MinRSABits {
		return nil, fmt.Errorf("RSA key has %d bits, %s needs at least %d", modulus.BitLen(), a.name, MinRSABits)
	}
	// The exponents crypto/rsa takes: odd, over 1, and up to 31 bits
	if exponent.BitLen() < 2 || exponent.BitLen() > 31 || exponent.Bit(0) == 0 {
		return nil, errors.New("RSA key has an invalid exponent")
	}
	return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
}

func (j JWK) ecdsaKey(a algorithm) (*ecdsa.PublicKey, error) {
	params := a.curve.Params()
	if j.Crv != params.Name {
		return nil, fmt.Errorf("%s needs a key on %s", a.name, params.Name)
	}
	x, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil {
		return nil, fmt.Errorf("the point's x isn't valid base64url: %w", err)
	}
	y, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil {
		return nil, fmt.Errorf("the point's y isn't valid base64url: %w", err)
	}
	size := (params.BitSize + 7) / 8
	if len(x) != size || len(y) != size {
		return nil, fmt.Errorf("the point's coordinates don't have %s's size", params.Name)
	}
	// Uncompressed point: 0x04, then X and Y
	pub, err := ecdsa.ParseUncompressedPublicKey(a.curve, slices.Concat([]byte{4}, x, y))
	if err != nil {
		return nil, fmt.Errorf("invalid key on %s: %w", params.Name, err)
	}
	return pub, nil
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
