package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Key is a private key that signs tokens with one algorithm.
type Key struct {
	alg algorithm
	id  string
	// Public key, without kid
	pub JWK
	// *rsa.PrivateKey, *ecdsa.PrivateKey, or *mldsa.PrivateKey
	priv any
}

// GenerateOptions configures GenerateKey.
type GenerateOptions struct {
	// Size of RSA keys; DefaultRSABits if 0
	RSABits int
}

// GenerateKey creates a key for the algorithm.
func GenerateKey(alg string, opts GenerateOptions) (*Key, error) {
	a, err := lookup(alg)
	if err != nil {
		return nil, err
	}

	var priv any
	switch a.family {
	case familyRSA, familyRSAPSS:
		bits := opts.RSABits
		if bits == 0 {
			bits = DefaultRSABits
		}
		if bits < MinRSABits {
			return nil, fmt.Errorf("RSA keys need at least %d bits", MinRSABits)
		}
		priv, err = rsa.GenerateKey(rand.Reader, bits)
	case familyECDSA:
		priv, err = ecdsa.GenerateKey(a.curve, rand.Reader)
	case familyMLDSA:
		priv, err = mldsa.GenerateKey(a.params)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to generate %s key: %w", alg, err)
	}
	return newKey(a, priv)
}

func newKey(a algorithm, priv any) (*Key, error) {
	switch p := priv.(type) {
	case *rsa.PrivateKey:
		if a.family != familyRSA && a.family != familyRSAPSS {
			return nil, fmt.Errorf("%s can't use an RSA key", a.name)
		}
		if p.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("RSA key has %d bits, %s needs at least %d", p.N.BitLen(), a.name, MinRSABits)
		}
		err := p.Validate()
		if err != nil {
			return nil, fmt.Errorf("invalid RSA key: %w", err)
		}
	case *ecdsa.PrivateKey:
		if a.family != familyECDSA || p.Curve != a.curve {
			return nil, fmt.Errorf("%s can't use an ECDSA key on %s", a.name, p.Curve.Params().Name)
		}
	case *mldsa.PrivateKey:
		if a.family != familyMLDSA || p.PublicKey().Parameters() != a.params {
			return nil, fmt.Errorf("%s can't use an %s key", a.name, p.PublicKey().Parameters())
		}
	default:
		return nil, fmt.Errorf("unsupported key type %T", priv)
	}

	pub, err := publicJWK(a, priv)
	if err != nil {
		return nil, err
	}
	id, err := thumbprint(pub)
	if err != nil {
		return nil, err
	}
	return &Key{alg: a, id: id, pub: pub, priv: priv}, nil
}

// ID returns the key ID, used as "kid": the key's JWK thumbprint (RFC 7638).
func (k *Key) ID() string { return k.id }

// Algorithm returns the JWS algorithm, used as "alg".
func (k *Key) Algorithm() string { return k.alg.name }

// Public returns the public key: an *rsa.PublicKey, *ecdsa.PublicKey, or *mldsa.PublicKey.
func (k *Key) Public() crypto.PublicKey {
	switch p := k.priv.(type) {
	case *rsa.PrivateKey:
		return &p.PublicKey
	case *ecdsa.PrivateKey:
		return &p.PublicKey
	case *mldsa.PrivateKey:
		return p.PublicKey()
	default:
		return nil
	}
}

// How keys are stored: PKCS#8 DER for RSA and ECDSA, the 32-byte seed for ML-DSA
type storedKey struct {
	Alg string `json:"alg"`
	Key string `json:"key"`
}

// MarshalBinary encodes the private key for storage.
func (k *Key) MarshalBinary() ([]byte, error) {
	var der []byte
	switch p := k.priv.(type) {
	case *mldsa.PrivateKey:
		der = p.Bytes()
	default:
		var err error
		der, err = x509.MarshalPKCS8PrivateKey(p)
		if err != nil {
			return nil, fmt.Errorf("failed to encode %s key: %w", k.alg.name, err)
		}
	}
	defer clear(der)
	return json.Marshal(storedKey{Alg: k.alg.name, Key: base64.StdEncoding.EncodeToString(der)})
}

// ParseKey decodes a key encoded by MarshalBinary.
// Errors don't include any part of the key.
func ParseKey(data []byte) (*Key, error) {
	var s storedKey
	err := json.Unmarshal(data, &s)
	if err != nil {
		return nil, fmt.Errorf("signing key isn't valid: %w", jsonError(err))
	}
	a, err := lookup(s.Alg)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(s.Key)
	if err != nil {
		// base64.CorruptInputError only holds the offset
		return nil, fmt.Errorf("signing key isn't valid base64: %w", err)
	}
	defer clear(der)

	var priv any
	if a.family == familyMLDSA {
		priv, err = mldsa.NewPrivateKey(a.params, der)
	} else {
		priv, err = x509.ParsePKCS8PrivateKey(der)
	}
	if err != nil {
		return nil, fmt.Errorf("signing key for %s is invalid: %w", a.name, err)
	}
	return newKey(a, priv)
}

// Describes a JSON decoding error without quoting the input, which holds key material
func jsonError(err error) error {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Errorf("invalid JSON at byte %d", syntaxErr.Offset)
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Errorf("JSON field %q has the wrong type", typeErr.Field)
	}
	return errors.New("invalid JSON")
}
