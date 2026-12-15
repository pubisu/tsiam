package signing

import (
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// MLDSAMethod is a golang-jwt signing method for one ML-DSA parameter set.
// Signatures use pure ML-DSA with an empty context, as in draft-ietf-cose-dilithium.
type MLDSAMethod struct {
	alg    string
	params mldsa.Parameters
}

// ML-DSA signing methods, registered with golang-jwt under their algorithm names
var (
	MLDSA44 = &MLDSAMethod{alg: "ML-DSA-44", params: mldsa.MLDSA44()}
	MLDSA65 = &MLDSAMethod{alg: "ML-DSA-65", params: mldsa.MLDSA65()}
	MLDSA87 = &MLDSAMethod{alg: "ML-DSA-87", params: mldsa.MLDSA87()}
)

func init() {
	for _, m := range []*MLDSAMethod{MLDSA44, MLDSA65, MLDSA87} {
		jwt.RegisterSigningMethod(m.alg, func() jwt.SigningMethod { return m })
	}
}

// Alg implements jwt.SigningMethod.
func (m *MLDSAMethod) Alg() string { return m.alg }

// Sign implements jwt.SigningMethod. key must be an *mldsa.PrivateKey.
func (m *MLDSAMethod) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok || priv == nil {
		return nil, fmt.Errorf("%s needs an ML-DSA private key: %w", m.alg, jwt.ErrInvalidKeyType)
	}
	if priv.PublicKey().Parameters() != m.params {
		return nil, fmt.Errorf("%s can't sign with an %s key: %w", m.alg, priv.PublicKey().Parameters(), jwt.ErrInvalidKey)
	}
	sig, err := priv.Sign(nil, []byte(signingString), &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("%s signing failed: %w", m.alg, err)
	}
	return sig, nil
}

// Verify implements jwt.SigningMethod. key must be an *mldsa.PublicKey.
func (m *MLDSAMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub == nil {
		return fmt.Errorf("%s needs an ML-DSA public key: %w", m.alg, jwt.ErrInvalidKeyType)
	}
	if pub.Parameters() != m.params {
		return fmt.Errorf("%s can't verify with an %s key: %w", m.alg, pub.Parameters(), jwt.ErrInvalidKey)
	}
	err := mldsa.Verify(pub, []byte(signingString), sig, &mldsa.Options{})
	if err != nil {
		return errors.Join(jwt.ErrSignatureInvalid, err)
	}
	return nil
}
