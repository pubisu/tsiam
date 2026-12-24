package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	keysOnce sync.Once
	keyCache map[string]*Key
)

// One key per algorithm, shared by the tests; RSA keys are 2048 bits to keep the tests fast
func testKeys(t *testing.T) map[string]*Key {
	t.Helper()
	keysOnce.Do(func() {
		keyCache = map[string]*Key{}
		for _, alg := range Algorithms() {
			k, err := GenerateKey(alg, GenerateOptions{RSABits: 2048})
			if err != nil {
				panic(err)
			}
			keyCache[alg] = k
		}
	})
	return keyCache
}

func TestAlgorithms(t *testing.T) {
	algs := Algorithms()
	assert.Contains(t, algs, DefaultAlgorithm)
	assert.Len(t, algs, 12)
	assert.True(t, IsMLDSA("ML-DSA-65"))
	assert.False(t, IsMLDSA("RS256"))
	assert.False(t, IsMLDSA("nope"))
}

func TestKeyRoundTrip(t *testing.T) {
	for alg, k := range testKeys(t) {
		t.Run(alg, func(t *testing.T) {
			assert.Equal(t, alg, k.Algorithm())
			assert.NotEmpty(t, k.ID())
			assert.NotNil(t, k.Public())
			data, err := k.MarshalBinary()
			require.NoError(t, err)
			parsed, err := ParseKey(data)
			require.NoError(t, err)
			assert.Equal(t, k.ID(), parsed.ID())
			assert.Equal(t, k.JWK(), parsed.JWK())
		})
	}
}

func TestJWKFields(t *testing.T) {
	keys := testKeys(t)
	rs := keys["RS256"].JWK()
	assert.Equal(t, "RSA", rs.Kty)
	assert.Equal(t, "AQAB", rs.E)
	assert.NotEmpty(t, rs.N)
	for alg, crv := range map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"} {
		ec := keys[alg].JWK()
		assert.Equal(t, "EC", ec.Kty)
		assert.Equal(t, crv, ec.Crv)
		pub, ok := keys[alg].Public().(*ecdsa.PublicKey)
		require.True(t, ok)
		size := (pub.Curve.Params().BitSize + 7) / 8
		x, err := base64.RawURLEncoding.DecodeString(ec.X)
		require.NoError(t, err)
		assert.Len(t, x, size, "coordinates have the curve's full size")
	}
	ml := keys["ML-DSA-65"].JWK()
	assert.Equal(t, "AKP", ml.Kty)
	assert.NotEmpty(t, ml.Pub)
	for alg, k := range keys {
		j := k.JWK()
		assert.Equal(t, "sig", j.Use, alg)
		assert.Equal(t, alg, j.Alg)
		assert.Equal(t, k.ID(), j.Kid)
	}
}

func TestJWKPublicKey(t *testing.T) {
	keys := testKeys(t)
	for alg, k := range keys {
		pub, err := k.JWK().PublicKey()
		require.NoError(t, err, alg)
		assert.Equal(t, k.Public(), pub, alg)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // Deliberately too small
	require.NoError(t, err)
	for name, tt := range map[string]struct {
		alg    string
		mutate func(j *JWK)
		want   string
	}{
		"unknown algorithm":        {"RS256", func(j *JWK) { j.Alg = "HS256" }, "unsupported algorithm"},
		"no algorithm":             {"RS256", func(j *JWK) { j.Alg = "" }, "unsupported algorithm"},
		"RSA key for ECDSA":        {"RS256", func(j *JWK) { j.Alg = "ES256" }, "type EC"},
		"ECDSA key for RSA-PSS":    {"ES256", func(j *JWK) { j.Alg = "PS256" }, "type RSA"},
		"ECDSA key for ML-DSA":     {"ES256", func(j *JWK) { j.Alg = "ML-DSA-44" }, "type AKP"},
		"small RSA key":            {"RS256", func(j *JWK) { j.N = b64(small.N.Bytes()) }, "1024 bits"},
		"no modulus":               {"RS256", func(j *JWK) { j.N = "" }, "0 bits"},
		"malformed modulus":        {"RS256", func(j *JWK) { j.N = "!" }, "base64url"},
		"malformed exponent":       {"RS256", func(j *JWK) { j.E = "!" }, "base64url"},
		"no exponent":              {"RS256", func(j *JWK) { j.E = "" }, "exponent"},
		"exponent of 1":            {"RS256", func(j *JWK) { j.E = b64([]byte{1}) }, "exponent"},
		"even exponent":            {"RS256", func(j *JWK) { j.E = b64([]byte{1, 0, 0}) }, "exponent"},
		"huge exponent":            {"RS256", func(j *JWK) { j.E = b64([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1}) }, "exponent"},
		"another curve":            {"ES384", func(j *JWK) { j.Alg = "ES256" }, "P-256"},
		"another curve's name":     {"ES256", func(j *JWK) { j.Crv = "P-384" }, "P-256"},
		"point off its curve":      {"ES256", func(j *JWK) { j.Y = j.X }, "P-256"},
		"point at infinity":        {"ES256", func(j *JWK) { j.X, j.Y = b64(make([]byte, 32)), b64(make([]byte, 32)) }, "P-256"},
		"short coordinate":         {"ES256", func(j *JWK) { j.X = b64([]byte{1}) }, "size"},
		"malformed x":              {"ES256", func(j *JWK) { j.X = "!" }, "x isn't"},
		"malformed y":              {"ES256", func(j *JWK) { j.Y = "!" }, "y isn't"},
		"another ML-DSA parameter": {"ML-DSA-44", func(j *JWK) { j.Alg = "ML-DSA-65" }, "ML-DSA-65"},
		"malformed ML-DSA key":     {"ML-DSA-44", func(j *JWK) { j.Pub = "!" }, "base64url"},
	} {
		t.Run(name, func(t *testing.T) {
			j := keys[tt.alg].JWK()
			tt.mutate(&j)
			pub, err := j.PublicKey()
			require.ErrorContains(t, err, tt.want)
			assert.Nil(t, pub)
		})
	}
}

func TestThumbprintRFC7638(t *testing.T) {
	// Example from RFC 7638, section 3.1
	j := JWK{
		Kty: "RSA",
		E:   "AQAB",
		N: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn" +
			"64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbI" +
			"SD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	}
	tp, err := thumbprint(j)
	require.NoError(t, err)
	assert.Equal(t, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", tp)
	_, err = thumbprint(JWK{Kty: "oct"})
	require.Error(t, err)
}

func TestJWKS(t *testing.T) {
	keys := testKeys(t)
	data, err := JWKS(keys["RS256"], keys["ES256"], keys["ML-DSA-44"])
	require.NoError(t, err)
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(data, &set))
	require.Len(t, set.Keys, 3)
	for _, k := range set.Keys {
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "priv", "key"} {
			assert.NotContains(t, k, private)
		}
		assert.Equal(t, "sig", k["use"])
		assert.NotEmpty(t, k["kid"])
	}
}

func TestParseKeyErrors(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // Deliberately too small
	require.NoError(t, err)
	smallDER, err := x509.MarshalPKCS8PrivateKey(smallRSA)
	require.NoError(t, err)
	stored := func(alg string, der []byte) []byte {
		data, err := json.Marshal(storedKey{Alg: alg, Key: base64.StdEncoding.EncodeToString(der)})
		require.NoError(t, err)
		return data
	}
	tests := map[string][]byte{
		"not JSON":          []byte("nope"),
		"unknown algorithm": stored("HS256", ecDER),
		"bad base64":        []byte(`{"alg":"ES256","key":"!!"}`),
		"bad DER":           stored("ES256", []byte{1, 2, 3}),
		"wrong key type":    stored("RS256", ecDER),
		"wrong curve":       stored("ES384", ecDER),
		"small RSA key":     stored("RS256", smallDER),
		"bad ML-DSA seed":   stored("ML-DSA-65", []byte{1, 2, 3}),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKey(data)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), base64.StdEncoding.EncodeToString(ecDER)[:16])
		})
	}
}

func TestParseKeyErrorsKeepCause(t *testing.T) {
	// The cause is kept, without quoting the input
	_, err := ParseKey([]byte(`{"alg":"ES256","key":SECRETSECRET}`))
	require.ErrorContains(t, err, "invalid JSON at byte")
	assert.NotContains(t, err.Error(), "SECRET")
	assert.NotContains(t, err.Error(), "'S'")
	_, err = ParseKey([]byte(`{"alg":"ES256","key":12345}`))
	require.ErrorContains(t, err, `JSON field "key" has the wrong type`)
	assert.NotContains(t, err.Error(), "12345")
	_, err = ParseKey([]byte(`{"alg":"ES256","key":"AAAA!!!!"}`))
	require.ErrorContains(t, err, "illegal base64 data at input byte 4")
	_, err = ParseKey([]byte(`{"alg":"ES256","key":"AAAA"}`))
	require.ErrorContains(t, err, "signing key for ES256 is invalid: ")
}

func TestGenerateKeyErrors(t *testing.T) {
	_, err := GenerateKey("HS256", GenerateOptions{})
	require.Error(t, err)
	_, err = GenerateKey("RS256", GenerateOptions{RSABits: 1024})
	require.Error(t, err)
}

func TestIssueEveryAlgorithm(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for alg, k := range testKeys(t) {
		t.Run(alg, func(t *testing.T) {
			iss, err := NewIssuer(IssuerOptions{Issuer: "https://tsiam.example.ts.net", Claim: "tailscale", CallerClaim: "caller", Keys: []*Key{k}, Now: func() time.Time { return now }})
			require.NoError(t, err)
			tok, err := iss.Issue(Request{
				Subject:  "node-1",
				Audience: "sts.amazonaws.com",
				Lifetime: 5 * time.Minute,
				Identity: map[string]string{"node_id": "node-1"},
			})
			require.NoError(t, err)
			assert.Equal(t, alg, tok.Algorithm)
			assert.Equal(t, k.ID(), tok.KeyID)
			assert.Equal(t, now.Add(5*time.Minute), tok.ExpiresAt)
			parsed, err := jwt.Parse(tok.Raw, func(t *jwt.Token) (any, error) {
				return k.Public(), nil
			}, jwt.WithValidMethods([]string{alg}), jwt.WithTimeFunc(func() time.Time { return now }), jwt.WithAudience("sts.amazonaws.com"), jwt.WithIssuer("https://tsiam.example.ts.net"))
			require.NoError(t, err)
			assert.Equal(t, k.ID(), parsed.Header["kid"])
			assert.Equal(t, "JWT", parsed.Header["typ"])
			claims, ok := parsed.Claims.(jwt.MapClaims)
			require.True(t, ok)
			assert.Equal(t, "sts.amazonaws.com", claims["aud"], "aud is a string, not an array")
			assert.Equal(t, "node-1", claims["sub"])
			assert.Equal(t, tok.ID, claims["jti"])
			assert.InDelta(t, float64(now.Unix()), claims["iat"], 0)
			assert.Equal(t, map[string]any{"node_id": "node-1"}, claims["tailscale"])
		})
	}
}

func TestIssueAlgorithmSelection(t *testing.T) {
	keys := testKeys(t)
	iss, err := NewIssuer(IssuerOptions{Issuer: "https://x", Claim: "c", CallerClaim: "caller", Keys: []*Key{keys["RS256"], keys["ES256"]}})
	require.NoError(t, err)
	assert.Equal(t, []string{"RS256", "ES256"}, iss.Algorithms())
	assert.Len(t, iss.Keys(), 2)
	req := Request{Subject: "s", Audience: "a", Lifetime: time.Minute}
	tok, err := iss.Issue(req)
	require.NoError(t, err)
	assert.Equal(t, "RS256", tok.Algorithm)
	req.Algorithm = "ES256"
	tok, err = iss.Issue(req)
	require.NoError(t, err)
	assert.Equal(t, "ES256", tok.Algorithm)
	req.Algorithm = "PS256"
	_, err = iss.Issue(req)
	require.ErrorIs(t, err, ErrUnknownAlgorithm)
}

func TestIssueUniqueIDs(t *testing.T) {
	iss, err := NewIssuer(IssuerOptions{Issuer: "https://x", Claim: "c", CallerClaim: "caller", Keys: []*Key{testKeys(t)["ES256"]}})
	require.NoError(t, err)
	seen := map[string]bool{}
	for range 50 {
		tok, err := iss.Issue(Request{Subject: "s", Audience: "a", Lifetime: time.Minute})
		require.NoError(t, err)
		assert.False(t, seen[tok.ID])
		seen[tok.ID] = true
	}
}

func TestIssueCallerClaim(t *testing.T) {
	k := testKeys(t)["ES256"]
	iss, err := NewIssuer(IssuerOptions{Issuer: "https://x", Claim: "c", CallerClaim: "caller", Keys: []*Key{k}})
	require.NoError(t, err)
	assert.Equal(t, "caller", iss.CallerClaim())
	parse := func(req Request) jwt.MapClaims {
		tok, err := iss.Issue(req)
		require.NoError(t, err)
		claims := jwt.MapClaims{}
		_, err = jwt.ParseWithClaims(tok.Raw, claims, func(*jwt.Token) (any, error) { return k.Public(), nil })
		require.NoError(t, err)
		return claims
	}
	claims := parse(Request{Subject: "s", Audience: "a", Lifetime: time.Minute, Caller: map[string]string{"agent": "x"}})
	assert.Equal(t, map[string]any{"agent": "x"}, claims["caller"])
	claims = parse(Request{Subject: "s", Audience: "a", Lifetime: time.Minute})
	assert.NotContains(t, claims, "caller")
}

func TestIssueTopLevelClaims(t *testing.T) {
	k := testKeys(t)["ES256"]
	iss, err := NewIssuer(IssuerOptions{Issuer: "https://x", Claim: "node", CallerClaim: "caller", Keys: []*Key{k}})
	require.NoError(t, err)
	req := Request{Subject: "s", Audience: "a", Lifetime: time.Minute, Identity: "n", Caller: map[string]string{"team": "data"}, Nickname: "N", Scope: "x:read"}
	req.Claims = map[string]string{"team": "data"}
	tok, err := iss.Issue(req)
	require.NoError(t, err)
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(tok.Raw, claims, func(*jwt.Token) (any, error) { return k.Public(), nil })
	require.NoError(t, err)
	assert.Equal(t, "data", claims["team"])
	assert.Equal(t, map[string]any{"team": "data"}, claims["caller"], "it stays in the caller claim")
	for _, name := range []string{"iss", "sub", "aud", "iat", "nbf", "exp", "jti", "node", "caller", "nickname", "scope"} {
		req.Claims = map[string]string{name: "forged"}
		_, err = iss.Issue(req)
		require.ErrorContains(t, err, "already has the claim", name)
	}
}

// A WAG has its own typ header, and a nickname when the request has one; other tokens are JWTs without one
func TestIssueTypeAndNickname(t *testing.T) {
	k := testKeys(t)["ES256"]
	iss, err := NewIssuer(IssuerOptions{Issuer: "https://x", Claim: "c", CallerClaim: "caller", Keys: []*Key{k}})
	require.NoError(t, err)
	parse := func(req Request) *jwt.Token {
		tok, err := iss.Issue(req)
		require.NoError(t, err)
		parsed, err := jwt.Parse(tok.Raw, func(*jwt.Token) (any, error) { return k.Public(), nil })
		require.NoError(t, err)
		return parsed
	}
	wag := parse(Request{Subject: "s", Audience: "https://as.example.com", Lifetime: time.Minute, Type: TypeWAG, Nickname: "Researcher", Scope: "metrics:read logs:read"})
	assert.Equal(t, "oauth-wag+jwt", wag.Header["typ"])
	claims, ok := wag.Claims.(jwt.MapClaims)
	require.True(t, ok)
	assert.Equal(t, "Researcher", claims["nickname"])
	assert.Equal(t, "metrics:read logs:read", claims["scope"])
	plain := parse(Request{Subject: "s", Audience: "a", Lifetime: time.Minute})
	assert.Equal(t, "JWT", plain.Header["typ"])
	claims, ok = plain.Claims.(jwt.MapClaims)
	require.True(t, ok)
	assert.NotContains(t, claims, "nickname")
	assert.NotContains(t, claims, "scope")
}

func TestIssueErrors(t *testing.T) {
	iss, err := NewIssuer(IssuerOptions{Issuer: "https://x", Claim: "c", CallerClaim: "caller", Keys: []*Key{testKeys(t)["ES256"]}})
	require.NoError(t, err)
	for name, req := range map[string]Request{
		"no subject":  {Audience: "a", Lifetime: time.Minute},
		"no audience": {Subject: "s", Lifetime: time.Minute},
		"no lifetime": {Subject: "s", Audience: "a"},
	} {
		_, err := iss.Issue(req)
		assert.Error(t, err, name)
	}
}

func TestNewIssuerErrors(t *testing.T) {
	k := testKeys(t)["ES256"]
	for name, opts := range map[string]IssuerOptions{
		"no issuer":       {Claim: "c", CallerClaim: "caller", Keys: []*Key{k}},
		"no claim":        {Issuer: "https://x", Keys: []*Key{k}},
		"no keys":         {Issuer: "https://x", Claim: "c", CallerClaim: "caller"},
		"no caller claim": {Issuer: "https://x", Claim: "c", Keys: []*Key{k}},
		"same claims":     {Issuer: "https://x", Claim: "c", CallerClaim: "c", Keys: []*Key{k}},
		"duplicate algs":  {Issuer: "https://x", Claim: "c", CallerClaim: "caller", Keys: []*Key{k, k}},
	} {
		_, err := NewIssuer(opts)
		assert.Error(t, err, name)
	}
}

func TestMLDSAMethodKeyChecks(t *testing.T) {
	keys := testKeys(t)
	_, err := MLDSA65.Sign("x", keys["ES256"].priv)
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)
	_, err = MLDSA65.Sign("x", keys["ML-DSA-44"].priv)
	require.ErrorIs(t, err, jwt.ErrInvalidKey)
	sig, err := MLDSA65.Sign("x", keys["ML-DSA-65"].priv)
	require.NoError(t, err)
	require.NoError(t, MLDSA65.Verify("x", sig, keys["ML-DSA-65"].Public()))
	require.ErrorIs(t, MLDSA65.Verify("y", sig, keys["ML-DSA-65"].Public()), jwt.ErrSignatureInvalid)
	require.ErrorIs(t, MLDSA65.Verify("x", sig, keys["ML-DSA-44"].Public()), jwt.ErrInvalidKey)
	require.ErrorIs(t, MLDSA65.Verify("x", sig, "nope"), jwt.ErrInvalidKeyType)
	assert.True(t, strings.HasPrefix(MLDSA65.Alg(), "ML-DSA"))
}
