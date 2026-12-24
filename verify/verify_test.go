package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/oidc"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/verify"
)

const audience = "https://api.example.com"

var testNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

var identity = signing.Identity{
	NodeID:    "nWEB",
	NodeName:  "web.example.ts.net",
	Host:      "web",
	Tailnet:   "example.ts.net",
	Addresses: []string{"100.64.1.1", "fd7a:115c:a1e0::1"},
	User:      "alice@example.com",
}

// One key per algorithm, shared by the tests; RSA keys are 2048 bits to keep the tests fast
var testKeys = sync.OnceValues(func() (map[string]*signing.Key, error) {
	keys := map[string]*signing.Key{}
	for _, alg := range signing.Algorithms() {
		key, err := signing.GenerateKey(alg, signing.GenerateOptions{RSABits: 2048})
		if err != nil {
			return nil, err
		}
		keys[alg] = key
	}
	return keys, nil
})

func testKey(t *testing.T, alg string) *signing.Key {
	t.Helper()
	keys, err := testKeys()
	require.NoError(t, err)
	return keys[alg]
}

func newKey(t *testing.T) *signing.Key {
	t.Helper()
	key, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	return key
}

// Stands in for tsiam: it signs tokens with its issuer, and serves its documents
type fakeTsiam struct {
	url         string
	client      *http.Client
	claim       string
	callerClaim string
	now         time.Time
	// Requests for each document
	discoveries atomic.Int32
	keySets     atomic.Int32

	mu   sync.Mutex
	docs oidc.Documents
	// Answers in place of the documents, when set
	override http.HandlerFunc
}

func newTsiam(t *testing.T, keys ...*signing.Key) *fakeTsiam {
	t.Helper()
	ts := &fakeTsiam{claim: config.DefaultClaim, callerClaim: config.DefaultCallerClaim, now: testNow}
	srv := httptest.NewTLSServer(ts)
	t.Cleanup(srv.Close)
	ts.url, ts.client = srv.URL, srv.Client()
	ts.publish(t, keys...)
	return ts
}

func (ts *fakeTsiam) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ts.mu.Lock()
	docs, override := ts.docs, ts.override
	ts.mu.Unlock()
	body := docs.Discovery
	switch r.URL.Path {
	case oidc.DiscoveryPath:
		ts.discoveries.Add(1)
	case oidc.JWKSPath:
		ts.keySets.Add(1)
		body = docs.JWKS
	default:
		http.NotFound(w, r)
		return
	}
	if override != nil {
		override(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, err := w.Write(body)
	if err != nil {
		panic(err)
	}
}

// Replaces the published keys
func (ts *fakeTsiam) publish(t *testing.T, keys ...*signing.Key) {
	t.Helper()
	docs, err := oidc.Build(ts.url, []string{ts.claim, ts.callerClaim}, keys)
	require.NoError(t, err)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.docs = docs
}

// Adds a JWK to the published keys, changed by mutate
func (ts *fakeTsiam) publishJWK(t *testing.T, jwk signing.JWK, mutate func(members map[string]any)) {
	t.Helper()
	data, err := json.Marshal(jwk)
	require.NoError(t, err)
	var members map[string]any
	require.NoError(t, json.Unmarshal(data, &members))
	if mutate != nil {
		mutate(members)
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	var set map[string][]any
	require.NoError(t, json.Unmarshal(ts.docs.JWKS, &set))
	set["keys"] = append([]any{members}, set["keys"]...)
	ts.docs.JWKS, err = json.Marshal(set)
	require.NoError(t, err)
}

func (ts *fakeTsiam) answer(h http.HandlerFunc) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.override = h
}

func (ts *fakeTsiam) verifier() *verify.Verifier {
	return &verify.Verifier{Issuer: ts.url, Audience: audience, HTTP: ts.client, Now: func() time.Time { return ts.now }}
}

// Issues a token as tsiam does
func (ts *fakeTsiam) issue(t *testing.T, key *signing.Key, mutate func(req *signing.Request)) string {
	t.Helper()
	issuer, err := signing.NewIssuer(signing.IssuerOptions{
		Issuer:      ts.url,
		Claim:       ts.claim,
		CallerClaim: ts.callerClaim,
		Keys:        []*signing.Key{key},
		Now:         func() time.Time { return ts.now },
	})
	require.NoError(t, err)
	req := signing.Request{Subject: "nWEB", Audience: audience, Lifetime: 5 * time.Minute, Identity: identity}
	if mutate != nil {
		mutate(&req)
	}
	tok, err := issuer.Issue(req)
	require.NoError(t, err)
	return tok.Raw
}

func asWAG(req *signing.Request) {
	req.Type = signing.TypeWAG
	req.Nickname = "Researcher"
	req.Scope = "metrics:read logs:read"
}

// Changes a token that tsiam issued, and signs it again with its key: for tokens that tsiam doesn't issue
func resign(t *testing.T, raw string, key *signing.Key, mutate func(header map[string]any, claims jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{}
	tok, _, err := jwt.NewParser(jwt.WithJSONNumber()).ParseUnverified(raw, claims)
	require.NoError(t, err)
	mutate(tok.Header, claims)
	alg, ok := tok.Header["alg"].(string)
	require.True(t, ok)
	changed := &jwt.Token{Header: tok.Header, Claims: claims, Method: jwt.GetSigningMethod(alg)}
	signed, err := changed.SignedString(privateKey(t, key))
	require.NoError(t, err)
	return signed
}

func privateKey(t *testing.T, key *signing.Key) any {
	t.Helper()
	data, err := key.MarshalBinary()
	require.NoError(t, err)
	var stored struct {
		Key []byte `json:"key"`
	}
	require.NoError(t, json.Unmarshal(data, &stored))
	priv, err := x509.ParsePKCS8PrivateKey(stored.Key)
	require.NoError(t, err)
	return priv
}

func TestVerify(t *testing.T) {
	for _, alg := range signing.Algorithms() {
		t.Run(alg, func(t *testing.T) {
			key := testKey(t, alg)
			ts := newTsiam(t, key)
			tok, err := ts.verifier().Verify(t.Context(), ts.issue(t, key, nil))
			require.NoError(t, err)
			assert.NotEmpty(t, tok.ID)
			tok.ID = ""
			assert.Equal(t, &verify.Token{
				Subject:   "nWEB",
				Audience:  audience,
				Algorithm: alg,
				KeyID:     key.ID(),
				IssuedAt:  testNow,
				NotBefore: testNow,
				ExpiresAt: testNow.Add(5 * time.Minute),
				Node: verify.Node{
					ID:        "nWEB",
					Name:      "web.example.ts.net",
					Host:      "web",
					Tailnet:   "example.ts.net",
					User:      "alice@example.com",
					Addresses: []netip.Addr{netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
				},
			}, tok)
		})
	}
}

func TestVerifyClaimNames(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	ts.claim, ts.callerClaim = "node", "workload"
	raw := ts.issue(t, key, func(req *signing.Request) {
		req.Identity = signing.Identity{NodeID: "nCI", Tags: []string{"tag:ci"}}
		req.Caller = map[string]string{"job": "nightly"}
	})
	v := ts.verifier()
	v.Claim, v.CallerClaim = "node", "workload"
	tok, err := v.Verify(t.Context(), raw)
	require.NoError(t, err)
	assert.Equal(t, verify.Node{ID: "nCI", Tags: []string{"tag:ci"}}, tok.Node)
	assert.Equal(t, map[string]string{"job": "nightly"}, tok.Caller)
	_, err = ts.verifier().Verify(t.Context(), raw)
	require.ErrorIs(t, err, verify.ErrInvalid, "under the default names")
}

func TestVerifyWAG(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	v := ts.verifier()
	v.Profile = verify.ProfileWAG
	tok, err := v.Verify(t.Context(), ts.issue(t, key, asWAG))
	require.NoError(t, err)
	assert.Equal(t, "Researcher", tok.Nickname)
	assert.Equal(t, "metrics:read logs:read", tok.Scope)
	assert.Equal(t, "nWEB", tok.Node.ID)
	tok, err = v.Verify(t.Context(), ts.issue(t, key, func(req *signing.Request) { req.Type = signing.TypeWAG }))
	require.NoError(t, err)
	assert.Empty(t, tok.Nickname)
	assert.Empty(t, tok.Scope)
}

func TestVerifyTimes(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	raw := ts.issue(t, key, nil)
	for _, tt := range []struct {
		name   string
		now    time.Duration
		leeway time.Duration
		valid  bool
	}{
		{"a minute early", -time.Minute, 0, true},
		{"over a minute early", -time.Minute - time.Second, 0, false},
		{"early by a longer leeway", -2 * time.Minute, 2 * time.Minute, true},
		{"just before a minute after it expired", 6*time.Minute - time.Nanosecond, 0, true},
		{"a minute after it expired", 6 * time.Minute, 0, false},
		{"expired by a shorter leeway", 5*time.Minute + time.Second, time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := ts.verifier()
			v.Leeway = tt.leeway
			v.Now = func() time.Time { return testNow.Add(tt.now) }
			_, err := v.Verify(t.Context(), raw)
			if tt.valid {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, verify.ErrInvalid)
		})
	}
	longest := ts.issue(t, key, func(req *signing.Request) { req.Lifetime = signing.MaxTTL })
	_, err := ts.verifier().Verify(t.Context(), longest)
	require.NoError(t, err)
}

func TestVerifyRefuses(t *testing.T) {
	key, rsaKey := newKey(t), testKey(t, "RS256")
	ts := newTsiam(t, key, rsaKey)
	raw := ts.issue(t, key, nil)
	// Tokens that tsiam wouldn't issue, but with a valid signature
	claims := func(mutate func(claims jwt.MapClaims)) func(t *testing.T) string {
		return func(t *testing.T) string {
			return resign(t, raw, key, func(_ map[string]any, claims jwt.MapClaims) { mutate(claims) })
		}
	}
	header := func(name string, value any) func(t *testing.T) string {
		return func(t *testing.T) string {
			return resign(t, raw, key, func(header map[string]any, _ jwt.MapClaims) { header[name] = value })
		}
	}
	issue := func(key *signing.Key, mutate func(req *signing.Request)) func(t *testing.T) string {
		return func(t *testing.T) string { return ts.issue(t, key, mutate) }
	}
	hmac := func(secret []byte) func(t *testing.T) string {
		return func(t *testing.T) string {
			forged := jwt.NewWithClaims(jwt.SigningMethodHS256, unverified(t, raw))
			forged.Header["kid"] = rsaKey.ID()
			signed, err := forged.SignedString(secret)
			require.NoError(t, err)
			return signed
		}
	}
	der, err := x509.MarshalPKIXPublicKey(rsaKey.Public())
	require.NoError(t, err)
	at := func(d time.Duration) int64 { return testNow.Add(d).Unix() }
	for _, tt := range []struct {
		name    string
		profile string
		token   func(t *testing.T) string
		want    string
	}{
		{"empty", "", func(*testing.T) string { return "" }, "malformed"},
		{"not a token", "", func(*testing.T) string { return "a.b.c" }, "malformed"},
		{"another payload", "", func(t *testing.T) string {
			parts, other := strings.Split(raw, "."), strings.Split(ts.issue(t, key, nil), ".")
			return parts[0] + "." + other[1] + "." + parts[2]
		}, "signature is invalid"},
		{"signed by another key", "", func(t *testing.T) string {
			return resign(t, raw, newKey(t), func(map[string]any, jwt.MapClaims) {})
		}, "signature is invalid"},
		{"alg none", "", func(t *testing.T) string {
			forged := jwt.NewWithClaims(jwt.SigningMethodNone, unverified(t, raw))
			forged.Header["kid"] = key.ID()
			signed, err := forged.SignedString(jwt.UnsafeAllowNoneSignatureType)
			require.NoError(t, err)
			return signed
		}, "signing method none"},
		{"HS256 with the RSA public key", "", hmac(der), "signing method HS256"},
		{"HS256 with the RSA public key in PEM", "", hmac(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "signing method HS256"},
		{"another alg than its key's", "", func(t *testing.T) string {
			return resign(t, ts.issue(t, rsaKey, nil), rsaKey, func(header map[string]any, _ jwt.MapClaims) { header["alg"] = "PS256" })
		}, "its key is for RS256"},
		{"another type", "", header("typ", "at+jwt"), "typ"},
		{"a typ that isn't a string", "", header("typ", []string{"JWT"}), "typ"},
		{"critical header", "", header("crit", []string{"exp"}), "crit"},
		{"no kid", "", func(t *testing.T) string {
			return resign(t, raw, key, func(header map[string]any, _ jwt.MapClaims) { delete(header, "kid") })
		}, "kid"},
		{"a WAG under the default profile", "", issue(key, asWAG), "workload authorization grant"},
		{"a token under wag", verify.ProfileWAG, issue(key, nil), "typ"},
		{"a token without a type under wag", verify.ProfileWAG, func(t *testing.T) string {
			return resign(t, raw, key, func(header map[string]any, _ jwt.MapClaims) { delete(header, "typ") })
		}, "typ"},
		{"another issuer", "", claims(func(c jwt.MapClaims) { c["iss"] = "https://other.example.com" }), "iss"},
		{"an issuer with a slash", "", claims(func(c jwt.MapClaims) { c["iss"] = ts.url + "/" }), "iss"},
		{"no issuer", "", claims(func(c jwt.MapClaims) { delete(c, "iss") }), "iss"},
		{"another audience", "", issue(key, func(req *signing.Request) { req.Audience = "sts.amazonaws.com" }), "aud"},
		{"a list of audiences", "", claims(func(c jwt.MapClaims) { c["aud"] = []string{audience} }), "aud isn't a single string"},
		{"no audience", "", claims(func(c jwt.MapClaims) { delete(c, "aud") }), "aud"},
		{"expired", "", claims(func(c jwt.MapClaims) {
			c["iat"], c["nbf"], c["exp"] = at(-time.Hour), at(-time.Hour), at(-2*time.Minute)
		}), "expired"},
		{"nbf in the future", "", claims(func(c jwt.MapClaims) { c["nbf"] = at(2 * time.Minute) }), "nbf"},
		{"nbf too far for a time", "", claims(func(c jwt.MapClaims) { c["nbf"] = json.Number("9223372036854775807") }), "nbf"},
		{"iat in the future", "", claims(func(c jwt.MapClaims) { c["iat"] = at(2 * time.Minute) }), "iat"},
		{"exp too far for a time", "", claims(func(c jwt.MapClaims) { c["exp"] = json.Number("9223372036854775807") }), "lives longer than 1h"},
		{"exp before iat", "", claims(func(c jwt.MapClaims) { c["exp"] = at(-time.Second) }), "expires before"},
		{"no exp", "", claims(func(c jwt.MapClaims) { delete(c, "exp") }), "no exp"},
		{"no iat", "", claims(func(c jwt.MapClaims) { delete(c, "iat") }), "no iat"},
		{"no nbf", "", claims(func(c jwt.MapClaims) { delete(c, "nbf") }), "no nbf"},
		{"exp as a string", "", claims(func(c jwt.MapClaims) { c["exp"] = "1798113900" }), "no exp"},
		{"negative iat", "", claims(func(c jwt.MapClaims) { c["iat"] = -5 }), "iat isn't a time"},
		{"a token over an hour", "", issue(key, func(req *signing.Request) { req.Lifetime = signing.MaxTTL + time.Second }), "lives longer than 1h"},
		{"a WAG over five minutes", verify.ProfileWAG, issue(key, func(req *signing.Request) {
			asWAG(req)
			req.Lifetime = signing.MaxWAGLifetime + time.Second
		}), "lives longer than 5m"},
		{"no subject", "", claims(func(c jwt.MapClaims) { delete(c, "sub") }), "no sub"},
		{"empty subject", "", claims(func(c jwt.MapClaims) { c["sub"] = "" }), "no sub"},
		{"no jti", "", claims(func(c jwt.MapClaims) { delete(c, "jti") }), "no jti"},
		{"no identity claim", "", claims(func(c jwt.MapClaims) { delete(c, config.DefaultClaim) }), "identity claim"},
		{"identity claim without a node ID", "", issue(key, func(req *signing.Request) { req.Identity = signing.Identity{Host: "web"} }), "node_id"},
		{"identity claim that's a string", "", issue(key, func(req *signing.Request) { req.Identity = "nWEB" }), "identity claim"},
		{"identity claim with a bad address", "", issue(key, func(req *signing.Request) {
			req.Identity = signing.Identity{NodeID: "nWEB", Addresses: []string{"web"}}
		}), "address"},
		{"caller claim that's a string", "", claims(func(c jwt.MapClaims) { c[config.DefaultCallerClaim] = "x" }), "caller claim"},
		{"caller claim that's null", "", claims(func(c jwt.MapClaims) { c[config.DefaultCallerClaim] = nil }), "caller claim"},
		{"caller claim with a number", "", claims(func(c jwt.MapClaims) { c[config.DefaultCallerClaim] = map[string]any{"run": 42} }), "caller claim"},
		{"scope that's a list", verify.ProfileWAG, func(t *testing.T) string {
			return resign(t, ts.issue(t, key, asWAG), key, func(_ map[string]any, c jwt.MapClaims) { c["scope"] = []string{"logs:read"} })
		}, "scope"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := ts.verifier()
			v.Profile = tt.profile
			token := tt.token(t)
			tok, err := v.Verify(t.Context(), token)
			assert.Nil(t, tok)
			require.ErrorIs(t, err, verify.ErrInvalid)
			require.NotErrorIs(t, err, verify.ErrUnavailable)
			require.ErrorContains(t, err, tt.want)
			for _, part := range strings.Split(token, ".") {
				if len(part) > 1 {
					assert.NotContains(t, err.Error(), part)
				}
			}
		})
	}
	t.Run("not a canonical signature", func(t *testing.T) {
		// The last character of a 64-byte signature has four bits that say nothing
		last := raw[len(raw)-1]
		i := strings.IndexByte(base64URL, last)
		require.NotEqual(t, -1, i)
		_, err := ts.verifier().Verify(t.Context(), raw[:len(raw)-1]+string(base64URL[i+1]))
		require.ErrorIs(t, err, verify.ErrInvalid)
	})
}

const base64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func unverified(t *testing.T, raw string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser(jwt.WithJSONNumber()).ParseUnverified(raw, claims)
	require.NoError(t, err)
	return claims
}

// tsiam always writes a typ, but a token without one passes, as the header is optional
func TestVerifyWithoutType(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	raw := resign(t, ts.issue(t, key, nil), key, func(header map[string]any, _ jwt.MapClaims) { delete(header, "typ") })
	_, err := ts.verifier().Verify(t.Context(), raw)
	require.NoError(t, err)
}

func TestVerifierFields(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	raw := ts.issue(t, key, nil)
	issuer := func(url string) func(v *verify.Verifier) { return func(v *verify.Verifier) { v.Issuer = url } }
	for name, mutate := range map[string]func(v *verify.Verifier){
		"no issuer":                     issuer(""),
		"issuer not a URL":              issuer("https://exa mple.com"),
		"issuer without https":          issuer("oidc.example.com"),
		"http issuer":                   issuer("http://oidc.example.com"),
		"issuer with a slash":           issuer(ts.url + "/"),
		"issuer with a query":           issuer(ts.url + "?x=1"),
		"issuer with an empty fragment": issuer(ts.url + "#"),
		"issuer with credentials":       issuer("https://user:hunter2@oidc.example.com"),
		"no audience":                   func(v *verify.Verifier) { v.Audience = "" },
		"unknown profile":               func(v *verify.Verifier) { v.Profile = "WAG" },
		"negative leeway":               func(v *verify.Verifier) { v.Leeway = -time.Second },
		"one name for both claims":      func(v *verify.Verifier) { v.CallerClaim = config.DefaultClaim },
	} {
		t.Run(name, func(t *testing.T) {
			v := ts.verifier()
			mutate(v)
			_, err := v.Verify(t.Context(), raw)
			require.Error(t, err)
			require.NotErrorIs(t, err, verify.ErrInvalid)
			require.NotErrorIs(t, err, verify.ErrUnavailable)
			assert.NotContains(t, err.Error(), "hunter2")
		})
	}
	assert.Zero(t, ts.discoveries.Load())
}

func TestLoopbackIssuer(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	srv := httptest.NewServer(ts)
	t.Cleanup(srv.Close)
	ts.url, ts.client = srv.URL, nil
	ts.publish(t, key)
	_, err := ts.verifier().Verify(t.Context(), ts.issue(t, key, nil))
	require.NoError(t, err)
}

func TestOurs(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	raw := ts.issue(t, key, nil)
	parts := strings.Split(raw, ".")
	segment := func(s string) string { return "x." + base64.RawURLEncoding.EncodeToString([]byte(s)) + ".x" }
	for name, tt := range map[string]struct {
		raw  string
		want bool
	}{
		"a token":               {raw, true},
		"a WAG":                 {ts.issue(t, key, asWAG), true},
		"another audience":      {ts.issue(t, key, func(req *signing.Request) { req.Audience = "other" }), true},
		"forged":                {parts[0] + "." + parts[1] + ".AAAA", true},
		"unknown algorithm":     {"e30." + parts[1] + ".", true},
		"with something added":  {raw + ".x", true},
		"without its signature": {parts[0] + "." + parts[1], true},
		"another issuer":        {segment(`{"iss":"https://other.example.com"}`), false},
		"issuer in uppercase":   {segment(`{"ISS":"` + ts.url + `"}`), false},
		"issuer not a string":   {segment(`{"iss":["` + ts.url + `"]}`), false},
		"no issuer":             {segment(`{}`), false},
		"not an object":         {segment(`null`), false},
		"not JSON":              {segment(`nope`), false},
		"not base64":            {"x.!.x", false},
		"an opaque token":       {"sk-ant-abc", false},
		"empty":                 {"", false},
	} {
		assert.Equal(t, tt.want, ts.verifier().Ours(tt.raw), name)
	}
	assert.False(t, (&verify.Verifier{}).Ours(segment(`{"iss":""}`)), "a Verifier without an issuer")
	assert.Zero(t, ts.discoveries.Load())
}

func TestKeysUnavailable(t *testing.T) {
	key := newKey(t)
	for _, tt := range []struct {
		name   string
		answer func(ts *fakeTsiam) http.HandlerFunc
		want   string
	}{
		{"server error", func(*fakeTsiam) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
		}, "500"},
		{"not JSON", func(*fakeTsiam) http.HandlerFunc { return body(`<html>`) }, "JSON"},
		{"discovery for another issuer", func(ts *fakeTsiam) http.HandlerFunc {
			return body(`{"issuer":"https://other.example.com","jwks_uri":"` + ts.url + oidc.JWKSPath + `"}`)
		}, "another issuer"},
		{"jwks_uri on another host", func(ts *fakeTsiam) http.HandlerFunc {
			return body(`{"issuer":"` + ts.url + `","jwks_uri":"https://other.example.com/.well-known/jwks.json"}`)
		}, "origin"},
		{"jwks_uri on another port", func(ts *fakeTsiam) http.HandlerFunc {
			return body(`{"issuer":"` + ts.url + `","jwks_uri":"https://127.0.0.1/.well-known/jwks.json"}`)
		}, "origin"},
		{"jwks_uri over http", func(ts *fakeTsiam) http.HandlerFunc {
			return body(`{"issuer":"` + ts.url + `","jwks_uri":"` + strings.Replace(ts.url, "https", "http", 1) + oidc.JWKSPath + `"}`)
		}, "origin"},
		{"no jwks_uri", func(ts *fakeTsiam) http.HandlerFunc { return body(`{"issuer":"` + ts.url + `"}`) }, "origin"},
		{"redirect", func(ts *fakeTsiam) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				ts.answer(nil)
				http.Redirect(w, r, ts.url+oidc.DiscoveryPath, http.StatusFound)
			}
		}, "302"},
		{"oversized", func(ts *fakeTsiam) http.HandlerFunc {
			return body(`{"issuer":"` + ts.url + `","jwks_uri":"` + ts.url + oidc.JWKSPath + `","x":"` + strings.Repeat("x", 1<<20) + `"}`)
		}, "1048576 bytes"},
		{"JWKS without keys", func(ts *fakeTsiam) http.HandlerFunc { return ts.jwks(`{}`) }, "keys"},
		{"empty JWKS", func(ts *fakeTsiam) http.HandlerFunc { return ts.jwks(`{"keys":[]}`) }, "no key that can be used"},
		{"oversized JWKS", func(ts *fakeTsiam) http.HandlerFunc {
			return ts.jwks(`{"keys":[],"x":"` + strings.Repeat("x", 1<<20) + `"}`)
		}, "1048576 bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := newTsiam(t, key)
			ts.answer(tt.answer(ts))
			v, raw := ts.verifier(), ts.issue(t, key, nil)
			_, err := v.Verify(t.Context(), raw)
			require.ErrorIs(t, err, verify.ErrUnavailable)
			require.NotErrorIs(t, err, verify.ErrInvalid)
			require.ErrorContains(t, err, tt.want)
			assert.NotContains(t, err.Error(), raw)
			// The next fetch waits for a minute, and then works
			ts.answer(nil)
			fetches := ts.discoveries.Load()
			_, err = v.Verify(t.Context(), raw)
			require.ErrorIs(t, err, verify.ErrUnavailable)
			assert.Equal(t, fetches, ts.discoveries.Load())
			ts.now = ts.now.Add(time.Minute)
			_, err = v.Verify(t.Context(), raw)
			require.NoError(t, err)
		})
	}
}

func body(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte(s))
		// The verifier stops reading an oversized response
		if err != nil && len(s) < 1<<20 {
			panic(err)
		}
	}
}

// Answers with another JWKS, and the real discovery document
func (ts *fakeTsiam) jwks(jwks string) http.HandlerFunc {
	discovery := string(ts.docs.Discovery)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == oidc.JWKSPath {
			body(jwks)(w, r)
			return
		}
		body(discovery)(w, r)
	}
}

// A key that can't be used is skipped, and the others still work
func TestUnusableKeys(t *testing.T) {
	good, bad := newKey(t), newKey(t)
	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // Deliberately too small
	require.NoError(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	for _, tt := range []struct {
		name   string
		jwk    signing.JWK
		mutate func(members map[string]any)
		want   string
	}{
		{"weak RSA key", signing.JWK{Kty: "RSA", Kid: "weak", Use: "sig", Alg: "RS256", N: b64(weak.N.Bytes()), E: b64(big.NewInt(int64(weak.E)).Bytes())}, nil, "1024 bits"},
		{"point off its curve", bad.JWK(), func(m map[string]any) { m["y"] = m["x"] }, "P-256"},
		{"for encryption", bad.JWK(), func(m map[string]any) { m["use"] = "enc" }, "use"},
		{"without a use", bad.JWK(), func(m map[string]any) { delete(m, "use") }, "use"},
		{"unsupported alg", bad.JWK(), func(m map[string]any) { m["alg"] = "HS256" }, "unsupported algorithm"},
		{"alg of another type", bad.JWK(), func(m map[string]any) { m["alg"] = "RS256" }, "type RSA"},
		{"malformed", bad.JWK(), func(m map[string]any) { m["x"] = 1 }, "JWK"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := newTsiam(t, good)
			ts.publishJWK(t, tt.jwk, tt.mutate)
			v := ts.verifier()
			_, err := v.Verify(t.Context(), ts.issue(t, good, nil))
			require.NoError(t, err)
			raw := ts.issue(t, bad, nil)
			if tt.jwk.Kid == "weak" {
				forged := jwt.NewWithClaims(jwt.SigningMethodRS256, unverified(t, raw))
				forged.Header["kid"] = "weak"
				raw, err = forged.SignedString(weak)
				require.NoError(t, err)
			}
			_, err = v.Verify(t.Context(), raw)
			require.ErrorIs(t, err, verify.ErrInvalid)
			require.ErrorContains(t, err, "its key can't be used")
			require.ErrorContains(t, err, tt.want)
			for _, member := range []string{tt.jwk.N, tt.jwk.X, tt.jwk.Y} {
				if member != "" {
					assert.NotContains(t, err.Error(), member)
				}
			}
		})
	}
}

func TestRotation(t *testing.T) {
	first, second := newKey(t), newKey(t)
	ts := newTsiam(t, first)
	v := ts.verifier()
	fetches := func(want int32) {
		t.Helper()
		assert.Equal(t, want, ts.discoveries.Load())
		assert.Equal(t, want, ts.keySets.Load())
	}
	for range 3 {
		_, err := v.Verify(t.Context(), ts.issue(t, first, nil))
		require.NoError(t, err)
	}
	fetches(1)
	// tsiam keeps the first key for a while after a rotation
	ts.publish(t, second, first)
	_, err := v.Verify(t.Context(), ts.issue(t, second, nil))
	require.NoError(t, err, "a fetch finds the new key, right after the first fetch")
	fetches(2)
	_, err = v.Verify(t.Context(), ts.issue(t, first, nil))
	require.NoError(t, err)
	// Another unknown key within a minute doesn't cause a fetch, even if it's published
	third := newKey(t)
	ts.publish(t, third, second)
	ts.now = ts.now.Add(59 * time.Second)
	_, err = v.Verify(t.Context(), ts.issue(t, third, nil))
	require.ErrorIs(t, err, verify.ErrInvalid)
	require.ErrorContains(t, err, "JWKS")
	fetches(2)
	ts.now = ts.now.Add(time.Second)
	_, err = v.Verify(t.Context(), ts.issue(t, third, nil))
	require.NoError(t, err)
	fetches(3)
	// That fetch dropped the first key, which tsiam retired
	_, err = v.Verify(t.Context(), ts.issue(t, first, nil))
	require.ErrorIs(t, err, verify.ErrInvalid)
	fetches(3)
}

func TestUnknownKeyFirst(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	v := ts.verifier()
	for range 3 {
		_, err := v.Verify(t.Context(), ts.issue(t, newKey(t), nil))
		require.ErrorIs(t, err, verify.ErrInvalid)
	}
	assert.Equal(t, int32(1), ts.discoveries.Load(), "one fetch, though it's the first")
	_, err := v.Verify(t.Context(), ts.issue(t, key, nil))
	require.NoError(t, err)
	// Another issuer's tokens don't cause fetches
	ts.now = ts.now.Add(time.Minute)
	other := resign(t, ts.issue(t, newKey(t), nil), newKey(t), func(_ map[string]any, c jwt.MapClaims) { c["iss"] = "https://other.example.com" })
	_, err = v.Verify(t.Context(), other)
	require.ErrorIs(t, err, verify.ErrInvalid)
	assert.Equal(t, int32(1), ts.discoveries.Load())
}

func TestHourlyRefresh(t *testing.T) {
	first, second := newKey(t), newKey(t)
	ts := newTsiam(t, first)
	v := ts.verifier()
	_, err := v.Verify(t.Context(), ts.issue(t, first, nil))
	require.NoError(t, err)
	ts.publish(t, second)
	ts.now = ts.now.Add(time.Hour - time.Second)
	_, err = v.Verify(t.Context(), ts.issue(t, first, nil))
	require.NoError(t, err)
	assert.Equal(t, int32(1), ts.discoveries.Load())
	ts.now = ts.now.Add(time.Second)
	_, err = v.Verify(t.Context(), ts.issue(t, first, nil))
	require.ErrorIs(t, err, verify.ErrInvalid, "the refresh drops the retired key before it's used")
	assert.Equal(t, int32(2), ts.discoveries.Load())
}

func TestOutage(t *testing.T) {
	key := newKey(t)
	ts := newTsiam(t, key)
	v := ts.verifier()
	_, err := v.Verify(t.Context(), ts.issue(t, key, nil))
	require.NoError(t, err)
	ts.answer(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	for range 5 {
		ts.now = ts.now.Add(time.Hour)
		_, err = v.Verify(t.Context(), ts.issue(t, key, nil))
		require.NoError(t, err, "known keys are kept")
	}
	assert.Equal(t, int32(6), ts.discoveries.Load())
	// Another key may be a new one of tsiam's, so a token signed with it isn't known to be bad
	_, err = v.Verify(t.Context(), ts.issue(t, newKey(t), nil))
	require.ErrorIs(t, err, verify.ErrUnavailable)
	require.NotErrorIs(t, err, verify.ErrInvalid)
	require.ErrorContains(t, err, "500", "why the key isn't known")
}

// Answers a path with an error, and other requests with the discovery document
func (ts *fakeTsiam) failing(path string) http.HandlerFunc {
	discovery := string(ts.docs.Discovery)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body(discovery)(w, r)
	}
}

// tsiam restarts with a new key while its documents can't be fetched
func TestNewKeyDuringOutage(t *testing.T) {
	for name, path := range map[string]string{"discovery document": oidc.DiscoveryPath, "JWKS": oidc.JWKSPath} {
		t.Run(name, func(t *testing.T) {
			first, second := newKey(t), newKey(t)
			ts := newTsiam(t, first)
			v := ts.verifier()
			passes := func(key *signing.Key, discoveries int32) {
				t.Helper()
				_, err := v.Verify(t.Context(), ts.issue(t, key, nil))
				require.NoError(t, err)
				assert.Equal(t, discoveries, ts.discoveries.Load())
			}
			fails := func(key *signing.Key, want error, not error, message string, discoveries int32) {
				t.Helper()
				raw := ts.issue(t, key, nil)
				_, err := v.Verify(t.Context(), raw)
				require.ErrorIs(t, err, want)
				require.NotErrorIs(t, err, not)
				require.ErrorContains(t, err, message)
				for _, secret := range append(strings.Split(raw, "."), key.JWK().X, key.JWK().Y) {
					assert.NotContains(t, err.Error(), secret)
				}
				assert.Equal(t, discoveries, ts.discoveries.Load())
			}
			unavailable := func(key *signing.Key, discoveries int32) {
				t.Helper()
				fails(key, verify.ErrUnavailable, verify.ErrInvalid, "500", discoveries)
			}
			invalid := func(key *signing.Key, discoveries int32) {
				t.Helper()
				fails(key, verify.ErrInvalid, verify.ErrUnavailable, "isn't in tsiam's JWKS", discoveries)
			}
			passes(first, 1)
			ts.publish(t, second, first)
			ts.answer(ts.failing(path))
			unavailable(second, 2)
			// The same while the next fetch is held back
			ts.now = ts.now.Add(59 * time.Second)
			unavailable(second, 2)
			passes(first, 2)
			ts.now = ts.now.Add(time.Second)
			unavailable(second, 3)
			// tsiam answers again, which the next fetch finds out
			ts.answer(nil)
			ts.now = ts.now.Add(59 * time.Second)
			unavailable(second, 3)
			ts.now = ts.now.Add(time.Second)
			passes(second, 4)
			// That fetch worked, so a key that it didn't find isn't tsiam's: while the next one is held back, and after it
			third := newKey(t)
			invalid(third, 4)
			ts.now = ts.now.Add(time.Minute)
			invalid(third, 5)
		})
	}
}

// A key that tsiam published, but that can't be used, is known: an outage doesn't change what's wrong with it
func TestUnusableKeyDuringOutage(t *testing.T) {
	good, bad := newKey(t), newKey(t)
	ts := newTsiam(t, good)
	ts.publishJWK(t, bad.JWK(), func(m map[string]any) { m["use"] = "enc" })
	v := ts.verifier()
	_, err := v.Verify(t.Context(), ts.issue(t, good, nil))
	require.NoError(t, err)
	ts.answer(ts.failing(oidc.DiscoveryPath))
	// A fetch that fails, one that's held back, and another that fails
	for _, discoveries := range []int32{2, 2, 3} {
		_, err = v.Verify(t.Context(), ts.issue(t, bad, nil))
		require.ErrorIs(t, err, verify.ErrInvalid)
		require.NotErrorIs(t, err, verify.ErrUnavailable)
		require.ErrorContains(t, err, "its key can't be used")
		assert.Equal(t, discoveries, ts.discoveries.Load())
		ts.now = ts.now.Add(30 * time.Second)
	}
}

type roundTripper func(r *http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Has a Verifier fetch from ts without a network, for tests in a synctest bubble, where time is fake.
// While hang is true, requests get no answer, as from a node that's down.
func (ts *fakeTsiam) inMemory(hang *atomic.Bool) *http.Client {
	return &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		if hang.Load() {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		rec := httptest.NewRecorder()
		ts.ServeHTTP(rec, r)
		return rec.Result(), nil
	})}
}

func newOfflineTsiam(t *testing.T, keys ...*signing.Key) *fakeTsiam {
	t.Helper()
	ts := &fakeTsiam{url: "https://oidc.example.com", claim: config.DefaultClaim, callerClaim: config.DefaultCallerClaim, now: time.Now()}
	ts.publish(t, keys...)
	return ts
}

// While tsiam's node is down, tokens signed with known keys wait for it once, not at every retry
func TestOutageWithoutAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newKey(t)
		ts := newOfflineTsiam(t, key)
		var hang atomic.Bool
		v := &verify.Verifier{Issuer: ts.url, Audience: audience, HTTP: ts.inMemory(&hang)}
		check := func(wait time.Duration) {
			t.Helper()
			ts.now = time.Now()
			_, err := v.Verify(t.Context(), ts.issue(t, key, nil))
			require.NoError(t, err)
			assert.Equal(t, wait, time.Since(ts.now))
		}
		check(0)
		hang.Store(true)
		time.Sleep(time.Hour)
		check(10 * time.Second)
		for range 10 {
			time.Sleep(time.Minute)
			check(0)
		}
		// After a long time without tokens, the keys are too old to use without asking
		time.Sleep(24 * time.Hour)
		check(10 * time.Second)
		// tsiam comes back, and has retired the key
		hang.Store(false)
		ts.publish(t, newKey(t))
		time.Sleep(time.Minute)
		check(0)
		synctest.Wait()
		_, err := v.Verify(t.Context(), ts.issue(t, key, nil))
		require.ErrorIs(t, err, verify.ErrInvalid)
	})
}

// While tsiam's node is down, a token signed with a new key waits for the fetch, or until its caller gives up
func TestNewKeyWithoutAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := newKey(t), newKey(t)
		ts := newOfflineTsiam(t, first)
		var hang atomic.Bool
		v := &verify.Verifier{Issuer: ts.url, Audience: audience, HTTP: ts.inMemory(&hang)}
		_, err := v.Verify(t.Context(), ts.issue(t, first, nil))
		require.NoError(t, err)
		ts.publish(t, second, first)
		hang.Store(true)
		start, raw := time.Now(), ts.issue(t, second, nil)
		unavailable := func(ctx context.Context, cause error, passed time.Duration) {
			t.Helper()
			_, err := v.Verify(ctx, raw)
			require.ErrorIs(t, err, verify.ErrUnavailable)
			require.NotErrorIs(t, err, verify.ErrInvalid)
			require.ErrorIs(t, err, cause)
			assert.Equal(t, passed, time.Since(start))
		}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		unavailable(ctx, context.Canceled, time.Second)
		// The fetch goes on until it times out, and the next one is held back
		unavailable(t.Context(), context.DeadlineExceeded, 10*time.Second)
		unavailable(t.Context(), context.DeadlineExceeded, 10*time.Second)
		_, err = v.Verify(t.Context(), ts.issue(t, first, nil))
		require.NoError(t, err)
		assert.Equal(t, 10*time.Second, time.Since(start))
		hang.Store(false)
		time.Sleep(50 * time.Second)
		_, err = v.Verify(t.Context(), raw)
		require.NoError(t, err)
	})
}

// A caller that stops waiting doesn't end the fetch for the others
func TestCanceledCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newKey(t)
		ts := newOfflineTsiam(t, key)
		answers := ts.inMemory(&atomic.Bool{}).Transport
		slow := roundTripper(func(r *http.Request) (*http.Response, error) {
			select {
			case <-time.After(time.Second):
				return answers.RoundTrip(r)
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		})
		v := &verify.Verifier{Issuer: ts.url, Audience: audience, HTTP: &http.Client{Transport: slow}}
		raw := ts.issue(t, key, nil)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
		defer cancel()
		canceled := make(chan error, 1)
		go func() {
			_, err := v.Verify(ctx, raw)
			canceled <- err
		}()
		synctest.Wait()
		_, err := v.Verify(t.Context(), raw)
		require.NoError(t, err)
		err = <-canceled
		require.ErrorIs(t, err, verify.ErrUnavailable)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, int32(1), ts.discoveries.Load())
	})
}

func TestConcurrentVerify(t *testing.T) {
	first, second := newKey(t), newKey(t)
	ts := newTsiam(t, first)
	v := ts.verifier()
	verifyAll := func(key *signing.Key) error {
		raw := ts.issue(t, key, nil)
		errs := make([]error, 50)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { _, errs[i] = v.Verify(t.Context(), raw) })
		}
		wg.Wait()
		return errors.Join(errs...)
	}
	require.NoError(t, verifyAll(first))
	assert.Equal(t, int32(1), ts.discoveries.Load())
	assert.Equal(t, int32(1), ts.keySets.Load())
	ts.publish(t, second)
	require.NoError(t, verifyAll(second))
	assert.Equal(t, int32(2), ts.discoveries.Load())
	assert.Equal(t, int32(2), ts.keySets.Load())
}

// The curve is checked by the key's alg, not only by what the JWK says
func TestKeyOnAnotherCurve(t *testing.T) {
	key := testKey(t, "ES384")
	pub, ok := key.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	require.Equal(t, "P-384", pub.Params().Name)
	ts := newTsiam(t, newKey(t))
	ts.publishJWK(t, key.JWK(), func(m map[string]any) { m["alg"] = "ES256" })
	_, err := ts.verifier().Verify(t.Context(), ts.issue(t, key, nil))
	require.ErrorIs(t, err, verify.ErrInvalid)
	require.ErrorContains(t, err, "P-256")
}
