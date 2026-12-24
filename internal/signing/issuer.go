package signing

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ErrUnknownAlgorithm means a token was requested with an algorithm the issuer has no key for.
var ErrUnknownAlgorithm = errors.New("no signing key for the algorithm")

// TypeWAG is the typ header of a workload authorization grant (draft-carleton-workload-authz-grant): an authorization server
// takes such a token only with it, and a relying party that expects an ID token doesn't.
const TypeWAG = "oauth-wag+jwt"

// Longest lifetimes of the tokens tsiam issues, which verify holds them to
const (
	// MaxTTL is the longest issuer.ttl; Anthropic rejects tokens that live longer than an hour by default.
	MaxTTL = time.Hour
	// MaxWAGLifetime is the longest a WAG lives, whatever issuer.ttl is: the draft asks for short-lived grants, since an
	// authorization server may give access tokens as long-lived, and five minutes is its examples' lifetime.
	MaxWAGLifetime = 5 * time.Minute
)

// Identity is the value of the identity claim: the node a token was issued to. The server encodes it, and verify decodes it.
type Identity struct {
	NodeID    string            `json:"node_id"`
	NodeName  string            `json:"node_name"`
	Host      string            `json:"host"`
	Tailnet   string            `json:"tailnet"`
	Addresses []string          `json:"addresses,omitempty"`
	User      string            `json:"user,omitempty"`
	Tags      []string          `json:"tags,omitempty"`
	Grants    []json.RawMessage `json:"grants,omitempty"`
}

// Issuer signs tokens with one key per algorithm.
type Issuer struct {
	issuer      string
	claim       string
	callerClaim string
	keys        []*Key
	now         func() time.Time
}

// IssuerOptions configures NewIssuer.
type IssuerOptions struct {
	// Value of the iss claim
	Issuer string
	// Name of the claim that holds Request.Identity
	Claim string
	// Name of the claim that holds Request.Caller
	CallerClaim string
	// Signing keys, one per algorithm; the first is the default
	Keys []*Key
	// Clock; time.Now if nil
	Now func() time.Time
}

// NewIssuer creates an issuer.
func NewIssuer(opts IssuerOptions) (*Issuer, error) {
	switch {
	case opts.Issuer == "":
		return nil, errors.New("issuer needs an iss value")
	case opts.Claim == "":
		return nil, errors.New("issuer needs an identity claim name")
	case opts.CallerClaim == "":
		return nil, errors.New("issuer needs a caller claim name")
	case opts.CallerClaim == opts.Claim:
		return nil, errors.New("the caller claim can't be the identity claim")
	case len(opts.Keys) == 0:
		return nil, errors.New("issuer needs at least one key")
	}
	seen := map[string]bool{}
	for _, k := range opts.Keys {
		if seen[k.Algorithm()] {
			return nil, fmt.Errorf("issuer has two keys for %s", k.Algorithm())
		}
		seen[k.Algorithm()] = true
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Issuer{issuer: opts.Issuer, claim: opts.Claim, callerClaim: opts.CallerClaim, keys: opts.Keys, now: now}, nil
}

// URL returns the issuer URL, the value of the iss claim.
func (i *Issuer) URL() string { return i.issuer }

// Claim returns the name of the identity claim.
func (i *Issuer) Claim() string { return i.claim }

// CallerClaim returns the name of the claim with the caller's own claims.
func (i *Issuer) CallerClaim() string { return i.callerClaim }

// Keys returns the signing keys; the first is the default.
func (i *Issuer) Keys() []*Key { return i.keys }

// Algorithms returns the algorithms the issuer signs with; the first is the default.
func (i *Issuer) Algorithms() []string {
	algs := make([]string, len(i.keys))
	for n, k := range i.keys {
		algs[n] = k.Algorithm()
	}
	return algs
}

// Request describes a token to issue.
type Request struct {
	// Signature algorithm; the issuer's default if empty
	Algorithm string
	Subject   string
	Audience  string
	Lifetime  time.Duration
	// Value of the identity claim, encoded as JSON
	Identity any
	// Claims the caller set, for the caller claim; left out when empty
	Caller map[string]string
	// Claims at the top level, which can't replace the token's others
	Claims map[string]string
	// The typ header, such as TypeWAG; JWT when empty
	Type string
	// The nickname claim, a name to show, never to authorize by; left out when empty
	Nickname string
	// The scope claim, the scopes a WAG asserts, separated by spaces; left out when empty
	Scope string
}

// Token is an issued token.
type Token struct {
	// Compact serialization of the JWT
	Raw string
	// Value of the jti claim
	ID        string
	Algorithm string
	KeyID     string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Issue signs a new token.
func (i *Issuer) Issue(req Request) (Token, error) {
	switch {
	case req.Subject == "":
		return Token{}, errors.New("token needs a subject")
	case req.Audience == "":
		return Token{}, errors.New("token needs an audience")
	case req.Lifetime < time.Second:
		return Token{}, errors.New("token needs a lifetime of at least one second")
	}
	key := i.keys[0]
	if req.Algorithm != "" {
		key = nil
		for _, k := range i.keys {
			if k.Algorithm() == req.Algorithm {
				key = k
				break
			}
		}
		if key == nil {
			return Token{}, ErrUnknownAlgorithm
		}
	}
	idBytes := make([]byte, 18)
	_, err := rand.Read(idBytes)
	if err != nil {
		return Token{}, fmt.Errorf("failed to generate a token ID: %w", err)
	}
	issuedAt := i.now().Truncate(time.Second)
	t := Token{
		ID:        base64.RawURLEncoding.EncodeToString(idBytes),
		Algorithm: key.Algorithm(),
		KeyID:     key.ID(),
		IssuedAt:  issuedAt,
		ExpiresAt: issuedAt.Add(req.Lifetime.Truncate(time.Second)),
	}
	// aud is a single string: every relying party accepts that form
	claims := jwt.MapClaims{
		"iss":   i.issuer,
		"sub":   req.Subject,
		"aud":   req.Audience,
		"iat":   t.IssuedAt.Unix(),
		"nbf":   t.IssuedAt.Unix(),
		"exp":   t.ExpiresAt.Unix(),
		"jti":   t.ID,
		i.claim: req.Identity,
	}
	if len(req.Caller) > 0 {
		claims[i.callerClaim] = req.Caller
	}
	if req.Nickname != "" {
		claims["nickname"] = req.Nickname
	}
	if req.Scope != "" {
		claims["scope"] = req.Scope
	}
	for name, value := range req.Claims {
		_, taken := claims[name]
		if taken {
			return Token{}, fmt.Errorf("token already has the claim %q", name)
		}
		claims[name] = value
	}
	jt := jwt.NewWithClaims(key.alg.method, claims)
	jt.Header["kid"] = key.ID()
	if req.Type != "" {
		jt.Header["typ"] = req.Type
	}
	raw, err := jt.SignedString(key.priv)
	if err != nil {
		return Token{}, fmt.Errorf("failed to sign token: %w", err)
	}
	t.Raw = raw
	return t, nil
}
