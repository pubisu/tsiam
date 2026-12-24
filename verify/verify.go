// Package verify checks tsiam's tokens, for relying parties written in Go:
// an API that takes them as bearer tokens, or an authorization server that
// takes workload authorization grants. It checks a token the way tsiam
// issues it, with the public keys that tsiam publishes, and returns what
// the token says.
//
// A token that passes says which node of the tailnet tsiam issued it to.
// What that node may do is for the relying party to decide, by the token's
// subject, the node's tags, or the caller's claims.
//
// A token passes as often as it's presented, until it expires. A relying
// party that takes each token once has to keep track of their IDs, the jti
// claim, itself.
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/pubisu/tsiam/internal/signing"
)

// ProfileWAG is the Profile of a Verifier for workload authorization grants
// (draft-carleton-workload-authz-grant): the tokens, typed oauth-wag+jwt,
// that agents present to an authorization server for an access token.
const ProfileWAG = "wag"

// What a Verifier's empty fields stand for; the names are tsiam's defaults
const (
	defaultClaim       = "tailscale"
	defaultCallerClaim = "caller"
	defaultLeeway      = time.Minute
)

var (
	// ErrInvalid means the token failed a check, which the error names. A
	// server answers 401.
	ErrInvalid = errors.New("invalid token")
	// ErrUnavailable means the token couldn't be checked: tsiam's keys
	// couldn't be fetched, or not before the context ended. That includes
	// a token signed with a key the Verifier doesn't hold, while the keys
	// can't be fetched to look for it. A server answers 503.
	ErrUnavailable = errors.New("tsiam's keys are unavailable")
)

// Verifier checks tsiam's tokens for one audience. It fetches tsiam's keys
// when it first needs them, and keeps them, so a program needs one Verifier
// for each audience and profile, not one for each token. It's safe for
// concurrent use; don't copy it, or change its fields, after its first use.
type Verifier struct {
	// Issuer is tsiam's issuer.url, the iss claim: an https:// URL, or an
	// http:// one on the same machine, for tests. Required.
	Issuer string
	// Audience is the aud claim tokens must have. Required.
	Audience string
	// Profile is ProfileWAG for workload authorization grants. When empty,
	// the Verifier takes the tokens for any relying party, and no grants.
	Profile string
	// HTTP fetches the discovery document and the keys; http.DefaultClient
	// when nil. It's needed when only the tailnet reaches Issuer, and the
	// program is its own node: tsnet.Server's HTTPClient. Redirects aren't
	// followed.
	HTTP *http.Client
	// Claim is the name of the identity claim, tsiam's issuer.claim;
	// tailscale when empty.
	Claim string
	// CallerClaim is the name of the claim with the claims the caller set,
	// tsiam's issuer.caller_claim; caller when empty.
	CallerClaim string
	// Leeway is how far tsiam's clock may be from this one; a minute when 0.
	Leeway time.Duration
	// Now returns the current time; time.Now when nil. For tests.
	Now func() time.Time

	held keySet
}

// Token is what a token that passed every check says.
type Token struct {
	// Subject is the sub claim: who the token is for, as tsiam's
	// issuer.subject and the node's grants say.
	Subject string
	// ID is the jti claim, which no other token has.
	ID        string
	Audience  string
	Algorithm string
	KeyID     string
	IssuedAt  time.Time
	NotBefore time.Time
	ExpiresAt time.Time
	// Node is the node that tsiam issued the token to.
	Node Node
	// Caller has the claims the caller set, which the node's grants allow;
	// nil when the token has none.
	Caller map[string]string
	// Nickname is a name for the agent in a workload authorization grant, to
	// show, never to authorize by; it may be empty.
	Nickname string
	// Scope has the scopes that a workload authorization grant asserts,
	// separated by spaces; it may be empty.
	Scope string
}

// Node is a node of the tailnet, as Tailscale described it when the token
// was issued.
type Node struct {
	// ID is the node's stable ID. A server on the tailnet can compare it
	// with what WhoIs says about a connection, to take a token only from
	// the node it was issued to.
	ID string
	// Name is the node's MagicDNS name: its Host, a dot, and its Tailnet.
	Name    string
	Host    string
	Tailnet string
	// User is the login name of the node's user. It's empty for a tagged
	// node, and when tsiam leaves it out (issuer.include_user).
	User string
	// Addresses are the node's Tailscale addresses, unless tsiam leaves
	// them out (issuer.include_addresses).
	Addresses []netip.Addr
	// Tags are the node's ACL tags, such as tag:ci.
	Tags []string
}

// Verify checks a token, and returns what it says. A token that fails a
// check gives ErrInvalid. ErrUnavailable means that the keys to check it with
// are missing. Any other error is a mistake in the Verifier's fields.
//
// It may fetch tsiam's keys: at the first call, when the ones it holds are an
// hour old, and when a token names a key it doesn't know, but then at most
// once a minute. While tsiam can't be reached, it uses the keys it holds.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Token, error) {
	err := v.checkFields()
	if err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{}
	var key publicKey
	var refused error
	_, err = jwt.NewParser(
		jwt.WithValidMethods(signing.Algorithms()),
		jwt.WithStrictDecoding(),
		jwt.WithJSONNumber(),
		// checkClaims does it, and is stricter
		jwt.WithoutClaimsValidation(),
	).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		key, refused = v.keyFor(ctx, t, claims)
		return key.public, refused
	})
	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return v.checkClaims(key, claims)
}

// Ours reports whether a token names this issuer, without checking anything:
// it's for a server that also takes other tokens, to route tsiam's to Verify,
// and never to another party. A token it reports may still be forged.
func (v *Verifier) Ours(raw string) bool {
	_, rest, found := strings.Cut(raw, ".")
	if !found {
		return false
	}
	// Forgiving, unlike Verify: a token of tsiam's that was damaged, or signed again, is still not for another party
	payload, _, _ := strings.Cut(rest, ".")
	data, err := jwt.NewParser().DecodeSegment(strings.TrimRight(payload, "="))
	if err != nil {
		return false
	}
	var claims map[string]any
	err = json.Unmarshal(data, &claims)
	if err != nil {
		return false
	}
	iss, ok := claims["iss"].(string)
	return ok && iss != "" && iss == v.Issuer
}

func (v *Verifier) now() time.Time {
	if v.Now == nil {
		return time.Now()
	}
	return v.Now()
}

func (v *Verifier) claim() string {
	if v.Claim == "" {
		return defaultClaim
	}
	return v.Claim
}

func (v *Verifier) callerClaim() string {
	if v.CallerClaim == "" {
		return defaultCallerClaim
	}
	return v.CallerClaim
}

func (v *Verifier) checkFields() error {
	switch {
	case v.Audience == "":
		return errors.New("the verifier needs an audience")
	case v.Profile != "" && v.Profile != ProfileWAG:
		return fmt.Errorf("the verifier's profile %q is unknown: use %q, or none", v.Profile, ProfileWAG)
	case v.claim() == v.callerClaim():
		return errors.New("the verifier's caller claim can't be its identity claim")
	case v.Leeway < 0:
		return errors.New("the verifier's leeway can't be negative")
	}
	_, err := parseIssuer(v.Issuer)
	return err
}

// Errors don't quote the URL, which may have credentials
func parseIssuer(issuer string) (*url.URL, error) {
	u, err := url.Parse(issuer)
	switch {
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
		return nil, errors.New("the verifier's issuer must be tsiam's issuer.url, an https:// URL")
	case u.Scheme == "http" && !isLoopback(u.Hostname()):
		return nil, errors.New("the verifier's issuer must be an https:// URL: over http://, others could replace tsiam's keys")
	case u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(issuer, "#") || strings.HasSuffix(issuer, "/"):
		return nil, errors.New("the verifier's issuer can't have credentials, a query, a fragment, or a slash at its end")
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %w", ErrInvalid, fmt.Errorf(format, args...))
}

// Checks what has to hold before a key is looked up, and returns the key for the token's signature
func (v *Verifier) keyFor(ctx context.Context, t *jwt.Token, claims jwt.MapClaims) (publicKey, error) {
	typ, typed := t.Header["typ"]
	switch {
	case v.Profile == ProfileWAG && typ != signing.TypeWAG:
		return publicKey{}, invalid("its typ isn't %s, a workload authorization grant's", signing.TypeWAG)
	case v.Profile == "" && typ == signing.TypeWAG:
		return publicKey{}, invalid("it's a workload authorization grant, which is only for authorization servers")
	case v.Profile == "" && typed && typ != "JWT":
		return publicKey{}, invalid("its typ isn't JWT")
	}
	_, critical := t.Header["crit"]
	if critical {
		return publicKey{}, invalid("its header has extensions that must be understood (crit), and tsiam uses none")
	}
	// Before the key, so other issuers' tokens don't cause fetches
	iss, ok := claims["iss"].(string)
	if !ok || iss != v.Issuer {
		return publicKey{}, invalid("its iss is another issuer")
	}
	kid, ok := t.Header["kid"].(string)
	if !ok || kid == "" {
		return publicKey{}, invalid("it doesn't name its key (kid)")
	}
	key, err := v.key(ctx, kid)
	if err != nil {
		return publicKey{}, err
	}
	if key.alg != t.Method.Alg() {
		return publicKey{}, invalid("its key is for %s, and it's signed with %s", key.alg, t.Method.Alg())
	}
	return key, nil
}

// Checks the claims of a token whose signature is valid
func (v *Verifier) checkClaims(key publicKey, claims jwt.MapClaims) (*Token, error) {
	aud, ok := claims["aud"].(string)
	switch {
	case !ok:
		return nil, invalid("its aud isn't a single string")
	case aud != v.Audience:
		return nil, invalid("its aud is another audience")
	}
	tok := &Token{Audience: aud, Algorithm: key.alg, KeyID: key.id}
	err := v.checkTimes(tok, claims)
	if err != nil {
		return nil, err
	}
	tok.Subject, err = text(claims, "sub")
	if err != nil {
		return nil, err
	}
	tok.ID, err = text(claims, "jti")
	if err != nil {
		return nil, err
	}
	tok.Node, err = node(claims, v.claim())
	if err != nil {
		return nil, err
	}
	tok.Caller, err = caller(claims, v.callerClaim())
	if err != nil {
		return nil, err
	}
	if v.Profile != ProfileWAG {
		return tok, nil
	}
	tok.Nickname, err = optionalText(claims, "nickname")
	if err != nil {
		return nil, err
	}
	tok.Scope, err = optionalText(claims, "scope")
	if err != nil {
		return nil, err
	}
	return tok, nil
}

// Checks iat, nbf, and exp. They're compared in seconds, which can't overflow as a time.Time or time.Duration can.
func (v *Verifier) checkTimes(tok *Token, claims jwt.MapClaims) error {
	iat, err := seconds(claims, "iat")
	if err != nil {
		return err
	}
	nbf, err := seconds(claims, "nbf")
	if err != nil {
		return err
	}
	exp, err := seconds(claims, "exp")
	if err != nil {
		return err
	}
	leeway := v.Leeway
	if leeway == 0 {
		leeway = defaultLeeway
	}
	maxLifetime := signing.MaxTTL
	if v.Profile == ProfileWAG {
		maxLifetime = signing.MaxWAGLifetime
	}
	now := v.now()
	latest := now.Add(leeway).Unix()
	switch {
	case iat > latest:
		return invalid("it was issued in the future (iat)")
	case nbf > latest:
		return invalid("it isn't valid yet (nbf)")
	case exp <= now.Add(-leeway).Unix():
		return invalid("it has expired (exp)")
	case exp <= iat:
		return invalid("it expires before it was issued")
	case exp-iat > int64(maxLifetime/time.Second):
		return invalid("it lives longer than %s, the most tsiam gives it", maxLifetime)
	}
	tok.IssuedAt, tok.NotBefore, tok.ExpiresAt = time.Unix(iat, 0).UTC(), time.Unix(nbf, 0).UTC(), time.Unix(exp, 0).UTC()
	return nil
}

// A claim that's a time, in whole seconds since 1970 as tsiam writes them
func seconds(claims map[string]any, name string) (int64, error) {
	n, ok := claims[name].(json.Number)
	if !ok {
		return 0, invalid("it has no %s, or one that isn't a number", name)
	}
	s, err := n.Int64()
	if err != nil || s < 0 {
		return 0, invalid("its %s isn't a time in whole seconds", name)
	}
	return s, nil
}

func text(claims map[string]any, name string) (string, error) {
	s, ok := claims[name].(string)
	if !ok || s == "" {
		return "", invalid("it has no %s, or one that isn't a string", name)
	}
	return s, nil
}

func optionalText(claims map[string]any, name string) (string, error) {
	_, found := claims[name]
	if !found {
		return "", nil
	}
	return text(claims, name)
}

func node(claims map[string]any, name string) (Node, error) {
	// Decoded again, as the type the server encodes
	data, err := json.Marshal(claims[name])
	if err != nil {
		return Node{}, invalid("its identity claim, %s, can't be read: %w", name, err)
	}
	var id signing.Identity
	err = json.Unmarshal(data, &id)
	switch {
	case err != nil:
		return Node{}, invalid("its identity claim, %s, isn't one of tsiam's: %w", name, err)
	case id.NodeID == "":
		return Node{}, invalid("it has no identity claim, %s, with a node_id", name)
	}
	n := Node{ID: id.NodeID, Name: id.NodeName, Host: id.Host, Tailnet: id.Tailnet, User: id.User, Tags: id.Tags}
	for _, s := range id.Addresses {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return Node{}, invalid("its identity claim, %s, has an invalid address", name)
		}
		n.Addresses = append(n.Addresses, addr)
	}
	return n, nil
}

func caller(claims map[string]any, name string) (map[string]string, error) {
	claim, found := claims[name]
	if !found {
		return nil, nil
	}
	members, ok := claim.(map[string]any)
	if !ok {
		return nil, invalid("its caller claim, %s, isn't an object", name)
	}
	set := make(map[string]string, len(members))
	for member, value := range members {
		set[member], ok = value.(string)
		if !ok {
			return nil, invalid("its caller claim, %s, has a member that isn't a string", name)
		}
	}
	return set, nil
}
