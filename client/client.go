// Package client gets tokens from a tsiam server, for Go programs that run
// on a node of the tailnet: a new token for each call, for relying parties
// that take each token once, such as Anthropic; a token kept until shortly
// before it expires; or bearer tokens on every request of an [http.Client].
//
// tsiam knows the caller by the tailnet address its requests come from. On
// a node with tailscaled, the default HTTP client reaches it; a program that
// is its own node, with tsnet, passes its tsnet.Server's HTTPClient.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// PathToken is the server's token endpoint.
const PathToken = "/v1/token"

// Longest a kept token is used before it expires; tokens that live less
// than twice as long are replaced at half their lifetime
const refreshMargin = time.Minute

// Request asks for a token.
type Request struct {
	// Audience of the token, its aud claim; required
	Audience string `json:"audience"`
	// Signature algorithm; the server's first when empty
	Algorithm string `json:"algorithm,omitempty"`
	// Lifetime in whole seconds, at least 1m; the server's issuer.ttl when
	// 0, and never longer
	Lifetime time.Duration `json:"-"`
	// Claims for the token's caller claim, which the node's grants must
	// allow; the grants' subject claims among them are added to sub too
	Claims map[string]string `json:"claims,omitempty"`
	// ProfileWAG for a workload authorization grant; a token for any
	// relying party when empty
	Profile string `json:"profile,omitempty"`
	// A WAG's nickname, a name to show, never to authorize by: at most 64
	// characters
	Nickname string `json:"nickname,omitempty"`
	// A WAG's scope claim: the scopes it asserts, separated by single
	// spaces, which the node's grants must allow
	Scope string `json:"scope,omitempty"`
}

// ProfileWAG asks for a workload authorization grant
// (draft-carleton-workload-authz-grant): a token, typed oauth-wag+jwt, that
// an agent presents to an authorization server, its audience, for an access
// token of its own, with the jwt-bearer grant (RFC 7523). Its subject names
// the agent for good, so the server must say who: a node ID, or a grant's
// subject, with its subject claims. It lives five minutes at most.
const ProfileWAG = "wag"

// Token is a token the server issued.
type Token struct {
	Token     string    `json:"token"`
	Algorithm string    `json:"algorithm"`
	Audience  string    `json:"audience"`
	Subject   string    `json:"subject"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Claims in the token's caller claim
	Claims map[string]string `json:"claims,omitempty"`
	// The profile the request asked for
	Profile string `json:"profile,omitempty"`
	// The token's scope claim, as the request asserted it
	Scope string `json:"scope,omitempty"`
}

// Error is a refusal the server explained with RFC 9457 problem details.
type Error struct {
	// HTTP status code
	Status int
	// Name of the problem, such as audience-not-granted
	Type   string
	Title  string
	Detail string
}

func (e *Error) Error() string {
	msg := e.Title
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return fmt.Sprintf("tsiam refused the request (%d): %s", e.Status, msg)
}

// Endpoint returns the token endpoint of a server, given its MagicDNS name,
// for https://<name>, or its URL. An http:// URL is only for a server on the
// same machine, as in tests, since tokens would cross the network in the
// clear.
func Endpoint(server string) (string, error) {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	if err != nil {
		return "", fmt.Errorf("invalid server: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("invalid server %q: use its MagicDNS name or an https:// URL", server)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return "", fmt.Errorf("invalid server %q: http:// would send tokens in the clear, use https://", server)
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + PathToken
	u.RawQuery = ""
	return u.String(), nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// Client gets tokens from a server.
type Client struct {
	// Server is the tsiam server: its MagicDNS name, or its URL.
	Server string
	// HTTP sends the requests; http.DefaultClient when nil.
	HTTP *http.Client
	// Now returns the current time; time.Now when nil. For tests.
	Now func() time.Time
}

func (c *Client) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

// Token asks the server for a new token.
func (c *Client) Token(ctx context.Context, req Request) (_ Token, err error) {
	endpoint, err := Endpoint(c.Server)
	if err != nil {
		return Token{}, err
	}
	if req.Lifetime != 0 && (req.Lifetime < time.Minute || req.Lifetime%time.Second != 0) {
		return Token{}, errors.New("the lifetime must be whole seconds, at least 1m")
	}
	body, err := json.Marshal(struct {
		Request
		LifetimeSeconds int64 `json:"lifetime_seconds,omitempty"`
	}{req, int64(req.Lifetime / time.Second)})
	if err != nil {
		return Token{}, fmt.Errorf("failed to encode the token request: %w", err)
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Token{}, fmt.Errorf("failed to create the token request: %w", err)
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "application/json")
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(hreq)
	if err != nil {
		return Token{}, fmt.Errorf("token request failed: %w", err)
	}
	defer func() {
		closeErr := resp.Body.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to close the token response: %w", closeErr))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Token{}, fmt.Errorf("failed to read the token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Token{}, responseError(resp, data)
	}
	var tok Token
	err = json.Unmarshal(data, &tok)
	if err != nil {
		return Token{}, fmt.Errorf("tsiam sent an invalid token response: %w", err)
	}
	if tok.Token == "" {
		return Token{}, errors.New("tsiam sent a token response without a token")
	}
	return tok, nil
}

// Describes an error response, with the problem details if tsiam sent them
func responseError(resp *http.Response, data []byte) error {
	// The media type's parameters, such as charset, aren't used
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("tsiam answered %s, with a malformed Content-Type: %w", resp.Status, err)
	}
	if mediaType != "application/problem+json" {
		return fmt.Errorf("tsiam answered %s", resp.Status)
	}
	var p struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	err = json.Unmarshal(data, &p)
	if err != nil {
		return fmt.Errorf("tsiam answered %s, with error details that aren't valid JSON: %w", resp.Status, err)
	}
	if p.Title == "" {
		return fmt.Errorf("tsiam answered %s", resp.Status)
	}
	return &Error{
		Status: resp.StatusCode,
		Type:   strings.TrimPrefix(p.Type, "urn:tsiam:problem:"),
		Title:  p.Title,
		Detail: p.Detail,
	}
}

// Fresh returns a function that asks the server for a new token, as req
// asks, on every call. Relying parties that exchange tokens for their own
// credentials call it once per exchange: Anthropic accepts each token only
// once, by its jti.
func (c *Client) Fresh(req Request) func(context.Context) (string, error) {
	req.Claims = maps.Clone(req.Claims)
	return func(ctx context.Context) (string, error) {
		tok, err := c.Token(ctx, req)
		if err != nil {
			return "", err
		}
		return tok.Token, nil
	}
}

// TokenSource gives a Transport its tokens. Cached is one.
type TokenSource interface {
	// Token returns a token for a request made with ctx.
	Token(ctx context.Context) (string, error)
	// Forget drops a token the relying party refused.
	Forget(token string)
}

// Cached is a token, kept until a minute before it expires, for relying
// parties that check tsiam's tokens themselves.
type Cached struct {
	client *Client
	req    Request

	// Holds one value while tok is in use: unlike a mutex, a caller can stop
	// waiting for it when its context ends
	lock chan struct{}
	tok  Token
}

// Cached returns a token, as req asks, that's kept while it lasts.
func (c *Client) Cached(req Request) *Cached {
	req.Claims = maps.Clone(req.Claims)
	return &Cached{client: c, req: req, lock: make(chan struct{}, 1)}
}

// Token returns the token kept, or asks the server for a new one.
func (s *Cached) Token(ctx context.Context) (string, error) {
	select {
	case s.lock <- struct{}{}:
	case <-ctx.Done():
		return "", fmt.Errorf("token request failed: %w", ctx.Err())
	}
	defer func() { <-s.lock }()
	if s.tok.Token != "" {
		margin := min(refreshMargin, s.tok.ExpiresAt.Sub(s.tok.IssuedAt)/2)
		if s.client.now().Add(margin).Before(s.tok.ExpiresAt) {
			return s.tok.Token, nil
		}
	}
	tok, err := s.client.Token(ctx, s.req)
	if err != nil {
		return "", err
	}
	s.tok = tok
	return tok.Token, nil
}

// Forget drops the token if it's the one kept, so the next call asks for
// a new one: for a token the relying party refused.
func (s *Cached) Forget(token string) {
	s.lock <- struct{}{}
	defer func() { <-s.lock }()
	if s.tok.Token == token {
		s.tok = Token{}
	}
}

// Transport sends every request with a token from its source as its bearer
// token, in place of the request's own Authorization and X-Api-Key
// headers. A 401 response drops the token, so the next request gets a new
// one.
type Transport struct {
	// Base sends the requests; http.DefaultTransport when nil
	Base  http.RoundTripper
	Token TokenSource
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	token, err := t.Token.Token(r.Context())
	if err != nil {
		if r.Body != nil {
			closeErr := r.Body.Close()
			if closeErr != nil {
				err = errors.Join(err, fmt.Errorf("failed to close the request body: %w", closeErr))
			}
		}
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Del("X-Api-Key")
	r.Header.Set("Authorization", "Bearer "+token)
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		t.Token.Forget(token)
	}
	return resp, nil
}
