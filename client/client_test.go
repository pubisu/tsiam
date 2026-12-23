package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/pubisu/tsiam/client"
	"github.com/pubisu/tsiam/internal/buildinfo"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/server"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/tailnet"
)

const (
	testHost = "tsiam.example.ts.net"
	audience = "https://api.anthropic.com"
)

// Starts tsiam's own server, with a node that may request audience
func startServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := &config.Config{
		Tailscale: config.Tailscale{Hostname: "tsiam"},
		Issuer: config.Issuer{
			URL:          "https://oidc.example.com",
			Audiences:    []string{audience, "sts.amazonaws.com"},
			TTL:          5 * time.Minute,
			RequireGrant: true,
			Subject:      config.SubjectNodeID,
			Claim:        config.DefaultClaim,
			CallerClaim:  config.DefaultCallerClaim,
			RateLimit:    60,
		},
		Signing: config.Signing{Algorithms: []string{"ES256"}, RSABits: 3072, Bucket: "mem://"},
		Log:     config.Log{Level: "info", Format: "text"},
	}
	_, err := cfg.Validate()
	require.NoError(t, err)
	key, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	issuer, err := signing.NewIssuer(signing.IssuerOptions{
		Issuer:      cfg.Issuer.URL,
		Claim:       cfg.Issuer.Claim,
		CallerClaim: cfg.Issuer.CallerClaim,
		Keys:        []*signing.Key{key},
	})
	require.NoError(t, err)
	srv, err := server.New(server.Options{
		Config:   cfg,
		Hostname: testHost,
		Issuer:   issuer,
		WhoIs: func(context.Context, string) (tailnet.Identity, error) {
			return tailnet.Identity{
				NodeID: "nAGENTD",
				Name:   "agentd.example.ts.net",
				IP4:    "100.64.1.2",
				Tags:   []string{"tag:agentd"},
				CapMap: tailcfg.PeerCapMap{buildinfo.Capability: []tailcfg.RawMessage{
					`{"audiences":["` + audience + `"],"claims":["agent","run"],"subject_claims":["agent"],"scopes":["inference"]}`,
				}},
			}, nil
		},
		Classify: func(*http.Request) tailnet.Conn { return tailnet.Conn{Known: true} },
		Logger:   slog.New(slog.DiscardHandler),
	})
	require.NoError(t, err)
	handler := srv.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// As tailscaled would deliver it, to the node's MagicDNS name
		r.Host = testHost
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestTokenFromServer(t *testing.T) {
	ts := startServer(t)
	c := &client.Client{Server: ts.URL, HTTP: ts.Client()}
	tok, err := c.Token(t.Context(), client.Request{Audience: audience, Lifetime: 2 * time.Minute})
	require.NoError(t, err)
	assert.Equal(t, audience, tok.Audience)
	assert.Equal(t, "ES256", tok.Algorithm)
	assert.Equal(t, "nAGENTD", tok.Subject)
	assert.Equal(t, 2*time.Minute, tok.ExpiresAt.Sub(tok.IssuedAt))
	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(tok.Token, claims)
	require.NoError(t, err)
	assert.Equal(t, audience, claims["aud"])
	assert.Equal(t, "https://oidc.example.com", claims["iss"])
	_, err = c.Token(t.Context(), client.Request{Audience: "sts.amazonaws.com"})
	var refused *client.Error
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusForbidden, refused.Status)
	assert.Equal(t, "audience-not-granted", refused.Type)
	assert.Contains(t, err.Error(), "tsiam refused the request (403)")
	_, err = c.Token(t.Context(), client.Request{Audience: audience, Lifetime: 30 * time.Second})
	require.ErrorContains(t, err, "at least 1m")
}

func TestClaimsFromServer(t *testing.T) {
	ts := startServer(t)
	c := &client.Client{Server: ts.URL, HTTP: ts.Client()}
	want := map[string]string{"agent": "researcher", "run": "42"}
	tok, err := c.Token(t.Context(), client.Request{Audience: audience, Claims: want})
	require.NoError(t, err)
	assert.Equal(t, "nAGENTD:agent:researcher", tok.Subject)
	assert.Equal(t, want, tok.Claims)
	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(tok.Token, claims)
	require.NoError(t, err)
	assert.Equal(t, "nAGENTD:agent:researcher", claims["sub"])
	assert.Equal(t, map[string]any{"agent": "researcher", "run": "42"}, claims[config.DefaultCallerClaim])
	cached := c.Cached(client.Request{Audience: audience, Claims: want})
	want["agent"] = "changed after"
	kept, err := cached.Token(t.Context())
	require.NoError(t, err)
	_, _, err = jwt.NewParser().ParseUnverified(kept, claims)
	require.NoError(t, err)
	assert.Equal(t, "nAGENTD:agent:researcher", claims["sub"], "Cached keeps its own copy of the claims")
	_, err = c.Token(t.Context(), client.Request{Audience: audience, Claims: map[string]string{"person": "p"}})
	var refused *client.Error
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "claim-not-granted", refused.Type)
}

// A WAG: the profile, the nickname, and the scope reach the server, and the token is typed as one
func TestWAGFromServer(t *testing.T) {
	ts := startServer(t)
	c := &client.Client{Server: ts.URL, HTTP: ts.Client()}
	tok, err := c.Token(t.Context(), client.Request{
		Audience: audience,
		Profile:  client.ProfileWAG,
		Nickname: "Researcher",
		Scope:    "inference",
		Claims:   map[string]string{"agent": "0193e7a0"},
	})
	require.NoError(t, err)
	assert.Equal(t, client.ProfileWAG, tok.Profile)
	claims := jwt.MapClaims{}
	parsed, _, err := jwt.NewParser().ParseUnverified(tok.Token, claims)
	require.NoError(t, err)
	assert.Equal(t, "oauth-wag+jwt", parsed.Header["typ"])
	assert.Equal(t, "nAGENTD:agent:0193e7a0", claims["sub"])
	assert.Equal(t, "Researcher", claims["nickname"])
	assert.Equal(t, "inference", claims["scope"])
	assert.Equal(t, "inference", tok.Scope)
	assert.Equal(t, 5*time.Minute, tok.ExpiresAt.Sub(tok.IssuedAt))
	_, err = c.Token(t.Context(), client.Request{Audience: audience, Nickname: "Researcher"})
	var refused *client.Error
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "invalid-nickname", refused.Type)
}

// tokenFor is a TokenSource whose tokens follow each request's context
type tokenFor struct{ forgotten []string }

type tokenKey struct{}

func (s *tokenFor) Token(ctx context.Context) (string, error) {
	run, ok := ctx.Value(tokenKey{}).(string)
	if !ok {
		return "", errors.New("no run in the context")
	}
	return "token-for-" + run, nil
}

func (s *tokenFor) Forget(token string) { s.forgotten = append(s.forgotten, token) }

func TestTransportTokenSource(t *testing.T) {
	var auth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(api.Close)
	src := &tokenFor{}
	hc := &http.Client{Transport: &client.Transport{Base: api.Client().Transport, Token: src}}
	ctx := context.WithValue(t.Context(), tokenKey{}, "run-7")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api.URL, nil)
	require.NoError(t, err)
	resp, err := hc.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, "Bearer token-for-run-7", auth)
	assert.Equal(t, []string{"token-for-run-7"}, src.forgotten)
}

func TestEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"tsiam":                              "https://tsiam/v1/token",
		"tsiam.example.ts.net":               "https://tsiam.example.ts.net/v1/token",
		"https://tsiam.example.ts.net/":      "https://tsiam.example.ts.net/v1/token",
		"https://tsiam.example.ts.net/?a=b":  "https://tsiam.example.ts.net/v1/token",
		"http://127.0.0.1:8080":              "http://127.0.0.1:8080/v1/token",
		"http://localhost:8080":              "http://localhost:8080/v1/token",
		"http://[::1]:8080":                  "http://[::1]:8080/v1/token",
		"https://proxy.example.com/tsiam/":   "https://proxy.example.com/tsiam/v1/token",
		"https://tsiam.example.ts.net:443/x": "https://tsiam.example.ts.net:443/x/v1/token",
	} {
		got, err := client.Endpoint(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"ftp://x", "https://", "://", "http://tsiam.example.ts.net", "HTTP://100.64.0.1", "http://127.0.0.1.example.com"} {
		_, err := client.Endpoint(bad)
		require.Error(t, err, bad)
	}
}

// A fake server whose tokens are numbered, and last five minutes from now
type fake struct {
	mu     sync.Mutex
	issued int
	now    time.Time
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Audience string `json:"audience"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.issued++
	n, now := f.issued, f.now
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(client.Token{
		Token:     fmt.Sprintf("jwt-%d", n),
		Audience:  req.Audience,
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if err != nil {
		panic(err)
	}
}

func (f *fake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issued
}

func (f *fake) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func (f *fake) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func startFake(t *testing.T) (*client.Client, *fake) {
	t.Helper()
	f := &fake{now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return &client.Client{Server: ts.URL, HTTP: ts.Client(), Now: f.clock}, f
}

func TestFresh(t *testing.T) {
	c, f := startFake(t)
	fresh := c.Fresh(client.Request{Audience: audience})
	a, err := fresh(t.Context())
	require.NoError(t, err)
	b, err := fresh(t.Context())
	require.NoError(t, err)
	assert.NotEqual(t, a, b, "every call gets a new token")
	assert.Equal(t, 2, f.count())
}

func TestCached(t *testing.T) {
	c, f := startFake(t)
	s := c.Cached(client.Request{Audience: audience})
	first, err := s.Token(t.Context())
	require.NoError(t, err)
	f.advance(3 * time.Minute)
	again, err := s.Token(t.Context())
	require.NoError(t, err)
	assert.Equal(t, first, again, "kept while it lasts")
	f.advance(time.Minute + time.Second) // within a minute of its end
	renewed, err := s.Token(t.Context())
	require.NoError(t, err)
	assert.NotEqual(t, first, renewed, "replaced near its end")
	s.Forget(first) // not the one kept
	kept, err := s.Token(t.Context())
	require.NoError(t, err)
	assert.Equal(t, renewed, kept)
	s.Forget(renewed)
	next, err := s.Token(t.Context())
	require.NoError(t, err)
	assert.NotEqual(t, renewed, next, "forgotten")
	assert.Equal(t, 3, f.count())
}

// A caller that waits for another's token request stops when its own context ends
func TestCachedWaitHonorsContext(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	s := (&client.Client{Server: srv.URL}).Cached(client.Request{Audience: audience})
	first := make(chan error, 1)
	go func() {
		_, err := s.Token(t.Context())
		first <- err
	}()
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err := s.Token(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	require.Error(t, <-first)
}

func TestTransport(t *testing.T) {
	c, f := startFake(t)
	var mu sync.Mutex
	var auth, key string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth, key = r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")
		mu.Unlock()
		if r.URL.Path == "/refuse" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(api.Close)
	hc := &http.Client{Transport: &client.Transport{Base: api.Client().Transport, Token: c.Cached(client.Request{Audience: audience})}}
	get := func(path string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, api.URL+path, nil)
		require.NoError(t, err)
		req.Header.Set("X-Api-Key", "a static key")
		req.Header.Set("Authorization", "Bearer old")
		resp, err := hc.Do(req)
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, errors.Join(err, resp.Body.Close()))
	}
	get("/")
	mu.Lock()
	assert.Equal(t, "Bearer jwt-1", auth)
	assert.Empty(t, key)
	mu.Unlock()
	get("/refuse") // drops the token
	get("/")
	mu.Lock()
	assert.Equal(t, "Bearer jwt-2", auth)
	mu.Unlock()
	assert.Equal(t, 2, f.count())
	down := &client.Client{Server: "http://127.0.0.1:9"}
	broken := &http.Client{Transport: &client.Transport{Token: down.Cached(client.Request{Audience: audience})}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, api.URL, nil)
	require.NoError(t, err)
	resp, err := broken.Do(req)
	if err == nil {
		require.NoError(t, resp.Body.Close())
	}
	require.Error(t, err, "no request goes without a token")
}
