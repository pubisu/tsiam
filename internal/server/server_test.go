package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"tailscale.com/tailcfg"

	"github.com/pubisu/tsiam/internal/authz"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/oidc"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/tailnet"
	"github.com/pubisu/tsiam/internal/telemetry"
	tokens "github.com/pubisu/tsiam/verify"
)

const (
	testHost   = "tsiam.example.ts.net"
	testIssuer = "https://oidc.example.com"
	testRemote = "100.64.1.1:41000"
	audAWS     = "sts.amazonaws.com"
	audAPI     = "https://api.example.com"
)

var testNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// Test-only headers that stand in for how a connection reached the node
const (
	hdrFunnel  = "X-Test-Funnel-Client"
	hdrUnknown = "X-Test-Unknown-Conn"
)

func testClassify(r *http.Request) tailnet.Conn {
	if r.Header.Get(hdrUnknown) != "" {
		return tailnet.Conn{}
	}
	client := r.Header.Get(hdrFunnel)
	if client != "" {
		return tailnet.Conn{Known: true, Funnel: true, FunnelClient: netip.MustParseAddr(client)}
	}
	return tailnet.Conn{Known: true}
}

var (
	keysOnce sync.Once
	esKey    *signing.Key
	rsKey    *signing.Key
)

func testKeys(t *testing.T) (*signing.Key, *signing.Key) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		esKey, err = signing.GenerateKey("ES256", signing.GenerateOptions{})
		if err != nil {
			panic(err)
		}
		rsKey, err = signing.GenerateKey("RS256", signing.GenerateOptions{RSABits: 2048})
		if err != nil {
			panic(err)
		}
	})
	return esKey, rsKey
}

func grants(raw ...string) tailcfg.PeerCapMap {
	msgs := make([]tailcfg.RawMessage, len(raw))
	for i, r := range raw {
		msgs[i] = tailcfg.RawMessage(r)
	}
	return tailcfg.PeerCapMap{authz.Capability: msgs}
}

func webNode() tailnet.Identity {
	return tailnet.Identity{
		NodeID:    "nWEB",
		Name:      "web.example.ts.net",
		IP4:       "100.64.1.1",
		IP6:       "fd7a:115c:a1e0::1",
		LoginName: "alice@example.com",
		CapMap:    grants(`{"audiences":["sts.amazonaws.com"]}`),
	}
}

func testConfig() *config.Config {
	return &config.Config{
		Tailscale: config.Tailscale{Hostname: "tsiam", Funnel: true},
		Issuer: config.Issuer{
			URL:          testIssuer,
			Audiences:    []string{audAWS, audAPI},
			TTL:          5 * time.Minute,
			RequireGrant: true,
			Subject:      config.SubjectNodeID,
			Claim:        config.DefaultClaim,
			CallerClaim:  config.DefaultCallerClaim,
			RateLimit:    60,
			// The defaults
			IncludeAddresses: true,
			IncludeUser:      true,
		},
		Signing: config.Signing{Algorithms: []string{"ES256", "RS256"}, RSABits: 2048, Bucket: "mem://"},
		Log:     config.Log{Level: "info", Format: "text"},
	}
}

type harness struct {
	srv     *Server
	cfg     *config.Config
	node    tailnet.Identity
	whoErr  error
	reader  *sdkmetric.ManualReader
	logs    strings.Builder
	lastArg string
	// By audience and profile
	verifiers map[[2]string]*tokens.Verifier
}

func newHarness(t *testing.T, mutate func(c *config.Config)) *harness {
	t.Helper()
	cfg := testConfig()
	if mutate != nil {
		mutate(cfg)
	}
	_, err := cfg.Validate()
	require.NoError(t, err)
	es, rs := testKeys(t)
	issuer, err := signing.NewIssuer(signing.IssuerOptions{
		Issuer:      cfg.Issuer.URL,
		Claim:       cfg.Issuer.Claim,
		CallerClaim: cfg.Issuer.CallerClaim,
		Keys:        []*signing.Key{es, rs},
		Now:         func() time.Time { return testNow },
	})
	require.NoError(t, err)
	h := &harness{cfg: cfg, node: webNode(), reader: sdkmetric.NewManualReader(), verifiers: map[[2]string]*tokens.Verifier{}}
	h.srv, err = New(Options{
		Config:   cfg,
		Hostname: testHost,
		Issuer:   issuer,
		WhoIs: func(_ context.Context, remoteAddr string) (tailnet.Identity, error) {
			h.lastArg = remoteAddr
			return h.node, h.whoErr
		},
		Classify: testClassify,
		Meter:    sdkmetric.NewMeterProvider(sdkmetric.WithReader(h.reader)).Meter("test"),
		Logger:   slog.New(telemetry.TraceIDHandler(slog.NewTextHandler(&h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
		Now:      func() time.Time { return testNow },
	})
	require.NoError(t, err)
	return h
}

func (h *harness) send(method string, target string, body string, headers map[string]string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Host = testHost
	req.RemoteAddr = testRemote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	return rec
}

var jsonHeaders = map[string]string{"Content-Type": "application/json"}

// Requests a token with a JSON body
func (h *harness) token(body string) *httptest.ResponseRecorder {
	return h.send(http.MethodPost, PathToken, body, jsonHeaders)
}

// Returns the slug of a problem response
func problemType(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	assert.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	var p problem
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p), rec.Body.String())
	assert.NotEmpty(t, p.Title)
	assert.Equal(t, rec.Code, p.Status)
	return strings.TrimPrefix(p.Type, "urn:tsiam:problem:")
}

// Verifies the token in a successful response as a relying party does, with the server's own documents, and returns its claims
func verify(t *testing.T, h *harness, rec *httptest.ResponseRecorder) (TokenResponse, jwt.MapClaims) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	tok, err := h.verifier(resp.Audience, resp.Profile).Verify(t.Context(), resp.Token)
	require.NoError(t, err)
	assert.Equal(t, resp.Subject, tok.Subject)
	assert.Equal(t, resp.Algorithm, tok.Algorithm)
	assert.Equal(t, resp.IssuedAt, tok.IssuedAt)
	assert.Equal(t, resp.ExpiresAt, tok.ExpiresAt)
	assert.Equal(t, resp.Claims, tok.Caller)
	assert.Equal(t, resp.Scope, tok.Scope)
	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(resp.Token, claims)
	require.NoError(t, err)
	return resp, claims
}

type handlerTransport struct{ handler http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	// The server is behind the issuer's URL, under its own name
	r.Host = testHost
	r.RemoteAddr = testRemote
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// Returns a relying party's verifier, which fetches the server's discovery document and JWKS.
// It's kept, as relying parties do: the server limits how often they're fetched.
func (h *harness) verifier(audience string, profile string) *tokens.Verifier {
	key := [2]string{audience, profile}
	v, found := h.verifiers[key]
	if found {
		return v
	}
	v = &tokens.Verifier{
		Issuer:      h.cfg.Issuer.URL,
		Audience:    audience,
		Profile:     profile,
		HTTP:        &http.Client{Transport: handlerTransport{h.srv.Handler()}},
		Claim:       h.cfg.Issuer.Claim,
		CallerClaim: h.cfg.Issuer.CallerClaim,
		Now:         func() time.Time { return testNow },
	}
	h.verifiers[key] = v
	return v
}

// What the server issues is what the verify package reads, field by field
func TestVerifyRoundTrip(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Issuer.IncludeGrants = true })
	h.node.CapMap = grants(`{"audiences":["sts.amazonaws.com","https://api.example.com"],"caller":["run"],"scopes":["logs:read"]}`)
	node := tokens.Node{
		ID:        "nWEB",
		Name:      "web.example.ts.net",
		Host:      "web",
		Tailnet:   "example.ts.net",
		User:      "alice@example.com",
		Addresses: []netip.Addr{netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
	}
	es, rs := testKeys(t)
	for name, tt := range map[string]struct {
		body    string
		profile string
		want    tokens.Token
	}{
		"token": {`{"audience":"sts.amazonaws.com","algorithm":"RS256","claims":{"run":"42"}}`, "", tokens.Token{
			Subject: "nWEB", Audience: audAWS, Algorithm: "RS256", KeyID: rs.ID(), Node: node, Caller: map[string]string{"run": "42"},
		}},
		"WAG": {`{"audience":"https://api.example.com","profile":"wag","nickname":"Researcher","scope":"logs:read"}`, tokens.ProfileWAG, tokens.Token{
			Subject: "nWEB", Audience: audAPI, Algorithm: "ES256", KeyID: es.ID(), Node: node, Nickname: "Researcher", Scope: "logs:read",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := h.token(tt.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var resp TokenResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			v := h.verifier(tt.want.Audience, tt.profile)
			assert.True(t, v.Ours(resp.Token))
			tok, err := v.Verify(t.Context(), resp.Token)
			require.NoError(t, err)
			assert.NotEmpty(t, tok.ID)
			tt.want.ID, tt.want.IssuedAt, tt.want.NotBefore, tt.want.ExpiresAt = tok.ID, testNow, testNow, testNow.Add(5*time.Minute)
			assert.Equal(t, &tt.want, tok)
			// One can't serve as the other
			other := tokens.ProfileWAG
			if tt.profile == other {
				other = ""
			}
			_, err = h.verifier(tt.want.Audience, other).Verify(t.Context(), resp.Token)
			require.ErrorIs(t, err, tokens.ErrInvalid)
		})
	}
}

func TestToken(t *testing.T) {
	h := newHarness(t, nil)
	rec := h.token(`{"audience":"sts.amazonaws.com"}`)
	resp, claims := verify(t, h, rec)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, testRemote, h.lastArg)
	assert.Equal(t, "ES256", resp.Algorithm, "the first algorithm is the default")
	assert.Equal(t, audAWS, resp.Audience)
	assert.Equal(t, "nWEB", resp.Subject)
	assert.Equal(t, testNow, resp.IssuedAt)
	assert.Equal(t, testNow.Add(5*time.Minute), resp.ExpiresAt)
	assert.Equal(t, "nWEB", claims["sub"])
	assert.Equal(t, audAWS, claims["aud"])
	assert.Equal(t, map[string]any{
		"node_id":   "nWEB",
		"node_name": "web.example.ts.net",
		"host":      "web",
		"tailnet":   "example.ts.net",
		"addresses": []any{"100.64.1.1", "fd7a:115c:a1e0::1"},
		"user":      "alice@example.com",
	}, claims["tailscale"])
	assert.Contains(t, h.logs.String(), "Issued a token")
	es, _ := testKeys(t)
	assert.Contains(t, h.logs.String(), "kid="+es.ID())
}

func TestTokenAlgorithm(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := verify(t, h, h.token(`{"audience":"sts.amazonaws.com","algorithm":"RS256"}`))
	assert.Equal(t, "RS256", resp.Algorithm)
	rec := h.token(`{"audience":"sts.amazonaws.com","algorithm":"PS256"}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "unknown-algorithm", problemType(t, rec))
	assert.Contains(t, rec.Body.String(), "ES256, RS256")
}

func TestTokenIdentityClaim(t *testing.T) {
	t.Run("tagged nodes have tags and no user", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.Claim = "ts" })
		h.node.Tags = []string{"tag:ci"}
		_, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
		identity, ok := claims["ts"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, []any{"tag:ci"}, identity["tags"])
		assert.NotContains(t, identity, "user")
		assert.NotContains(t, claims, "tailscale")
	})
	t.Run("grants on request", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.IncludeGrants = true })
		h.node.CapMap["example.com/other"] = []tailcfg.RawMessage{`{"secret":true}`}
		_, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
		identity, ok := claims["tailscale"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, []any{map[string]any{"audiences": []any{audAWS}}}, identity["grants"], "only tsiam grants are included")
	})
}

func TestTokenIdentityClaimWithoutPersonalData(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		c.Issuer.IncludeAddresses = false
		c.Issuer.IncludeUser = false
	})
	_, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
	assert.Equal(t, map[string]any{
		"node_id":   "nWEB",
		"node_name": "web.example.ts.net",
		"host":      "web",
		"tailnet":   "example.ts.net",
	}, claims["tailscale"])
}

func TestTokenRequestBody(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		headers map[string]string
		status  int
		want    string
	}{
		{"no content type", `{"audience":"sts.amazonaws.com"}`, nil, http.StatusUnsupportedMediaType, "unsupported-media-type"},
		{"form", "audience=sts.amazonaws.com", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, http.StatusUnsupportedMediaType, "unsupported-media-type"},
		{"text", `{"audience":"sts.amazonaws.com"}`, map[string]string{"Content-Type": "text/plain"}, http.StatusUnsupportedMediaType, "unsupported-media-type"},
		{"empty", "", jsonHeaders, http.StatusBadRequest, "invalid-request"},
		{"not JSON", "nope", jsonHeaders, http.StatusBadRequest, "invalid-request"},
		{"unknown field", `{"audience":"sts.amazonaws.com","role":"x"}`, jsonHeaders, http.StatusBadRequest, "invalid-request"},
		{"trailing data", `{"audience":"sts.amazonaws.com"}{}`, jsonHeaders, http.StatusBadRequest, "invalid-request"},
		{"missing audience", `{}`, jsonHeaders, http.StatusBadRequest, "missing-audience"},
		{"long audience", `{"audience":"` + strings.Repeat("a", config.MaxAudienceLength+1) + `"}`, jsonHeaders, http.StatusBadRequest, "invalid-audience"},
		{"control characters", `{"audience":"a\nb"}`, jsonHeaders, http.StatusBadRequest, "invalid-audience"},
		{"odd algorithm", `{"audience":"sts.amazonaws.com","algorithm":"RS256\u0000"}`, jsonHeaders, http.StatusBadRequest, "unknown-algorithm"},
		{"too large", `{"audience":"` + strings.Repeat("a", maxBodyBytes) + `"}`, jsonHeaders, http.StatusRequestEntityTooLarge, "body-too-large"},
		{"JSON with charset", `{"audience":"sts.amazonaws.com"}`, map[string]string{"Content-Type": "application/json; charset=utf-8"}, http.StatusOK, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, nil)
			rec := h.send(http.MethodPost, PathToken, tt.body, tt.headers)
			assert.Equal(t, tt.status, rec.Code, rec.Body.String())
			if tt.want != "" {
				assert.Equal(t, tt.want, problemType(t, rec))
			}
		})
	}
	t.Run("chunked body over the limit", func(t *testing.T) {
		h := newHarness(t, nil)
		req := httptest.NewRequest(http.MethodPost, PathToken, strings.NewReader(`{"audience":"`+strings.Repeat("a", maxBodyBytes)+`"}`))
		req.Host = testHost
		req.RemoteAddr = testRemote
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})
}

func TestTokenBrowsers(t *testing.T) {
	h := newHarness(t, nil)
	for _, hdr := range browserHeaders {
		rec := h.send(http.MethodPost, PathToken, `{"audience":"sts.amazonaws.com"}`, map[string]string{"Content-Type": "application/json", hdr: "x"})
		assert.Equal(t, "browser-request", problemType(t, rec), hdr)
	}
	for _, hdr := range browserHeaders {
		rec := h.send(http.MethodGet, PathToken+"?audience=sts.amazonaws.com", "", map[string]string{HeaderRequest: "true", hdr: "x"})
		assert.Equal(t, "browser-request", problemType(t, rec), hdr)
	}
	assert.Equal(t, http.StatusMethodNotAllowed, h.send(http.MethodPut, PathToken, "", nil).Code)
	assert.Equal(t, http.StatusMethodNotAllowed, h.send(http.MethodOptions, PathToken, "", nil).Code, "CORS preflights are never answered")
}

// GET requests with the header, the way Google Cloud's URL-sourced credentials send them
func (h *harness) getToken(query string) *httptest.ResponseRecorder {
	return h.send(http.MethodGet, PathToken+"?"+query, "", map[string]string{HeaderRequest: "true"})
}

func TestTokenGet(t *testing.T) {
	h := newHarness(t, nil)
	resp, claims := verify(t, h, h.getToken("audience=sts.amazonaws.com&algorithm=RS256&lifetime_seconds=120"))
	assert.Equal(t, "RS256", resp.Algorithm)
	assert.Equal(t, audAWS, claims["aud"])
	assert.Equal(t, testNow.Add(2*time.Minute), resp.ExpiresAt)
	// URL-encoded audiences
	assert.Equal(t, "audience-not-granted", problemType(t, h.getToken("audience=https%3A%2F%2Fapi.example.com")))
	h.node.CapMap = grants(`{"audiences":["https://api.example.com"]}`)
	verify(t, h, h.getToken("audience=https%3A%2F%2Fapi.example.com"))
	tests := []struct {
		name    string
		query   string
		headers map[string]string
		status  int
		want    string
	}{
		{"no header", "audience=sts.amazonaws.com", nil, http.StatusBadRequest, "missing-request-header"},
		{"wrong header value", "audience=sts.amazonaws.com", map[string]string{HeaderRequest: "1"}, http.StatusBadRequest, "missing-request-header"},
		{"no audience", "", map[string]string{HeaderRequest: "true"}, http.StatusBadRequest, "missing-audience"},
		{"repeated audience", "audience=a&audience=b", map[string]string{HeaderRequest: "true"}, http.StatusBadRequest, "invalid-request"},
		{"unknown parameter", "audience=sts.amazonaws.com&resource=x", map[string]string{HeaderRequest: "true"}, http.StatusBadRequest, "invalid-request"},
		{"malformed query", "audience=%zz", map[string]string{HeaderRequest: "true"}, http.StatusBadRequest, "invalid-request"},
		{"lifetime not a number", "audience=sts.amazonaws.com&lifetime_seconds=5m", map[string]string{HeaderRequest: "true"}, http.StatusBadRequest, "invalid-lifetime"},
		{"unknown algorithm", "audience=sts.amazonaws.com&algorithm=PS256", map[string]string{HeaderRequest: "true"}, http.StatusBadRequest, "unknown-algorithm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := h.send(http.MethodGet, PathToken+"?"+tt.query, "", tt.headers)
			assert.Equal(t, tt.status, rec.Code, rec.Body.String())
			assert.Equal(t, tt.want, problemType(t, rec))
		})
	}
	t.Run("HEAD doesn't issue tokens", func(t *testing.T) {
		rec := h.send(http.MethodHead, PathToken+"?audience=sts.amazonaws.com", "", map[string]string{HeaderRequest: "true"})
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.Equal(t, "GET, POST", rec.Header().Get("Allow"))
	})
}

func TestTokenLifetime(t *testing.T) {
	h := newHarness(t, nil)
	for body, want := range map[string]time.Duration{
		`{"audience":"sts.amazonaws.com"}`:                         5 * time.Minute,
		`{"audience":"sts.amazonaws.com","lifetime_seconds":60}`:   time.Minute,
		`{"audience":"sts.amazonaws.com","lifetime_seconds":299}`:  299 * time.Second,
		`{"audience":"sts.amazonaws.com","lifetime_seconds":3600}`: 5 * time.Minute,
		// Too many seconds for a time.Duration
		`{"audience":"sts.amazonaws.com","lifetime_seconds":9223372037}`:          5 * time.Minute,
		`{"audience":"sts.amazonaws.com","lifetime_seconds":9223372036854775807}`: 5 * time.Minute,
	} {
		resp, claims := verify(t, h, h.token(body))
		assert.Equal(t, testNow.Add(want), resp.ExpiresAt, body)
		assert.InDelta(t, float64(testNow.Add(want).Unix()), claims["exp"], 0, body)
	}
	for _, body := range []string{
		`{"audience":"sts.amazonaws.com","lifetime_seconds":59}`,
		`{"audience":"sts.amazonaws.com","lifetime_seconds":-1}`,
	} {
		assert.Equal(t, "invalid-lifetime", problemType(t, h.token(body)), body)
	}
	assert.Equal(t, "invalid-request", problemType(t, h.token(`{"audience":"sts.amazonaws.com","lifetime_seconds":90.5}`)))
	// The node's key expiry still wins
	h.node.KeyExpiry = testNow.Add(90 * time.Second)
	resp, _ := verify(t, h, h.token(`{"audience":"sts.amazonaws.com","lifetime_seconds":120}`))
	assert.Equal(t, testNow.Add(90*time.Second), resp.ExpiresAt)
}

func TestTokenAudience(t *testing.T) {
	h := newHarness(t, nil)
	rec := h.token(`{"audience":"https://other.example.com"}`)
	assert.Equal(t, "audience-not-configured", problemType(t, rec))
	rec = h.token(`{"audience":"https://api.example.com"}`)
	assert.Equal(t, "audience-not-granted", problemType(t, rec))
	rec = h.token(`{"audience":" sts.amazonaws.com"}`)
	assert.Equal(t, "audience-not-configured", problemType(t, rec), "audiences match exactly")
}

func TestTokenAuthorization(t *testing.T) {
	t.Run("nodes without grants", func(t *testing.T) {
		h := newHarness(t, nil)
		h.node.CapMap = nil
		assert.Equal(t, "audience-not-granted", problemType(t, h.token(`{"audience":"sts.amazonaws.com"}`)))
		h = newHarness(t, func(c *config.Config) { c.Issuer.RequireGrant = false })
		h.node.CapMap = nil
		verify(t, h, h.token(`{"audience":"https://api.example.com"}`))
	})
	t.Run("subject from grants", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.Subject = config.SubjectGrant })
		h.node.CapMap = grants(`{"audiences":["sts.amazonaws.com"],"subject":"fleet"}`)
		resp, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
		assert.Equal(t, "fleet", claims["sub"])
		assert.Equal(t, "fleet", resp.Subject)
	})
	t.Run("conflicting subjects", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.Subject = config.SubjectGrant })
		h.node.CapMap = grants(
			`{"audiences":["sts.amazonaws.com"],"subject":"a"}`,
			`{"audiences":["sts.amazonaws.com"],"subject":"b"}`,
		)
		assert.Equal(t, "ambiguous-subject", problemType(t, h.token(`{"audience":"sts.amazonaws.com"}`)))
	})
	t.Run("subject from name", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.Subject = config.SubjectNodeName })
		_, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
		assert.Equal(t, "web.example.ts.net", claims["sub"])
	})
	t.Run("invalid grants are logged", func(t *testing.T) {
		h := newHarness(t, nil)
		h.node.CapMap = grants(`{"audiences":["sts.amazonaws.com"],"role":"x"}`)
		assert.Equal(t, "audience-not-granted", problemType(t, h.token(`{"audience":"sts.amazonaws.com"}`)))
		assert.Contains(t, h.logs.String(), "Skipped an invalid tsiam grant")
	})
}

func TestTokenClaims(t *testing.T) {
	const grant = `{"audiences":["sts.amazonaws.com"],"subject":"agentd","caller":["agent","run"],"subject_claims":["agent"]}`
	harness := func(t *testing.T) *harness {
		h := newHarness(t, func(c *config.Config) { c.Issuer.Subject = config.SubjectGrant })
		h.node.CapMap = grants(grant)
		return h
	}
	t.Run("in the caller claim, and the subject", func(t *testing.T) {
		h := harness(t)
		resp, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com","claims":{"agent":"researcher","run":"42"}}`))
		assert.Equal(t, "agentd:agent:researcher", claims["sub"])
		assert.Equal(t, "agentd:agent:researcher", resp.Subject)
		assert.Equal(t, map[string]any{"agent": "researcher", "run": "42"}, claims[config.DefaultCallerClaim])
		assert.Equal(t, map[string]string{"agent": "researcher", "run": "42"}, resp.Claims)
		assert.NotNil(t, claims[config.DefaultClaim], "the identity claim stays")
		assert.Contains(t, h.logs.String(), "researcher")
	})
	t.Run("none", func(t *testing.T) {
		h := harness(t)
		resp, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
		assert.Equal(t, "agentd", claims["sub"])
		assert.NotContains(t, claims, config.DefaultCallerClaim)
		assert.Empty(t, resp.Claims)
	})
	t.Run("named by config", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.CallerClaim = "workload" })
		h.node.CapMap = grants(grant)
		_, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com","claims":{"run":"42"}}`))
		assert.Equal(t, map[string]any{"run": "42"}, claims["workload"])
	})
	t.Run("not granted", func(t *testing.T) {
		h := harness(t)
		rec := h.token(`{"audience":"sts.amazonaws.com","claims":{"agent":"a","person":"p"}}`)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "claim-not-granted", problemType(t, rec))
		assert.Contains(t, rec.Body.String(), `\"person\"`)
		h = newHarness(t, func(c *config.Config) { c.Issuer.RequireGrant = false })
		h.node.CapMap = nil
		assert.Equal(t, "claim-not-granted", problemType(t, h.token(`{"audience":"https://api.example.com","claims":{"agent":"a"}}`)))
	})
	t.Run("invalid", func(t *testing.T) {
		h := harness(t)
		many := map[string]string{}
		for i := range authz.MaxClaims + 1 {
			many["c"+strconv.Itoa(i)] = "v"
		}
		tooMany, err := json.Marshal(TokenRequest{Audience: "sts.amazonaws.com", Claims: many})
		require.NoError(t, err)
		for name, body := range map[string]string{
			"too many":         string(tooMany),
			"name":             `{"audience":"sts.amazonaws.com","claims":{"a b":"x"}}`,
			"empty value":      `{"audience":"sts.amazonaws.com","claims":{"agent":""}}`,
			"long value":       `{"audience":"sts.amazonaws.com","claims":{"agent":"` + strings.Repeat("v", authz.MaxClaimValueLength+1) + `"}}`,
			"control chars":    `{"audience":"sts.amazonaws.com","claims":{"agent":"a\u0000b"}}`,
			"not a string":     `{"audience":"sts.amazonaws.com","claims":{"agent":1}}`,
			"colon in subject": `{"audience":"sts.amazonaws.com","claims":{"agent":"a:b"}}`,
		} {
			t.Run(name, func(t *testing.T) {
				rec := h.token(body)
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				assert.Contains(t, []string{"invalid-claims", "invalid-request"}, problemType(t, rec))
			})
		}
		rec := h.token(`{"audience":"sts.amazonaws.com","claims":{"run":"a:b"}}`)
		verify(t, h, rec)
	})
	t.Run("conflicting subject claims", func(t *testing.T) {
		h := harness(t)
		h.node.CapMap = grants(grant, `{"audiences":["sts.amazonaws.com"],"subject":"agentd","caller":["agent"]}`)
		assert.Equal(t, "ambiguous-subject", problemType(t, h.token(`{"audience":"sts.amazonaws.com"}`)))
	})
	t.Run("not in GET requests", func(t *testing.T) {
		rec := harness(t).getToken("audience=sts.amazonaws.com&claims=x")
		assert.Equal(t, "invalid-request", problemType(t, rec))
	})
}

// Some relying parties' rules read only a token's top level, so a grant can copy claims there
func TestTokenTopLevelClaims(t *testing.T) {
	const grant = `{"audiences":["https://api.example.com"],"subject":"agentd","caller":["agent_id","team"],"subject_claims":["agent_id"],"claims":["team"]}`
	harness := func(t *testing.T, edit func(*config.Config)) *harness {
		h := newHarness(t, edit)
		h.node.CapMap = grants(grant, `{"audiences":["sts.amazonaws.com"],"caller":["team"]}`)
		return h
	}
	for name, profile := range map[string]string{"a WAG": `,"profile":"wag"`, "another token": ""} {
		t.Run("in "+name, func(t *testing.T) {
			h := harness(t, func(c *config.Config) { c.Issuer.Subject = config.SubjectGrant })
			resp, claims := verify(t, h, h.token(`{"audience":"https://api.example.com","claims":{"agent_id":"0193e7a0","team":"data"}`+profile+`}`))
			assert.Equal(t, "data", claims["team"])
			assert.NotContains(t, claims, "agent_id", "only those the grant lists")
			assert.Equal(t, "agentd:agent_id:0193e7a0", claims["sub"])
			want := map[string]string{"agent_id": "0193e7a0", "team": "data"}
			assert.Equal(t, map[string]any{"agent_id": "0193e7a0", "team": "data"}, claims[config.DefaultCallerClaim], "all of them stay there")
			assert.Equal(t, want, resp.Claims)
		})
	}
	t.Run("left out when the request doesn't set it", func(t *testing.T) {
		h := harness(t, nil)
		_, claims := verify(t, h, h.token(`{"audience":"https://api.example.com","claims":{"agent_id":"0193e7a0"}}`))
		assert.NotContains(t, claims, "team")
	})
	t.Run("only for the grant's audiences", func(t *testing.T) {
		h := harness(t, nil)
		_, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com","claims":{"team":"data"}}`))
		assert.NotContains(t, claims, "team")
		assert.Equal(t, map[string]any{"team": "data"}, claims[config.DefaultCallerClaim])
	})
	t.Run("never in place of tsiam's own", func(t *testing.T) {
		h := harness(t, func(c *config.Config) { c.Issuer.Claim = "team" })
		rec := h.token(`{"audience":"https://api.example.com","claims":{"team":"data"}}`)
		assert.Equal(t, "audience-not-granted", problemType(t, rec))
		assert.Contains(t, h.logs.String(), "is one that tsiam sets")
	})
}

// A WAG for an agent: the typ header says what it is, sub names the agent for good, and the nickname is for showing
func TestTokenWAG(t *testing.T) {
	const grant = `{"audiences":["https://api.example.com"],"subject":"agentd","caller":["agent_id"],"subject_claims":["agent_id"],"scopes":["metrics:read","logs:read"]}`
	harness := func(t *testing.T, subject string) *harness {
		h := newHarness(t, func(c *config.Config) { c.Issuer.Subject = subject })
		h.node.CapMap = grants(grant, `{"audiences":["sts.amazonaws.com"]}`)
		return h
	}
	header := func(t *testing.T, token string) map[string]any {
		parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
		require.NoError(t, err)
		return parsed.Header
	}
	t.Run("issued", func(t *testing.T) {
		h := harness(t, config.SubjectGrant)
		rec := h.token(`{"audience":"https://api.example.com","profile":"wag","nickname":"Researcher","claims":{"agent_id":"0193e7a0"}}`)
		resp, claims := verify(t, h, rec)
		assert.Equal(t, "oauth-wag+jwt", header(t, resp.Token)["typ"])
		assert.Equal(t, ProfileWAG, resp.Profile)
		assert.Equal(t, "agentd:agent_id:0193e7a0", claims["sub"])
		assert.Equal(t, audAPI, claims["aud"])
		assert.Equal(t, "Researcher", claims["nickname"])
		assert.NotEmpty(t, claims["jti"])
		exp, ok := claims["exp"].(float64)
		require.True(t, ok)
		iat, ok := claims["iat"].(float64)
		require.True(t, ok)
		assert.InDelta(t, 300, exp-iat, 0, "an issuer.ttl of 5m: short, as the draft asks")
		assert.Contains(t, h.logs.String(), "profile=wag nickname=Researcher")
	})
	t.Run("other tokens stay JWTs", func(t *testing.T) {
		h := harness(t, config.SubjectGrant)
		resp, claims := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
		assert.Equal(t, "JWT", header(t, resp.Token)["typ"])
		assert.Empty(t, resp.Profile)
		assert.NotContains(t, claims, "nickname")
	})
	t.Run("by GET", func(t *testing.T) {
		h := harness(t, config.SubjectNodeID)
		resp, _ := verify(t, h, h.getToken("audience=https%3A%2F%2Fapi.example.com&profile=wag"))
		assert.Equal(t, "oauth-wag+jwt", header(t, resp.Token)["typ"])
		assert.Equal(t, "invalid-request", problemType(t, h.getToken("audience=https%3A%2F%2Fapi.example.com&profile=wag&nickname=x")))
		_, claims := verify(t, h, h.getToken("audience=https%3A%2F%2Fapi.example.com&profile=wag&scope=logs%3Aread"))
		assert.Equal(t, "logs:read", claims["scope"])
	})
	t.Run("scope", func(t *testing.T) {
		h := harness(t, config.SubjectGrant)
		resp, claims := verify(t, h, h.token(`{"audience":"https://api.example.com","profile":"wag","scope":"metrics:read logs:read"}`))
		assert.Equal(t, "metrics:read logs:read", claims["scope"], "as the request asserted it")
		assert.Equal(t, "metrics:read logs:read", resp.Scope)
		assert.Contains(t, h.logs.String(), `scope="metrics:read logs:read"`)
		_, claims = verify(t, h, h.token(`{"audience":"https://api.example.com","profile":"wag"}`))
		assert.NotContains(t, claims, "scope")
	})
	t.Run("lives five minutes at most", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.TTL = time.Hour })
		h.node.CapMap = grants(grant, `{"audiences":["sts.amazonaws.com"]}`)
		life := func(body string) time.Duration {
			resp, _ := verify(t, h, h.token(body))
			return resp.ExpiresAt.Sub(resp.IssuedAt)
		}
		assert.Equal(t, signing.MaxWAGLifetime, life(`{"audience":"https://api.example.com","profile":"wag"}`))
		assert.Equal(t, signing.MaxWAGLifetime, life(`{"audience":"https://api.example.com","profile":"wag","lifetime_seconds":3600}`))
		assert.Equal(t, 2*time.Minute, life(`{"audience":"https://api.example.com","profile":"wag","lifetime_seconds":120}`), "shorter, as asked")
		assert.Equal(t, time.Hour, life(`{"audience":"https://api.example.com"}`), "other tokens live issuer.ttl")
	})
	for name, tt := range map[string]struct {
		subject string
		body    string
		status  int
		want    string
	}{
		"unknown profile":           {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"jwt"}`, http.StatusBadRequest, "invalid-profile"},
		"nickname without profile":  {config.SubjectGrant, `{"audience":"https://api.example.com","nickname":"R"}`, http.StatusBadRequest, "invalid-nickname"},
		"long nickname":             {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"wag","nickname":"` + strings.Repeat("é", MaxNicknameLength+1) + `"}`, http.StatusBadRequest, "invalid-nickname"},
		"nickname control chars":    {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"wag","nickname":"a\u0000b"}`, http.StatusBadRequest, "invalid-nickname"},
		"audience not an issuer":    {config.SubjectGrant, `{"audience":"sts.amazonaws.com","profile":"wag"}`, http.StatusBadRequest, "invalid-audience"},
		"subject from a node name":  {config.SubjectNodeName, `{"audience":"https://api.example.com","profile":"wag"}`, http.StatusForbidden, "unstable-subject"},
		"audience not configured":   {config.SubjectGrant, `{"audience":"https://other.example.com","profile":"wag"}`, http.StatusForbidden, "audience-not-configured"},
		"nickname of 64 characters": {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"wag","nickname":"` + strings.Repeat("é", MaxNicknameLength) + `"}`, http.StatusOK, ""},
		"scope without the profile": {config.SubjectGrant, `{"audience":"https://api.example.com","scope":"metrics:read"}`, http.StatusBadRequest, "invalid-scope"},
		"scope with two spaces":     {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"wag","scope":"metrics:read  logs:read"}`, http.StatusBadRequest, "invalid-scope"},
		"scope with a quote":        {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"wag","scope":"a\"b"}`, http.StatusBadRequest, "invalid-scope"},
		"scope not granted":         {config.SubjectGrant, `{"audience":"https://api.example.com","profile":"wag","scope":"metrics:read admin"}`, http.StatusForbidden, "scope-not-granted"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := harness(t, tt.subject).token(tt.body)
			assert.Equal(t, tt.status, rec.Code, rec.Body.String())
			if tt.want != "" {
				assert.Equal(t, tt.want, problemType(t, rec))
			}
		})
	}
}

func TestIsIssuerURL(t *testing.T) {
	for s, want := range map[string]bool{
		"https://as.example.com":          true,
		"https://as.example.com/tenant/1": true,
		"sts.amazonaws.com":               false,
		"http://as.example.com":           false,
		"https://":                        false,
		"https://u:p@as.example.com":      false,
		"https://as.example.com?x=1":      false,
		"https://as.example.com?":         false,
		"https://as.example.com#a":        false,
		"https://as.example.com#":         false,
		"api://AzureADTokenExchange":      false,
	} {
		assert.Equal(t, want, isIssuerURL(s), s)
	}
}

func TestTokenNodeChecks(t *testing.T) {
	tests := []struct {
		name   string
		change func(h *harness)
		want   string
	}{
		{"whois fails", func(h *harness) { h.whoErr = errors.New("boom") }, "unknown-node"},
		{"no node ID", func(h *harness) { h.node.NodeID = "" }, "unknown-node"},
		{"shared node", func(h *harness) { h.node.Shared = true }, "foreign-node"},
		{"other tailnet", func(h *harness) { h.node.Name = "web.other.ts.net" }, "foreign-node"},
		{"expired key", func(h *harness) { h.node.KeyExpired = true }, "expired-node-key"},
		{"key expiry passed", func(h *harness) { h.node.KeyExpiry = testNow }, "expired-node-key"},
		{"key expires within a second", func(h *harness) { h.node.KeyExpiry = testNow.Add(999 * time.Millisecond) }, "expired-node-key"},
		{"jailed", func(h *harness) { h.node.Jailed = true }, "restricted-node"},
		{"PeerAPI only", func(h *harness) { h.node.PeerAPIOnly = true }, "restricted-node"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, nil)
			tt.change(h)
			rec := h.token(`{"audience":"sts.amazonaws.com"}`)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.Equal(t, tt.want, problemType(t, rec))
		})
	}
}

func TestTokenLifetimeCappedByKeyExpiry(t *testing.T) {
	h := newHarness(t, nil)
	h.node.KeyExpiry = testNow.Add(2 * time.Minute)
	resp, _ := verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
	assert.Equal(t, testNow.Add(2*time.Minute), resp.ExpiresAt)
}

func TestFunnel(t *testing.T) {
	h := newHarness(t, nil)
	funnel := map[string]string{hdrFunnel: "198.51.100.7", "Content-Type": "application/json", HeaderRequest: "true"}
	assert.Equal(t, http.StatusOK, h.send(http.MethodGet, oidc.JWKSPath, "", funnel).Code)
	assert.Equal(t, http.StatusOK, h.send(http.MethodHead, oidc.DiscoveryPath, "", funnel).Code)
	for _, req := range [][2]string{
		{http.MethodPost, PathToken},
		{http.MethodGet, PathToken + "?audience=sts.amazonaws.com"},
		{http.MethodPost, oidc.JWKSPath},
		{http.MethodGet, PathHealth},
		{http.MethodGet, "/"},
		{http.MethodGet, "/.well-known/other"},
	} {
		assert.Equal(t, http.StatusNotFound, h.send(req[0], req[1], `{"audience":"sts.amazonaws.com"}`, funnel).Code, req)
	}
	assert.Equal(t, http.StatusNotFound, h.send(http.MethodPost, PathToken, strings.Repeat("x", maxBodyBytes+1), funnel).Code, "a large body gets the same answer")
	// Connections that ConnContext didn't see are treated like Funnel
	unknown := map[string]string{hdrUnknown: "1", "Content-Type": "application/json"}
	assert.Equal(t, http.StatusNotFound, h.send(http.MethodPost, PathToken, `{"audience":"sts.amazonaws.com"}`, unknown).Code)
	assert.Equal(t, http.StatusOK, h.send(http.MethodGet, oidc.JWKSPath, "", unknown).Code)
}

func TestAccessLogAndTraces(t *testing.T) {
	for _, tc := range []struct {
		name       string
		method     string
		path       string
		body       string
		funnel     string
		wantStatus int
		wantClient string
		wantRoute  string
	}{
		{"tailnet", http.MethodGet, oidc.JWKSPath, "", "", http.StatusOK, "100.64.1.1", oidc.JWKSPath},
		{"funnel", http.MethodGet, oidc.JWKSPath, "", "198.51.100.7", http.StatusOK, "198.51.100.7", oidc.JWKSPath},
		{"large body", http.MethodPost, PathToken, strings.Repeat("x", maxBodyBytes+1), "", http.StatusRequestEntityTooLarge, "100.64.1.1", ""},
		{"token", http.MethodPost, PathToken, `{"audience":"sts.amazonaws.com"}`, "", http.StatusOK, "100.64.1.1", PathToken},
		{"refused token", http.MethodPost, PathToken, `{"audience":"https://api.example.com"}`, "", http.StatusForbidden, "100.64.1.1", PathToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			spans := tracetest.NewSpanRecorder()
			// otelhttp takes the tracer provider from the span in the request's context
			tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
			ctx, _ := tp.Tracer("test").Start(t.Context(), "parent")
			req := httptest.NewRequestWithContext(ctx, tc.method, tc.path, strings.NewReader(tc.body))
			req.Host = testHost
			req.RemoteAddr = testRemote
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-For", "203.0.113.66")
			if tc.funnel != "" {
				req.Header.Set(hdrFunnel, tc.funnel)
			}
			rec := httptest.NewRecorder()
			h.srv.Handler().ServeHTTP(rec, req)
			assert.Equal(t, tc.wantStatus, rec.Code)
			require.Len(t, spans.Ended(), 1)
			span := spans.Ended()[0]
			attrs := attribute.NewSet(span.Attributes()...)
			client, ok := attrs.Value("client.address")
			require.True(t, ok)
			assert.Equal(t, tc.wantClient, client.AsString())
			route, ok := attrs.Value("http.route")
			assert.Equal(t, tc.wantRoute != "", ok)
			if ok {
				assert.Equal(t, tc.wantRoute, route.AsString())
				assert.Equal(t, tc.method+" "+tc.wantRoute, span.Name())
			}
			logs := h.logs.String()
			assert.Contains(t, logs, strconv.Itoa(tc.wantStatus)+": "+http.StatusText(tc.wantStatus))
			for line := range strings.Lines(logs) {
				assert.Equal(t, 1, strings.Count(line, "trace_id="+span.SpanContext().TraceID().String()), line)
			}
			assert.NotContains(t, logs, "203.0.113.66")
			if tc.funnel == "" {
				assert.NotContains(t, logs, "funnelClient")
			} else {
				assert.Contains(t, logs, "funnelClient="+tc.funnel)
			}
		})
	}
}

// Every refusal is logged with its reason and the caller's address, and has the security headers
func TestRefusalsAreLogged(t *testing.T) {
	const granted = `{"audience":"sts.amazonaws.com"}`
	with := func(name string, value string) map[string]string {
		return map[string]string{"Content-Type": "application/json", name: value}
	}
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		body    string
		headers map[string]string
		status  int
		want    string
	}{
		{"malformed body", http.MethodPost, PathToken, "{", jsonHeaders, http.StatusBadRequest, "problem=invalid-request"},
		{"unknown algorithm", http.MethodPost, PathToken, `{"audience":"sts.amazonaws.com","algorithm":"HS256"}`, jsonHeaders, http.StatusBadRequest, "problem=unknown-algorithm"},
		{"browser", http.MethodPost, PathToken, granted, with("Origin", "https://evil.example.com"), http.StatusForbidden, "problem=browser-request"},
		{"audience", http.MethodPost, PathToken, `{"audience":"https://api.example.com"}`, jsonHeaders, http.StatusForbidden, "problem=audience-not-granted"},
		{"large body", http.MethodPost, PathToken, strings.Repeat("x", maxBodyBytes+1), jsonHeaders, http.StatusRequestEntityTooLarge, "problem=body-too-large"},
		{"funnel to the token endpoint", http.MethodPost, PathToken, granted, with(hdrFunnel, "198.51.100.7"), http.StatusNotFound, "funnelClient=198.51.100.7"},
		{"unknown path", http.MethodGet, "/token", "", nil, http.StatusNotFound, "request.path=/token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			rec := h.send(tc.method, tc.path, tc.body, tc.headers)
			assert.Equal(t, tc.status, rec.Code)
			assert.NotEmpty(t, rec.Header().Get("Strict-Transport-Security"))
			assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
			logs := h.logs.String()
			assert.Contains(t, logs, "request.ip="+testRemote)
			assert.Contains(t, logs, tc.want)
		})
	}
}

func TestKnownHost(t *testing.T) {
	h := newHarness(t, nil)
	for host, want := range map[string]int{
		testHost:                http.StatusOK,
		"TSIAM.example.ts.net.": http.StatusOK,
		"tsiam":                 http.StatusOK,
		testHost + ":443":       http.StatusOK,
		testHost + ":8443":      http.StatusMisdirectedRequest,
		"evil.example.com":      http.StatusMisdirectedRequest,
		"100.64.0.10":           http.StatusMisdirectedRequest,
	} {
		req := httptest.NewRequest(http.MethodGet, PathHealth, nil)
		req.Host = host
		req.RemoteAddr = testRemote
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, want, rec.Code, host)
	}
}

func TestPublicEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	es, rs := testKeys(t)
	rec := h.send(http.MethodGet, oidc.JWKSPath, "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "public, max-age=300", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var set struct {
		Keys []signing.JWK `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &set))
	assert.Equal(t, []signing.JWK{es.JWK(), rs.JWK()}, set.Keys)
	rec = h.send(http.MethodGet, oidc.DiscoveryPath, "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	assert.Equal(t, testIssuer, doc["issuer"])
	assert.Equal(t, testIssuer+"/.well-known/jwks.json", doc["jwks_uri"])
	assert.Equal(t, []any{"ES256", "RS256"}, doc["id_token_signing_alg_values_supported"])
	assert.Contains(t, doc["claims_supported"], "tailscale")
	health := h.send(http.MethodGet, PathHealth, "", nil)
	assert.Equal(t, http.StatusOK, health.Code)
	assert.Equal(t, "ok\n", health.Body.String())
	assert.Equal(t, http.StatusNotFound, h.send(http.MethodGet, "/", "", nil).Code)
	assert.Equal(t, http.StatusNotFound, h.send(http.MethodGet, "/token", "", nil).Code)
}

func TestRateLimits(t *testing.T) {
	body := `{"audience":"sts.amazonaws.com"}`
	t.Run("token requests per node", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.RateLimit = 2 })
		for range 2 {
			assert.Equal(t, http.StatusOK, h.token(body).Code)
		}
		rec := h.token(body)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		assert.Equal(t, "rate-limited", problemType(t, rec))
	})
	t.Run("a node's IPv4 and IPv6 addresses share a limit", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.RateLimit = 1 })
		assert.Equal(t, http.StatusOK, h.token(body).Code)
		req := httptest.NewRequest(http.MethodPost, PathToken, strings.NewReader(body))
		req.Host = testHost
		req.RemoteAddr = "[fd7a:115c:a1e0:ab12:4843:cd96:6240:101]:41000"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	})
	t.Run("disabled", func(t *testing.T) {
		h := newHarness(t, func(c *config.Config) { c.Issuer.RateLimit = 0 })
		for range 70 {
			require.Equal(t, http.StatusOK, h.token(body).Code)
		}
	})
	t.Run("public endpoints", func(t *testing.T) {
		h := newHarness(t, nil)
		for range publicRatePerSecond {
			h.send(http.MethodGet, oidc.JWKSPath, "", nil)
		}
		assert.Equal(t, http.StatusTooManyRequests, h.send(http.MethodGet, oidc.DiscoveryPath, "", nil).Code)
	})
	t.Run("rejected Funnel requests count against the public limit", func(t *testing.T) {
		h := newHarness(t, nil)
		funnel := map[string]string{hdrFunnel: "198.51.100.7"}
		for range publicRatePerSecond {
			assert.Equal(t, http.StatusNotFound, h.send(http.MethodGet, PathHealth, "", funnel).Code)
		}
		assert.Equal(t, http.StatusTooManyRequests, h.send(http.MethodGet, oidc.JWKSPath, "", funnel).Code)
		// Other Funnel clients have their own limit
		assert.Equal(t, http.StatusOK, h.send(http.MethodGet, oidc.JWKSPath, "", map[string]string{hdrFunnel: "198.51.100.8"}).Code)
	})
}

func TestMetrics(t *testing.T) {
	sum := func(t *testing.T, h *harness) (int64, attribute.Set) {
		t.Helper()
		var rm metricdata.ResourceMetrics
		require.NoError(t, h.reader.Collect(t.Context(), &rm))
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "tsiam.tokens.issued" {
					data, ok := m.Data.(metricdata.Sum[int64])
					require.True(t, ok, "tsiam.tokens.issued is a sum, not a %T", m.Data)
					points := data.DataPoints
					require.Len(t, points, 1)
					return points[0].Value, points[0].Attributes
				}
			}
		}
		t.Fatal("tsiam.tokens.issued not found")
		return 0, attribute.Set{}
	}
	h := newHarness(t, nil)
	verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
	n, attrs := sum(t, h)
	assert.Equal(t, int64(1), n)
	v, ok := attrs.Value("audience")
	require.True(t, ok)
	assert.Equal(t, audAWS, v.AsString())
	v, ok = attrs.Value("algorithm")
	require.True(t, ok)
	assert.Equal(t, "ES256", v.AsString())
	assert.False(t, attrs.HasValue("node"))
	h = newHarness(t, func(c *config.Config) { c.Metrics.NodeAttribute = true })
	verify(t, h, h.token(`{"audience":"sts.amazonaws.com"}`))
	_, attrs = sum(t, h)
	v, ok = attrs.Value("node")
	require.True(t, ok)
	assert.Equal(t, "web.example.ts.net", v.AsString())
}

func TestRecoverPanics(t *testing.T) {
	h := newHarness(t, nil)
	panicky := h.srv.recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	panicky.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "internal-error", problemType(t, rec))
	assert.Contains(t, h.logs.String(), "Panic while serving a request")
	started := h.srv.recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte("partial"))
		assert.NoError(t, err)
		panic("boom")
	}))
	assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
		started.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	})
}

func TestServe(t *testing.T) {
	h := newHarness(t, nil)
	// With the real ConnContext, plain connections are tailnet connections
	h.srv.classify = tailnet.Classify
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ln) }()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+PathHealth, nil)
	require.NoError(t, err)
	req.Host = testHost
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Serve didn't return after the context was canceled")
	}
}

func TestNewErrors(t *testing.T) {
	es, _ := testKeys(t)
	issuer, err := signing.NewIssuer(signing.IssuerOptions{Issuer: testIssuer, Claim: "tailscale", CallerClaim: "caller", Keys: []*signing.Key{es}})
	require.NoError(t, err)
	whoIs := func(context.Context, string) (tailnet.Identity, error) { return tailnet.Identity{}, nil }
	cfg := testConfig()
	for name, opts := range map[string]Options{
		"no config":   {Hostname: testHost, Issuer: issuer, WhoIs: whoIs},
		"no hostname": {Config: cfg, Issuer: issuer, WhoIs: whoIs},
		"no issuer":   {Config: cfg, Hostname: testHost, WhoIs: whoIs},
		"no whois":    {Config: cfg, Hostname: testHost, Issuer: issuer},
	} {
		_, err := New(opts)
		require.Error(t, err, name)
	}
}

// A ResponseWriter whose client has gone away
type brokenWriter struct {
	header http.Header
	status int
}

func (b *brokenWriter) Header() http.Header       { return b.header }
func (b *brokenWriter) WriteHeader(status int)    { b.status = status }
func (b *brokenWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset by peer") }

func TestResponseErrors(t *testing.T) {
	t.Run("internal error body matches probInternal", func(t *testing.T) {
		body, err := json.Marshal(probInternal)
		require.NoError(t, err)
		assert.Equal(t, internalErrorBody, string(body)+"\n")
	})
	t.Run("failed writes are logged", func(t *testing.T) {
		h := newHarness(t, nil)
		w := &brokenWriter{header: http.Header{}}
		h.srv.writeProblem(w, httptest.NewRequest(http.MethodGet, "/v1/token", nil), probMissingAudience)
		assert.Equal(t, http.StatusBadRequest, w.status)
		assert.Contains(t, h.logs.String(), "Failed to send the response")
		assert.Contains(t, h.logs.String(), "connection reset by peer")
	})
	t.Run("values that can't be encoded become internal errors", func(t *testing.T) {
		h := newHarness(t, nil)
		rec := httptest.NewRecorder()
		h.srv.writeJSON(rec, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, "application/json", map[string]any{"bad": make(chan int)})
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "internal-error", problemType(t, rec))
		assert.Contains(t, h.logs.String(), "Failed to encode a response")
	})
	t.Run("malformed Content-Type", func(t *testing.T) {
		h := newHarness(t, nil)
		rec := h.send(http.MethodPost, PathToken, `{"audience":"sts.amazonaws.com"}`, map[string]string{"Content-Type": "application/json; charset"})
		assert.Equal(t, "unsupported-media-type", problemType(t, rec))
		assert.Contains(t, rec.Body.String(), "malformed")
	})
}
