package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/pubisu/tsiam/internal/buildinfo"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/hpkekeeper"
	"github.com/pubisu/tsiam/internal/server"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/tailnet"
)

const fakeName = "tsiam.example.ts.net"

// Runs the CLI with args, returning stdout and stderr
func run(t *testing.T, ctx context.Context, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := newRootCommand()
	root.SetArgs(args)
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	err := root.ExecuteContext(ctx)
	return stdout.String(), stderr.String(), err
}

// Runs the test in an empty directory, with no configuration file to find
func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, ".config"))
	t.Setenv(config.EnvFile, "")
	return dir
}

func writeConfig(t *testing.T, dir string, content string) string {
	t.Helper()
	p := filepath.Join(dir, "tsiam.yaml")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func fileURL(dir string) string {
	return "file://" + filepath.ToSlash(dir)
}

func TestVersion(t *testing.T) {
	out, _, err := run(t, t.Context(), "version")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(out, "tsiam "))
	assert.Contains(t, out, "FIPS 140-3 module: "+buildinfo.FIPS140())
}

func TestHelp(t *testing.T) {
	out, _, err := run(t, t.Context(), "--help")
	require.NoError(t, err)
	for _, s := range []string{"serve", "jwks", "token", "keygen", "version", "--config"} {
		assert.Contains(t, out, s)
	}
	out, _, err = run(t, t.Context(), "serve", "--help")
	require.NoError(t, err)
	for _, s := range []string{"--hostname", "--state-dir", "--funnel", "--issuer-url", "--log-level", "--log-format"} {
		assert.Contains(t, out, s)
	}
	_, _, err = run(t, t.Context(), "serve", "extra")
	require.Error(t, err)
	_, _, err = run(t, t.Context(), "nope")
	require.Error(t, err)
}

func TestKeygen(t *testing.T) {
	t.Run("stdout", func(t *testing.T) {
		out, _, err := run(t, t.Context(), "keygen")
		require.NoError(t, err)
		key, err := hpkekeeper.ParseKey([]byte(out))
		require.NoError(t, err)
		assert.Equal(t, hpkekeeper.DefaultKEM, key.KEM())
	})
	t.Run("file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "encryption.key")
		_, stderr, err := run(t, t.Context(), "keygen", "--kem", "MLKEM1024", "-o", p)
		require.NoError(t, err)
		assert.Contains(t, stderr, "signing.encryption_key")
		assert.Contains(t, stderr, "hpke://")
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		key, err := hpkekeeper.ParseKey(data)
		require.NoError(t, err)
		assert.Equal(t, "MLKEM1024", key.KEM())
		if runtime.GOOS != "windows" {
			info, err := os.Stat(p)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
		// The file isn't overwritten without --force
		_, _, err = run(t, t.Context(), "keygen", "-o", p)
		require.ErrorContains(t, err, "--force")
		again, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, data, again)
		_, _, err = run(t, t.Context(), "keygen", "-o", p, "--force")
		require.NoError(t, err)
		replaced, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.NotEqual(t, data, replaced)
	})
	t.Run("unknown KEM", func(t *testing.T) {
		_, _, err := run(t, t.Context(), "keygen", "--kem", "X25519")
		require.ErrorContains(t, err, "unsupported KEM")
	})
}

func TestServeConfigErrors(t *testing.T) {
	dir := isolate(t)
	_, _, err := run(t, t.Context(), "serve", "--config", filepath.Join(dir, "missing.yaml"))
	require.ErrorContains(t, err, "failed to read configuration file")
	p := writeConfig(t, dir, "signing:\n  bucket: mem://\n")
	_, _, err = run(t, t.Context(), "-c", p, "serve")
	require.ErrorContains(t, err, "issuer.audiences")
	_, _, err = run(t, t.Context(), "-c", p, "serve", "--log-format", "xml")
	require.ErrorContains(t, err, "log.format", "flags reach the configuration")
}

// A Tailscale node that serves on a local listener and identifies every caller as the same node
type fakeNode struct {
	ln     net.Listener
	mu     sync.Mutex
	closed bool
	funnel bool
}

func (f *fakeNode) Name() string        { return fakeName }
func (f *fakeNode) Addrs() []netip.Addr { return []netip.Addr{netip.MustParseAddr("100.64.0.1")} }
func (f *fakeNode) Listen(funnel bool) (net.Listener, error) {
	f.funnel = funnel
	return f.ln, nil
}

func (f *fakeNode) WhoIs(context.Context, string) (tailnet.Identity, error) {
	return tailnet.Identity{
		NodeID: "nWORKER",
		Name:   "worker.example.ts.net",
		Tags:   []string{"tag:worker"},
		CapMap: tailcfg.PeerCapMap{buildinfo.Capability: []tailcfg.RawMessage{`{"audiences":["sts.amazonaws.com"],"subject":"fleet"}`}},
	}, nil
}

func (f *fakeNode) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type running struct {
	node *fakeNode
	logs *syncBuffer
	opts tailnet.Options
	stop func() error
}

// Runs serve with a fake node until stop is called; HTTP requests to the node's name reach it
func startServe(t *testing.T, configPath string) *running {
	t.Helper()
	cfg, err := config.Load(config.LoadOptions{File: configPath})
	require.NoError(t, err)
	warnings, err := cfg.Validate()
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	cert, pool := selfSigned(t)
	r := &running{node: &fakeNode{ln: tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})}, logs: &syncBuffer{}}
	prev := startNode
	startNode = func(_ context.Context, opts tailnet.Options) (node, error) {
		r.opts = opts
		return r.node, nil
	}
	t.Cleanup(func() { startNode = prev })
	prevTransport := tokenTransport
	tokenTransport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}
	t.Cleanup(func() { tokenTransport = prevTransport })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, warnings, r.logs) }()
	deadline := time.After(30 * time.Second)
	for !strings.Contains(r.logs.String(), "Serving") {
		select {
		case err := <-done:
			cancel()
			t.Fatalf("serve stopped early: %v\n%s", err, r.logs.String())
		case <-deadline:
			cancel()
			t.Fatalf("serve didn't start\n%s", r.logs.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	r.stop = func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			return fmt.Errorf("serve didn't stop")
		}
	}
	return r
}

// A certificate for the fake node, and a pool that trusts it
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{fakeName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func get(t *testing.T, path string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+fakeName+path, nil)
	require.NoError(t, err)
	resp, err := (&http.Client{Transport: tokenTransport}).Do(req)
	require.NoError(t, err)
	defer func() { assert.NoError(t, resp.Body.Close()) }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	return body
}

type jwks struct {
	Keys []signing.JWK `json:"keys"`
}

func readJWKS(t *testing.T, data []byte) jwks {
	t.Helper()
	var set jwks
	require.NoError(t, json.Unmarshal(data, &set))
	return set
}

func (s jwks) kids() []string {
	ids := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		ids[i] = k.Kid
	}
	return ids
}

// The RSA public key with the kid, decoded from the JWKS
func (s jwks) rsaKey(t *testing.T, kid string) *rsa.PublicKey {
	t.Helper()
	for _, k := range s.Keys {
		if k.Kid != kid {
			continue
		}
		require.Equal(t, "RSA", k.Kty)
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		require.NoError(t, err)
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		require.NoError(t, err)
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	t.Fatalf("no key %s in the JWKS", kid)
	return nil
}

func TestServeEndToEnd(t *testing.T) {
	dir := isolate(t)
	keyFile := filepath.Join(dir, "encryption.key")
	_, _, err := run(t, t.Context(), "keygen", "-o", keyFile)
	require.NoError(t, err)
	configPath := writeConfig(t, dir, `
tailscale:
  hostname: worker-pool
  state_dir: `+filepath.Join(dir, "state")+`
issuer:
  url: https://oidc.example.com/tsiam
  audiences: [sts.amazonaws.com]
  subject: grant
signing:
  algorithms: [RS256, ES256]
  rsa_bits: 2048
  bucket: "`+fileURL(filepath.Join(dir, "keys"))+`"
  encryption_key: "hpke://`+filepath.ToSlash(keyFile)+`"
publish:
  bucket: "`+fileURL(filepath.Join(dir, "public"))+`"
log:
  format: json
`)
	r := startServe(t, configPath)
	assert.Contains(t, r.logs.String(), "Created a signing key")
	assert.Equal(t, "worker-pool", r.opts.Hostname)
	assert.Equal(t, filepath.Join(dir, "state"), r.opts.StateDir)
	assert.False(t, r.opts.NoLogUpload)
	assert.Contains(t, r.logs.String(), `"fips140":"`+buildinfo.FIPS140()+`"`)
	assert.False(t, r.node.funnel)
	// The documents are published under the issuer URL's path, and match what the node serves
	published, err := os.ReadFile(filepath.Join(dir, "public", "tsiam", ".well-known", "jwks.json"))
	require.NoError(t, err)
	set := readJWKS(t, published)
	require.Len(t, set.Keys, 2)
	assert.Equal(t, set, readJWKS(t, get(t, "/.well-known/jwks.json")))
	disc, err := os.ReadFile(filepath.Join(dir, "public", "tsiam", ".well-known", "openid-configuration"))
	require.NoError(t, err)
	assert.Contains(t, string(disc), `"issuer":"https://oidc.example.com/tsiam"`)
	// The token command gets a token from the server
	out, _, err := run(t, t.Context(), "token", "--server", fakeName, "--audience", "sts.amazonaws.com")
	require.NoError(t, err)
	raw := strings.TrimSpace(out)
	claims := jwt.MapClaims{}
	tok, err := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer("https://oidc.example.com/tsiam"),
		jwt.WithAudience("sts.amazonaws.com"),
	).ParseWithClaims(raw, claims, func(tok *jwt.Token) (any, error) {
		kid, ok := tok.Header["kid"].(string)
		if !ok {
			return nil, errors.New("token has no kid")
		}
		return set.rsaKey(t, kid), nil
	})
	require.NoError(t, err)
	assert.Equal(t, "RS256", tok.Header["alg"])
	assert.Equal(t, "fleet", claims["sub"])
	assert.Equal(t, "sts.amazonaws.com", claims["aud"])
	// A GET request with the header, as Google Cloud's URL-sourced credentials send it
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+fakeName+"/v1/token?audience=sts.amazonaws.com&lifetime_seconds=60", nil)
	require.NoError(t, err)
	req.Header.Set(server.HeaderRequest, "true")
	resp, err := (&http.Client{Transport: tokenTransport}).Do(req)
	require.NoError(t, err)
	var got server.TokenResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, time.Minute, got.ExpiresAt.Sub(got.IssuedAt))
	require.NoError(t, r.stop())
	assert.True(t, r.node.closed, "serve leaves the tailnet when it stops")
	// The keys are stored encrypted, and the next start loads them
	for _, name := range []string{"rs256.key", "es256.key"} {
		stored, err := os.ReadFile(filepath.Join(dir, "keys", name))
		require.NoError(t, err)
		assert.True(t, bytes.HasPrefix(stored, []byte("TSH1")), name)
	}
	r = startServe(t, configPath)
	assert.Contains(t, r.logs.String(), "Loaded a signing key")
	assert.Equal(t, set.kids(), readJWKS(t, get(t, "/.well-known/jwks.json")).kids())
	require.NoError(t, r.stop())
}

func TestServeKeysInMemory(t *testing.T) {
	dir := isolate(t)
	configPath := writeConfig(t, dir, `
tailscale:
  funnel: true
issuer:
  url: https://oidc.example.com
  audiences: [sts.amazonaws.com]
signing:
  algorithms: [ES256]
  bucket: mem://
publish:
  bucket: "`+fileURL(filepath.Join(dir, "public"))+`"
`)
	jwksFile := filepath.Join(dir, "public", ".well-known", "jwks.json")
	// A published JWKS that isn't a key set is replaced, with a warning
	require.NoError(t, os.MkdirAll(filepath.Dir(jwksFile), 0o755))
	require.NoError(t, os.WriteFile(jwksFile, []byte("not json"), 0o600))
	r := startServe(t, configPath)
	assert.Contains(t, r.logs.String(), "Created a signing key in memory")
	assert.Contains(t, r.logs.String(), "Replaced a published JWKS")
	assert.True(t, r.node.funnel)
	first := readJWKS(t, mustRead(t, jwksFile)).kids()
	require.Len(t, first, 1)
	require.NoError(t, r.stop())
	// Every start creates a new key; the published JWKS keeps the earlier one for the tokens it signed
	r = startServe(t, configPath)
	second := readJWKS(t, mustRead(t, jwksFile)).kids()
	require.Len(t, second, 2)
	assert.NotEqual(t, first[0], second[0])
	assert.Equal(t, first[0], second[1])
	assert.Equal(t, second[:1], readJWKS(t, get(t, "/.well-known/jwks.json")).kids(), "the node serves only its current key")
	require.NoError(t, r.stop())
}

// A stolen key is replaced, and leaves the published JWKS at once
func TestServeRevokedKey(t *testing.T) {
	dir := isolate(t)
	configPath := writeConfig(t, dir, `
tailscale:
  upload_logs: false
issuer:
  url: https://oidc.example.com
  audiences: [sts.amazonaws.com]
signing:
  algorithms: [ES256]
  bucket: "`+fileURL(filepath.Join(dir, "keys"))+`"
  allow_unencrypted: true
publish:
  bucket: "`+fileURL(filepath.Join(dir, "public"))+`"
`)
	jwksFile := filepath.Join(dir, "public", ".well-known", "jwks.json")
	r := startServe(t, configPath)
	assert.True(t, r.opts.NoLogUpload)
	require.NoError(t, r.stop())
	stolen := readJWKS(t, mustRead(t, jwksFile)).kids()
	require.Len(t, stolen, 1)
	t.Setenv("TSIAM_SIGNING_REVOKED_KEYS", stolen[0])
	_, _, err := run(t, t.Context(), "-c", configPath, "serve")
	require.ErrorContains(t, err, "delete the object es256.key", "tsiam doesn't sign with a revoked key")
	require.NoError(t, os.Remove(filepath.Join(dir, "keys", "es256.key")))
	r = startServe(t, configPath)
	assert.Contains(t, r.logs.String(), "Removed revoked keys")
	published := readJWKS(t, mustRead(t, jwksFile)).kids()
	require.Len(t, published, 1)
	assert.NotEqual(t, stolen, published)
	require.NoError(t, r.stop())
}

// When the KMS refuses, the exported logs say why tsiam stopped, and neither they nor the traces name the key
func TestServeExportsFailureWithoutKey(t *testing.T) {
	var mu sync.Mutex
	exported := map[string]string{}
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		mu.Lock()
		defer mu.Unlock()
		// Protobuf keeps strings as they are
		exported[r.URL.Path] += string(body)
	}))
	defer collector.Close()
	kms := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusBadRequest)
		_, err := io.WriteString(w, `{"__type":"NotFoundException","message":"Alias arn:aws:kms:us-east-1:111122223333:alias/secret-name is not found."}`)
		assert.NoError(t, err)
	}))
	defer kms.Close()
	dir := isolate(t)
	for k, v := range map[string]string{
		"OTEL_LOGS_EXPORTER":          "otlp",
		"OTEL_TRACES_EXPORTER":        "otlp",
		"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL,
		"AWS_ENDPOINT_URL_KMS":        kms.URL,
		"AWS_ACCESS_KEY_ID":           "test",
		"AWS_SECRET_ACCESS_KEY":       "test",
	} {
		t.Setenv(k, v)
	}
	stdout, _, err := run(t, t.Context(), "serve", "--config", writeConfig(t, dir, `
issuer:
  audiences: [sts.amazonaws.com]
signing:
  bucket: "`+fileURL(filepath.Join(dir, "keys"))+`"
  encryption_key: "awskms:///alias/secret-name?region=us-east-1"
  rsa_bits: 2048
`))
	require.ErrorContains(t, err, "failed to encrypt signing key")
	mu.Lock()
	defer mu.Unlock()
	assert.Contains(t, stdout, "Stopped with an error")
	assert.Contains(t, exported["/v1/logs"], "Stopped with an error")
	assert.Contains(t, exported["/v1/logs"], "failed to encrypt signing key")
	assert.Contains(t, exported["/v1/traces"], "gocloud.dev/secrets.Encrypt")
	for name, text := range map[string]string{"error": err.Error(), "stdout": stdout, "logs": exported["/v1/logs"], "traces": exported["/v1/traces"]} {
		assert.NotContains(t, text, "secret-name", name)
	}
}

func TestPublishedKeysExpire(t *testing.T) {
	dir := isolate(t)
	cfg := &config.Config{
		// Earlier keys stay for two seconds
		Issuer:  config.Issuer{URL: "https://oidc.example.com", TTL: 2*time.Second - retainMargin},
		Publish: config.Publish{Bucket: fileURL(dir)},
	}
	jwksFile := filepath.Join(dir, ".well-known", "jwks.json")
	log := slog.New(slog.DiscardHandler)
	var cleanup func(context.Context)
	for want := 1; want <= 2; want++ {
		key, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
		require.NoError(t, err)
		cleanup, err = publishDocuments(t.Context(), cfg, []*signing.Key{key}, log)
		require.NoError(t, err)
		require.Len(t, readJWKS(t, mustRead(t, jwksFile)).Keys, want)
	}
	require.NotNil(t, cleanup)
	cleanup(t.Context())
	assert.Len(t, readJWKS(t, mustRead(t, jwksFile)).Keys, 1)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func TestJWKSCommand(t *testing.T) {
	dir := isolate(t)
	p := writeConfig(t, dir, `
issuer:
  url: https://oidc.example.com
  audiences: [sts.amazonaws.com]
signing:
  algorithms: [ES256, ES384]
  bucket: "`+fileURL(filepath.Join(dir, "keys"))+`"
  allow_unencrypted: true
`)
	out, stderr, err := run(t, t.Context(), "-c", p, "jwks")
	require.NoError(t, err)
	set := readJWKS(t, []byte(out))
	require.Len(t, set.Keys, 2)
	assert.Contains(t, stderr, "Created a signing key")
	again, _, err := run(t, t.Context(), "-c", p, "jwks")
	require.NoError(t, err)
	assert.Equal(t, set.kids(), readJWKS(t, []byte(again)).kids(), "the keys are created once")
	out, _, err = run(t, t.Context(), "-c", p, "jwks", "--discovery")
	require.NoError(t, err)
	assert.Contains(t, out, `"jwks_uri": "https://oidc.example.com/.well-known/jwks.json"`)
	t.Setenv("TSIAM_SIGNING_BUCKET", "mem://")
	_, _, err = run(t, t.Context(), "-c", p, "jwks")
	require.ErrorContains(t, err, "mem://")
}

func TestTokenCommand(t *testing.T) {
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	var gotReq server.TokenRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != server.PathToken || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		err := json.NewDecoder(r.Body).Decode(&gotReq)
		if err != nil {
			t.Errorf("invalid token request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if gotReq.Audience == "denied" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, err = io.WriteString(w, `{"type":"urn:tsiam:problem:audience-not-granted","title":"Not granted","status":403,"detail":"ask an admin"}`)
			if err != nil {
				t.Errorf("failed to write the response: %v", err)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		err = json.NewEncoder(w).Encode(server.TokenResponse{Token: "header.payload.sig", Algorithm: "RS256", Audience: gotReq.Audience, ExpiresAt: expires})
		if err != nil {
			t.Errorf("failed to write the response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	t.Run("stdout", func(t *testing.T) {
		out, _, err := run(t, t.Context(), "token", "--server", srv.URL, "--audience", "sts.amazonaws.com", "--algorithm", "ES256", "--lifetime", "2m")
		require.NoError(t, err)
		assert.Equal(t, "header.payload.sig\n", out)
		assert.Equal(t, server.TokenRequest{Audience: "sts.amazonaws.com", Algorithm: "ES256", LifetimeSeconds: 120}, gotReq)
	})
	t.Run("environment", func(t *testing.T) {
		t.Setenv("TSIAM_TOKEN_SERVER", srv.URL)
		t.Setenv("TSIAM_TOKEN_AUDIENCE", "api://AzureADTokenExchange")
		out, _, err := run(t, t.Context(), "token")
		require.NoError(t, err)
		assert.Equal(t, "header.payload.sig\n", out)
		assert.Equal(t, "api://AzureADTokenExchange", gotReq.Audience)
	})
	t.Run("claims", func(t *testing.T) {
		_, _, err := run(t, t.Context(), "token", "--server", srv.URL, "--audience", "a", "--claim", "agent=researcher", "--claim", "run=4=2")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"agent": "researcher", "run": "4=2"}, gotReq.Claims)
		gotReq.Claims = nil
		t.Setenv("TSIAM_TOKEN_CLAIM", "agent=x run=7")
		_, _, err = run(t, t.Context(), "token", "--server", srv.URL, "--audience", "a")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"agent": "x", "run": "7"}, gotReq.Claims)
		_, _, err = run(t, t.Context(), "token", "--server", srv.URL, "--audience", "a", "--claim", "nothing")
		require.ErrorContains(t, err, "isn't name=value")
	})
	t.Run("wag", func(t *testing.T) {
		gotReq = server.TokenRequest{}
		_, _, err := run(t, t.Context(), "token", "--server", srv.URL, "--audience", "https://auth.example.com", "--profile", "wag", "--nickname", "Researcher", "--scope", "metrics:read logs:read")
		require.NoError(t, err)
		assert.Equal(t, server.TokenRequest{Audience: "https://auth.example.com", Profile: "wag", Nickname: "Researcher", Scope: "metrics:read logs:read"}, gotReq)
	})
	t.Run("file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "aws.jwt")
		_, _, err := run(t, t.Context(), "token", "--server", srv.URL, "--audience", "sts.amazonaws.com", "-o", p)
		require.NoError(t, err)
		assert.Equal(t, "header.payload.sig\n", string(mustRead(t, p)))
		if runtime.GOOS != "windows" {
			info, err := os.Stat(p)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
		entries, err := os.ReadDir(filepath.Dir(p))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "no temporary files are left behind")
	})
	t.Run("refresh", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "token.jwt")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, _, err := run(t, ctx, "token", "--server", srv.URL, "--audience", "sts.amazonaws.com", "-o", p, "--refresh")
			done <- err
		}()
		require.Eventually(t, func() bool { _, err := os.Stat(p); return err == nil }, 10*time.Second, 10*time.Millisecond)
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("token --refresh didn't stop")
		}
	})
	t.Run("refused", func(t *testing.T) {
		_, _, err := run(t, t.Context(), "token", "--server", srv.URL, "--audience", "denied")
		require.ErrorContains(t, err, "Not granted: ask an admin")
		require.ErrorContains(t, err, "403")
	})
	t.Run("unexpected responses", func(t *testing.T) {
		for name, tc := range map[string]struct {
			status      int
			contentType string
			body        string
			want        string
		}{
			"not problem details":     {http.StatusBadGateway, "text/html", "<html>", "tsiam answered 502 Bad Gateway"},
			"malformed content type":  {http.StatusBadGateway, "application/problem+json; charset", "{}", "tsiam answered 502 Bad Gateway"},
			"invalid problem details": {http.StatusForbidden, "application/problem+json", "{", "aren't valid JSON"},
			"problem without title":   {http.StatusForbidden, "application/problem+json", "{}", "tsiam answered 403 Forbidden"},
			"invalid token response":  {http.StatusOK, "application/json", "{", "invalid token response"},
			"no token":                {http.StatusOK, "application/json", "{}", "without a token"},
		} {
			t.Run(name, func(t *testing.T) {
				bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(tc.status)
					_, err := io.WriteString(w, tc.body)
					if err != nil {
						t.Errorf("failed to write the response: %v", err)
					}
				}))
				t.Cleanup(bad.Close)
				_, _, err := run(t, t.Context(), "token", "--server", bad.URL, "--audience", "a")
				require.ErrorContains(t, err, tc.want)
			})
		}
	})
	t.Run("unwritable output", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "missing-dir", "token.jwt")
		_, _, err := run(t, t.Context(), "token", "--server", srv.URL, "--audience", "a", "-o", p)
		require.ErrorContains(t, err, "failed to write the token file")
	})
	t.Run("option errors", func(t *testing.T) {
		for args, want := range map[string]string{
			"--audience a":                             "--server",
			"--server x":                               "--audience",
			"--server x --audience a --refresh":        "--output",
			"--server ftp://x --audience a":            "invalid server",
			"--server http://x --audience a":           "in the clear",
			"--server x --audience a --timeout 0":      "--timeout",
			"--server x --audience a --lifetime 30s":   "--lifetime",
			"--server x --audience a --lifetime 90.5s": "--lifetime",
		} {
			_, _, err := run(t, t.Context(), append([]string{"token"}, strings.Fields(args)...)...)
			require.ErrorContains(t, err, want, args)
		}
	})
}
