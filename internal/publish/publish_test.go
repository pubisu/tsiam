package publish

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pubisu/tsiam/internal/oidc"
	"github.com/pubisu/tsiam/internal/signing"
)

func docs(t *testing.T, keys ...*signing.Key) oidc.Documents {
	t.Helper()
	d, err := oidc.Build("https://oidc.example.com", []string{"tailscale", "caller"}, keys)
	require.NoError(t, err)
	return d
}

func newKey(t *testing.T) *signing.Key {
	t.Helper()
	k, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	return k
}

func kids(t *testing.T, p *Publisher) []string {
	t.Helper()
	data, err := p.bucket.ReadAll(t.Context(), p.JWKSObject())
	require.NoError(t, err)
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(data, &set))
	ids := make([]string, len(set.Keys))
	for i, k := range set.Keys {
		ids[i] = k.Kid
	}
	return ids
}

// Keeps earlier keys for an hour
var keep = Retain{For: time.Hour}

func open(t *testing.T, bucketURL string, prefix string) *Publisher {
	t.Helper()
	p, err := Open(t.Context(), bucketURL, prefix)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	return p
}

func TestObjectNames(t *testing.T) {
	p := open(t, "mem://", "")
	assert.Equal(t, ".well-known/openid-configuration", p.DiscoveryObject())
	assert.Equal(t, ".well-known/jwks.json", p.JWKSObject())
	p = open(t, "mem://", "tsiam/")
	assert.Equal(t, "tsiam/.well-known/jwks.json", p.JWKSObject())
}

func TestPublish(t *testing.T) {
	p := open(t, "mem://", "")
	k := newKey(t)
	d := docs(t, k)
	res, err := p.Publish(t.Context(), d, keep)
	require.NoError(t, err)
	assert.Equal(t, Result{}, res)
	for name, want := range map[string][]byte{p.DiscoveryObject(): d.Discovery, p.JWKSObject(): d.JWKS} {
		got, err := p.bucket.ReadAll(t.Context(), name)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(got))
		attrs, err := p.bucket.Attributes(t.Context(), name)
		require.NoError(t, err)
		assert.Equal(t, "application/json", attrs.ContentType)
		assert.Contains(t, attrs.CacheControl, "max-age")
	}
}

func TestRetainPreviousKeys(t *testing.T) {
	p := open(t, "mem://", "")
	start := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	now := start
	p.now = func() time.Time { return now }
	a, b, c := newKey(t), newKey(t), newKey(t)
	publish := func(k *signing.Key) Result {
		t.Helper()
		res, err := p.Publish(t.Context(), docs(t, k), keep)
		require.NoError(t, err)
		res.NextExpiry = res.NextExpiry.UTC()
		return res
	}
	publish(a)
	// A restart with a new key keeps the old one
	assert.Equal(t, Result{Retained: 1, NextExpiry: start.Add(time.Hour)}, publish(b))
	assert.Equal(t, []string{b.ID(), a.ID()}, kids(t, p))
	// Another restart neither duplicates it nor keeps it longer
	now = start.Add(30 * time.Minute)
	assert.Equal(t, Result{Retained: 1, NextExpiry: start.Add(time.Hour)}, publish(b))
	assert.Equal(t, []string{b.ID(), a.ID()}, kids(t, p))
	// Each key has its own time
	assert.Equal(t, Result{Retained: 2, NextExpiry: start.Add(time.Hour)}, publish(c))
	now = start.Add(time.Hour)
	assert.Equal(t, Result{Retained: 1, Expired: 1, NextExpiry: start.Add(90 * time.Minute)}, publish(c))
	assert.Equal(t, []string{c.ID(), b.ID()}, kids(t, p))
	// A key that's current again doesn't expire
	assert.Equal(t, Result{Retained: 1, NextExpiry: start.Add(2 * time.Hour)}, publish(b))
	now = start.Add(3 * time.Hour)
	assert.Equal(t, Result{Expired: 1}, publish(b))
	assert.Equal(t, []string{b.ID()}, kids(t, p))
}

func TestRevokedKeys(t *testing.T) {
	p := open(t, "mem://", "")
	stolen, earlier, current := newKey(t), newKey(t), newKey(t)
	for _, k := range []*signing.Key{stolen, earlier} {
		_, err := p.Publish(t.Context(), docs(t, k), keep)
		require.NoError(t, err)
	}
	res, err := p.Publish(t.Context(), docs(t, current), Retain{For: time.Hour, Revoked: []string{stolen.ID()}})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Revoked)
	assert.Equal(t, 1, res.Retained)
	assert.Equal(t, []string{current.ID(), earlier.ID()}, kids(t, p))
}

func TestRetainLimits(t *testing.T) {
	p := open(t, "mem://", "")
	var previous []map[string]string
	for i := range MaxRetainedKeys + 5 {
		previous = append(previous, map[string]string{"kty": "EC", "kid": fmt.Sprintf("old-%d", i), "crv": "P-256", "x": "x", "y": "y"})
	}
	previous = append([]map[string]string{
		{"kty": "EC", "kid": "leaked", "d": "private"},
		{"kty": "EC"},
	}, previous...)
	data, err := json.Marshal(map[string]any{"keys": append([]any{"not an object", map[string]int{"kid": 1}}, toAny(previous)...)})
	require.NoError(t, err)
	require.NoError(t, p.bucket.WriteAll(t.Context(), p.JWKSObject(), data, nil))
	k := newKey(t)
	res, err := p.Publish(t.Context(), docs(t, k), keep)
	require.NoError(t, err)
	// Dropped: the string, the numeric kid, the private key, the key without kid, and the 5 over the limit
	assert.Equal(t, MaxRetainedKeys, res.Retained)
	assert.Equal(t, 9, res.Dropped)
	ids := kids(t, p)
	assert.Equal(t, k.ID(), ids[0])
	assert.NotContains(t, ids, "leaked", "keys with private members are never republished")
	assert.Len(t, ids, MaxRetainedKeys+1)
}

func TestReplaceInvalidJWKS(t *testing.T) {
	p := open(t, "mem://", "")
	require.NoError(t, p.bucket.WriteAll(t.Context(), p.JWKSObject(), []byte("not json"), nil))
	k := newKey(t)
	res, err := p.Publish(t.Context(), docs(t, k), keep)
	require.NoError(t, err)
	assert.Equal(t, Result{ReplacedInvalid: true}, res)
	assert.Equal(t, []string{k.ID()}, kids(t, p))
}

func toAny[T any](in []T) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

func TestFileBucket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "site")
	p := open(t, "file://"+filepath.ToSlash(dir), "issuer/")
	_, err := p.Publish(t.Context(), docs(t, newKey(t)), keep)
	require.NoError(t, err)
	entries, err := os.ReadDir(filepath.Join(dir, "issuer", ".well-known"))
	require.NoError(t, err)
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	assert.ElementsMatch(t, []string{"jwks.json", "openid-configuration"}, names, "no metadata sidecar files")
}

func TestRelativeFileBucket(t *testing.T) {
	t.Chdir(t.TempDir())
	_, err := open(t, "file://./public/site", "").Publish(t.Context(), docs(t, newKey(t)), keep)
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join("public", "site", ".well-known", "jwks.json"))
}

func TestFileBucketDefaults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		want  url.Values
	}{
		{"defaults", "", url.Values{"metadata": {"skip"}, "no_tmp_dir": {"true"}}},
		{"no_tmp_dir set", "?no_tmp_dir=1", url.Values{"metadata": {"skip"}, "no_tmp_dir": {"1"}}},
		// fileblob takes any other value as true
		{"no_tmp_dir turned off", "?no_tmp_dir=", url.Values{"metadata": {"skip"}, "no_tmp_dir": {""}}},
		{"metadata set", "?metadata=", url.Values{"metadata": {""}, "no_tmp_dir": {"true"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse("file://" + filepath.ToSlash(t.TempDir()) + tc.query)
			require.NoError(t, err)
			require.NoError(t, prepareFileBucket(u))
			assert.Equal(t, tc.want, u.Query())
		})
	}
}

// A rename from os.TempDir fails when it's on another filesystem than the bucket
func TestPublishDoesNotUseTempDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))
	p := open(t, "file://"+filepath.ToSlash(filepath.Join(dir, "site")), "")
	k := newKey(t)
	_, err := p.Publish(t.Context(), docs(t, k), keep)
	require.NoError(t, err)
	assert.Equal(t, []string{k.ID()}, kids(t, p))
}

func TestOpenErrors(t *testing.T) {
	_, err := Open(t.Context(), "ftp://bucket", "")
	require.Error(t, err)
	_, err = Open(t.Context(), "://", "")
	require.Error(t, err)
}
