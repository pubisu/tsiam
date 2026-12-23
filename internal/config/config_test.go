package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Runs the test in an empty directory with no configuration file to find
func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, ".config"))
	t.Setenv(EnvFile, "")
	return dir
}

func writeFile(t *testing.T, dir string, name string, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// Every leaf option of Config, as viper keys
func structKeys(typ reflect.Type, prefix string) []string {
	var keys []string
	for f := range typ.Fields() {
		tag := f.Tag.Get("mapstructure")
		if tag == "" {
			continue
		}
		key := prefix + tag
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeFor[time.Duration]() {
			keys = append(keys, structKeys(f.Type, key+".")...)
			continue
		}
		keys = append(keys, key)
	}
	return keys
}

func TestDefaultsListEveryOption(t *testing.T) {
	want := structKeys(reflect.TypeFor[Config](), "")
	var got []string
	for k := range Defaults() {
		got = append(got, k)
	}
	slices.Sort(want)
	slices.Sort(got)
	assert.Equal(t, want, got, "every option needs a default, or viper won't read it from the environment")
}

func TestLoadWithoutFile(t *testing.T) {
	isolate(t)
	cfg, err := Load(LoadOptions{})
	require.NoError(t, err)
	assert.Empty(t, cfg.File())
	assert.Equal(t, "tsiam", cfg.Tailscale.Hostname)
	assert.Equal(t, 5*time.Minute, cfg.Issuer.TTL)
	assert.True(t, cfg.Issuer.RequireGrant)
	assert.Equal(t, SubjectNodeID, cfg.Issuer.Subject)
	assert.Equal(t, DefaultClaim, cfg.Issuer.Claim)
	assert.Equal(t, DefaultCallerClaim, cfg.Issuer.CallerClaim)
	assert.Equal(t, []string{"RS256"}, cfg.Signing.Algorithms)
	assert.Equal(t, 3072, cfg.Signing.RSABits)
	assert.Empty(t, cfg.Signing.Bucket, "signing.bucket has no default; validation requires it")
	assert.False(t, cfg.Signing.AllowUnencrypted)
	assert.True(t, cfg.Issuer.IncludeAddresses)
	assert.True(t, cfg.Issuer.IncludeUser)
	assert.True(t, cfg.Tailscale.UploadLogs)
	assert.False(t, cfg.EphemeralKeys())
	assert.Equal(t, "auto", cfg.Log.Format)
}

func TestLoadFormats(t *testing.T) {
	files := map[string]string{
		"tsiam.yaml": "issuer:\n  audiences: [sts.amazonaws.com]\n  ttl: 10m\nsigning:\n  algorithms: [RS256, ES256]\n",
		"tsiam.toml": "[issuer]\naudiences = [\"sts.amazonaws.com\"]\nttl = \"10m\"\n[signing]\nalgorithms = [\"RS256\", \"ES256\"]\n",
		"tsiam.json": `{"issuer": {"audiences": ["sts.amazonaws.com"], "ttl": "10m"}, "signing": {"algorithms": ["RS256", "ES256"]}}`,
	}
	for name, content := range files {
		t.Run(name, func(t *testing.T) {
			dir := isolate(t)
			writeFile(t, dir, name, content)
			cfg, err := Load(LoadOptions{})
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(dir, name), cfg.File())
			assert.Equal(t, []string{"sts.amazonaws.com"}, cfg.Issuer.Audiences)
			assert.Equal(t, 10*time.Minute, cfg.Issuer.TTL)
			assert.Equal(t, []string{"RS256", "ES256"}, cfg.Signing.Algorithms)
		})
	}
}

func TestLoadExplicitFile(t *testing.T) {
	dir := isolate(t)
	p := writeFile(t, dir, "custom.yaml", "tailscale:\n  hostname: from-file\n")
	cfg, err := Load(LoadOptions{File: p})
	require.NoError(t, err)
	assert.Equal(t, "from-file", cfg.Tailscale.Hostname)
	t.Setenv(EnvFile, p)
	cfg, err = Load(LoadOptions{})
	require.NoError(t, err)
	assert.Equal(t, "from-file", cfg.Tailscale.Hostname)
	_, err = Load(LoadOptions{File: filepath.Join(dir, "missing.yaml")})
	require.Error(t, err)
}

func TestPrecedence(t *testing.T) {
	dir := isolate(t)
	p := writeFile(t, dir, "tsiam.yaml", "tailscale:\n  hostname: from-file\n  state_dir: /from/file\nlog:\n  level: warn\n")
	t.Setenv("TSIAM_TAILSCALE_HOSTNAME", "from-env")
	t.Setenv("TSIAM_LOG_LEVEL", "error")
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	AddFlags(fs)
	require.NoError(t, fs.Parse([]string{"--hostname", "from-flag"}))
	cfg, err := Load(LoadOptions{File: p, Flags: fs})
	require.NoError(t, err)
	assert.Equal(t, "from-flag", cfg.Tailscale.Hostname, "flags beat the environment")
	assert.Equal(t, "error", cfg.Log.Level, "the environment beats the file")
	assert.Equal(t, "/from/file", cfg.Tailscale.StateDir, "the file beats defaults and unset flags")
	assert.False(t, cfg.Tailscale.Funnel, "an unset flag doesn't override the default")
}

func TestEnvironmentTypes(t *testing.T) {
	isolate(t)
	t.Setenv("TSIAM_ISSUER_AUDIENCES", "sts.amazonaws.com,api://AzureADTokenExchange")
	t.Setenv("TSIAM_ISSUER_TTL", "15m")
	t.Setenv("TSIAM_ISSUER_REQUIRE_GRANT", "false")
	t.Setenv("TSIAM_ISSUER_RATE_LIMIT", "10")
	t.Setenv("TSIAM_TAILSCALE_AUTH_KEY", "tskey-auth-x")
	t.Setenv("TSIAM_SIGNING_REVOKED_KEYS", "kid-a,kid-b")
	cfg, err := Load(LoadOptions{})
	require.NoError(t, err)
	assert.Equal(t, []string{"sts.amazonaws.com", "api://AzureADTokenExchange"}, cfg.Issuer.Audiences)
	assert.Equal(t, 15*time.Minute, cfg.Issuer.TTL)
	assert.False(t, cfg.Issuer.RequireGrant)
	assert.Equal(t, 10, cfg.Issuer.RateLimit)
	assert.Equal(t, "tskey-auth-x", cfg.Tailscale.AuthKey)
	assert.Equal(t, []string{"kid-a", "kid-b"}, cfg.Signing.RevokedKeys)
}

func TestUnknownOptions(t *testing.T) {
	dir := isolate(t)
	writeFile(t, dir, "tsiam.yaml", "issuer:\n  audience: typo\n")
	_, err := Load(LoadOptions{})
	require.ErrorContains(t, err, "audience")
	writeFile(t, dir, "tsiam.yaml", "issuer: [not, a, map]\n")
	_, err = Load(LoadOptions{})
	require.Error(t, err)
}

func valid() *Config {
	return &Config{
		Tailscale: Tailscale{Hostname: "tsiam"},
		Issuer: Issuer{
			URL:          "https://oidc.example.com",
			Audiences:    []string{"sts.amazonaws.com"},
			TTL:          5 * time.Minute,
			RequireGrant: true,
			Subject:      SubjectNodeID,
			Claim:        DefaultClaim,
			CallerClaim:  DefaultCallerClaim,
			RateLimit:    60,
		},
		Signing: Signing{Algorithms: []string{"RS256"}, RSABits: 3072, Bucket: "file:///var/lib/tsiam", EncryptionKey: "hpke:///etc/tsiam/key"},
		Publish: Publish{Bucket: "s3://oidc-bucket?region=us-east-1"},
		Log:     Log{Level: "info", Format: "auto"},
	}
}

func TestValidateFunnel(t *testing.T) {
	c := valid()
	c.Issuer.URL = ""
	c.Publish.Bucket = ""
	c.Tailscale.Funnel = true
	warnings, err := c.Validate()
	require.NoError(t, err)
	assert.Empty(t, warnings, "Funnel alone makes the issuer reachable")
}

func TestValidateValid(t *testing.T) {
	warnings, err := valid().Validate()
	require.NoError(t, err)
	assert.Empty(t, warnings)
}

func TestValidateErrors(t *testing.T) {
	tests := map[string]struct {
		mutate func(c *Config)
		want   string
	}{
		"hostname":            {func(c *Config) { c.Tailscale.Hostname = "Not_Valid" }, "tailscale.hostname"},
		"tag":                 {func(c *Config) { c.Tailscale.Tags = []string{"ci"} }, "tailscale.tags"},
		"auth key and client": {func(c *Config) { c.Tailscale.AuthKey = "k"; c.Tailscale.ClientID = "c" }, "not both"},
		"two id tokens":       {func(c *Config) { c.Tailscale.ClientID = "c"; c.Tailscale.IDToken = "t"; c.Tailscale.IDTokenFile = "f" }, "not both"},
		"id token and audience": {func(c *Config) {
			c.Tailscale.ClientID = "c"
			c.Tailscale.IDToken = "t"
			c.Tailscale.IDTokenAudience = "a"
		}, "id_token_audience"},
		"id token no client":    {func(c *Config) { c.Tailscale.IDToken = "t" }, "client_id"},
		"issuer url scheme":     {func(c *Config) { c.Issuer.URL = "http://oidc.example.com" }, "issuer.url"},
		"issuer url query":      {func(c *Config) { c.Issuer.URL = "https://oidc.example.com/?a=b" }, "query"},
		"no audiences":          {func(c *Config) { c.Issuer.Audiences = nil }, "issuer.audiences"},
		"empty audience":        {func(c *Config) { c.Issuer.Audiences = []string{" "} }, "empty"},
		"long audience":         {func(c *Config) { c.Issuer.Audiences = []string{strings.Repeat("a", 601)} }, "longer"},
		"control audience":      {func(c *Config) { c.Issuer.Audiences = []string{"a\nb"} }, "control"},
		"duplicate audience":    {func(c *Config) { c.Issuer.Audiences = []string{"a", "a"} }, "twice"},
		"short ttl":             {func(c *Config) { c.Issuer.TTL = 30 * time.Second }, "issuer.ttl"},
		"long ttl":              {func(c *Config) { c.Issuer.TTL = 2 * time.Hour }, "issuer.ttl"},
		"fractional ttl":        {func(c *Config) { c.Issuer.TTL = 90*time.Second + time.Millisecond }, "issuer.ttl"},
		"subject":               {func(c *Config) { c.Issuer.Subject = "capability" }, "issuer.subject"},
		"reserved claim":        {func(c *Config) { c.Issuer.Claim = "sub" }, "issuer.claim"},
		"empty claim":           {func(c *Config) { c.Issuer.Claim = "" }, "issuer.claim"},
		"reserved caller claim": {func(c *Config) { c.Issuer.CallerClaim = "aud" }, "issuer.caller_claim"},
		"empty caller claim":    {func(c *Config) { c.Issuer.CallerClaim = "" }, "issuer.caller_claim"},
		"caller claim is claim": {func(c *Config) { c.Issuer.CallerClaim = DefaultClaim }, "issuer.caller_claim"},
		"rate limit":            {func(c *Config) { c.Issuer.RateLimit = -1 }, "issuer.rate_limit"},
		"no algorithms":         {func(c *Config) { c.Signing.Algorithms = nil }, "signing.algorithms"},
		"unknown algorithm":     {func(c *Config) { c.Signing.Algorithms = []string{"HS256"} }, "isn't supported"},
		"duplicate algorithm":   {func(c *Config) { c.Signing.Algorithms = []string{"RS256", "RS256"} }, "twice"},
		"rsa bits":              {func(c *Config) { c.Signing.RSABits = 1024 }, "signing.rsa_bits"},
		"bucket url":            {func(c *Config) { c.Signing.Bucket = "no-scheme" }, "signing.bucket"},
		"encryption key scheme": {func(c *Config) { c.Signing.EncryptionKey = "base64key://c2VjcmV0" }, "hpke://"},
		"unencrypted keys":      {func(c *Config) { c.Signing.EncryptionKey = "" }, "signing.allow_unencrypted"},
		"empty revoked key":     {func(c *Config) { c.Signing.RevokedKeys = []string{" "} }, "signing.revoked_keys"},
		"no bucket":             {func(c *Config) { c.Signing.Bucket = "" }, "signing.bucket is required"},
		"publish no issuer url": {func(c *Config) { c.Issuer.URL = "" }, "needs issuer.url"},
		"publish prefix only":   {func(c *Config) { c.Publish.Bucket = ""; c.Publish.Prefix = "x/" }, "needs publish.bucket"},
		"publish bucket url":    {func(c *Config) { c.Publish.Bucket = "no-scheme" }, "publish.bucket"},
		"log level":             {func(c *Config) { c.Log.Level = "trace" }, "log.level"},
		"log format":            {func(c *Config) { c.Log.Format = "xml" }, "log.format"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			c := valid()
			tc.mutate(c)
			_, err := c.Validate()
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestValidateEncryptionKeySchemes(t *testing.T) {
	for _, key := range []string{
		"hpke://env/HPKE_KEY",
		"awskms:///arn:aws:kms:us-east-1:111122223333:key/ID?region=us-east-1",
		"gcpkms://projects/P/locations/global/keyRings/R/cryptoKeys/K",
	} {
		c := valid()
		c.Signing.EncryptionKey = key
		warnings, err := c.Validate()
		require.NoError(t, err, key)
		assert.Empty(t, warnings, key)
	}
}

func TestValidateNeverEchoesKeyURL(t *testing.T) {
	c := valid()
	c.Signing.EncryptionKey = "base64key://c2VjcmV0LXZhbHVl"
	_, err := c.Validate()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "c2VjcmV0LXZhbHVl")
}

func TestValidateURLParseErrors(t *testing.T) {
	c := valid()
	c.Issuer.URL = "https://oidc.example.com:port"
	_, err := c.Validate()
	require.ErrorContains(t, err, "issuer.url isn't a valid URL: invalid port")
	// The cause is kept, but not the URL, which can hold credentials
	c = valid()
	c.Signing.Bucket = "s3://user:SECRET@bucket:port"
	_, err = c.Validate()
	require.ErrorContains(t, err, "signing.bucket isn't a valid URL: ")
	assert.NotContains(t, err.Error(), "SECRET")
}

func TestValidateWarnings(t *testing.T) {
	tests := map[string]struct {
		mutate func(c *Config)
		want   string
	}{
		"no RS256":       {func(c *Config) { c.Signing.Algorithms = []string{"ES256"} }, "RS256"},
		"ML-DSA":         {func(c *Config) { c.Signing.Algorithms = []string{"RS256", "ML-DSA-65"} }, "ML-DSA"},
		"unencrypted":    {func(c *Config) { c.Signing.EncryptionKey = ""; c.Signing.AllowUnencrypted = true }, "unencrypted"},
		"mem bucket":     {func(c *Config) { c.Signing.Bucket = "mem://"; c.Signing.EncryptionKey = "" }, "single instance"},
		"mem encryption": {func(c *Config) { c.Signing.Bucket = "mem://" }, "no effect"},
		"no grant":       {func(c *Config) { c.Issuer.RequireGrant = false }, "require_grant"},
		"unreachable":    {func(c *Config) { c.Issuer.URL = ""; c.Publish.Bucket = "" }, "can't fetch"},
		"funnel and url": {func(c *Config) { c.Tailscale.Funnel = true }, "rather than"},
		"not published":  {func(c *Config) { c.Publish.Bucket = "" }, "tsiam jwks"},
		"issuer port":    {func(c *Config) { c.Issuer.URL = "https://oidc.example.com:8443" }, "port"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			c := valid()
			tc.mutate(c)
			warnings, err := c.Validate()
			require.NoError(t, err)
			assert.True(t, slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, tc.want) }), "warnings: %v", warnings)
		})
	}
}

func TestEphemeralKeys(t *testing.T) {
	c := valid()
	assert.False(t, c.EphemeralKeys())
	c.Signing.Bucket = "mem://"
	assert.True(t, c.EphemeralKeys())
	c.Signing.EncryptionKey = ""
	warnings, err := c.Validate()
	require.NoError(t, err)
	assert.False(t, slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "unencrypted") }), "keys in memory aren't stored unencrypted")
}

func TestValidateNormalizes(t *testing.T) {
	c := valid()
	c.Issuer.URL = "https://oidc.example.com/tsiam/"
	c.Issuer.Audiences = []string{" sts.amazonaws.com "}
	_, err := c.Validate()
	require.NoError(t, err)
	assert.Equal(t, "https://oidc.example.com/tsiam", c.Issuer.URL)
	assert.Equal(t, []string{"sts.amazonaws.com"}, c.Issuer.Audiences)
	assert.Equal(t, "tsiam/", c.Publish.Prefix, "the publish prefix defaults to the issuer URL's path")
	c.Publish.Prefix = "/custom"
	_, err = c.Validate()
	require.NoError(t, err)
	assert.Equal(t, "custom/", c.Publish.Prefix)
	c.Signing.Prefix = "/keys"
	_, err = c.Validate()
	require.NoError(t, err)
	assert.Equal(t, "keys/", c.Signing.Prefix)
	// "/" is the bucket's root, for issuers like https://storage.googleapis.com/BUCKET
	c.Issuer.URL = "https://storage.googleapis.com/oidc-bucket"
	c.Publish.Prefix = "/"
	_, err = c.Validate()
	require.NoError(t, err)
	assert.Empty(t, c.Publish.Prefix)
}

func TestExampleConfig(t *testing.T) {
	example, err := filepath.Abs(filepath.Join("..", "..", "tsiam.example.yaml"))
	require.NoError(t, err)
	isolate(t)
	cfg, err := Load(LoadOptions{File: example})
	require.NoError(t, err)
	_, err = cfg.Validate()
	require.NoError(t, err)
	// The example lists every option
	data, err := os.ReadFile(example)
	require.NoError(t, err)
	for key := range Defaults() {
		_, name, _ := strings.Cut(key, ".")
		assert.Contains(t, string(data), name+":", "the example documents %s", key)
	}
}
