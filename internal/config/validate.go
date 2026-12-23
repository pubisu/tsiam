package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/validate"
)

// MaxAudienceLength is the longest audience tsiam accepts; Microsoft Entra ID allows up to 600 characters.
const MaxAudienceLength = 600

// Token lifetime bounds; Anthropic rejects tokens that live longer than an hour by default
const (
	MinTTL = time.Minute
	MaxTTL = time.Hour
)

// Claims that tsiam sets itself, or that relying parties give a meaning to
var reservedClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "azp", "nonce", "scope", "kid", "alg"}

// Schemes of signing.encryption_key: tsiam's own HPKE keys, AWS KMS, and Google Cloud KMS
var encryptionSchemes = []string{"hpke", "awskms", "gcpkms"}

var (
	hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tagRE      = regexp.MustCompile(`^tag:[a-zA-Z0-9][a-zA-Z0-9-]*$`)
)

// Validate checks the configuration.
// Warnings describe settings that work but deserve attention. Errors never include secrets or key URLs.
func (c *Config) Validate() (warnings []string, err error) {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
	// tailscale
	ts := &c.Tailscale
	if !hostnameRE.MatchString(ts.Hostname) {
		fail("tailscale.hostname must be a DNS label: lowercase letters, digits, and hyphens, up to 63 characters")
	}
	for _, tag := range ts.Tags {
		if !tagRE.MatchString(tag) {
			fail("tailscale.tags: %q isn't a tag like tag:name", tag)
		}
	}
	switch {
	case ts.AuthKey != "" && ts.ClientID != "":
		fail("set tailscale.auth_key or tailscale.client_id, not both")
	case ts.IDToken != "" && ts.IDTokenFile != "":
		fail("set tailscale.id_token or tailscale.id_token_file, not both")
	case (ts.IDToken != "" || ts.IDTokenFile != "") && ts.IDTokenAudience != "":
		fail("tailscale.id_token_audience requests an ID token, so it can't be combined with tailscale.id_token or tailscale.id_token_file")
	case (ts.IDToken != "" || ts.IDTokenFile != "" || ts.IDTokenAudience != "") && ts.ClientID == "":
		fail("logging in with an ID token needs tailscale.client_id")
	}
	// issuer
	is := &c.Issuer
	if is.URL != "" {
		is.URL = strings.TrimSuffix(is.URL, "/")
		u, parseErr := url.Parse(is.URL)
		switch {
		case parseErr != nil:
			fail("issuer.url isn't a valid URL: %w", urlCause(parseErr))
		case u.Scheme != "https" || u.Host == "":
			fail("issuer.url must be an https:// URL")
		case u.User != nil || u.RawQuery != "" || u.Fragment != "":
			fail("issuer.url can't have credentials, a query, or a fragment")
		case u.Port() != "":
			warn("issuer.url has a port; AWS and Anthropic expect issuers on port 443 without one")
		}
	}
	if len(is.Audiences) == 0 {
		fail("issuer.audiences needs at least one audience")
	}
	for i, aud := range is.Audiences {
		aud = strings.TrimSpace(aud)
		is.Audiences[i] = aud
		switch {
		case aud == "":
			fail("issuer.audiences can't have empty values")
		case len(aud) > MaxAudienceLength:
			fail("issuer.audiences: an audience is longer than %d characters", MaxAudienceLength)
		case validate.HasControlChars(aud):
			fail("issuer.audiences: %q has control or invisible characters", aud)
		case slices.Index(is.Audiences, aud) < i:
			fail("issuer.audiences: %q is listed twice", aud)
		}
	}
	if is.TTL < MinTTL || is.TTL > MaxTTL || is.TTL%time.Second != 0 {
		fail("issuer.ttl must be whole seconds between %s and %s", MinTTL, MaxTTL)
	}
	switch is.Subject {
	case SubjectNodeID, SubjectNodeName, SubjectGrant:
	default:
		fail("issuer.subject must be %s, %s, or %s", SubjectNodeID, SubjectNodeName, SubjectGrant)
	}
	switch {
	case is.Claim == "" || !validate.IsPrintableASCII(is.Claim):
		fail("issuer.claim must be printable ASCII characters")
	case slices.Contains(reservedClaims, is.Claim):
		fail("issuer.claim can't be %q, a claim with its own meaning", is.Claim)
	}
	switch {
	case is.CallerClaim == "" || !validate.IsPrintableASCII(is.CallerClaim):
		fail("issuer.caller_claim must be printable ASCII characters")
	case slices.Contains(reservedClaims, is.CallerClaim):
		fail("issuer.caller_claim can't be %q, a claim with its own meaning", is.CallerClaim)
	case is.CallerClaim == is.Claim:
		fail("issuer.caller_claim can't be issuer.claim, %q", is.Claim)
	}
	if is.RateLimit < 0 {
		fail("issuer.rate_limit can't be negative")
	}
	if !is.RequireGrant {
		warn("issuer.require_grant is false: every node in the tailnet can get tokens for every audience in issuer.audiences")
	}
	// signing
	sg := &c.Signing
	if len(sg.Algorithms) == 0 {
		fail("signing.algorithms needs at least one algorithm")
	}
	for i, alg := range sg.Algorithms {
		switch {
		case !slices.Contains(signing.Algorithms(), alg):
			fail("signing.algorithms: %q isn't supported; use %s", alg, strings.Join(signing.Algorithms(), ", "))
		case slices.Index(sg.Algorithms, alg) < i:
			fail("signing.algorithms: %s is listed twice", alg)
		}
	}
	if len(sg.Algorithms) > 0 && !slices.Contains(sg.Algorithms, "RS256") {
		warn("signing.algorithms doesn't include RS256: Microsoft Entra ID only supports RS256, and OpenID Connect discovery expects it")
	}
	if slices.ContainsFunc(sg.Algorithms, signing.IsMLDSA) {
		warn("signing.algorithms includes ML-DSA: its keys appear in the JWKS, and relying parties that don't support them may reject the whole key set")
	}
	if !slices.Contains([]int{2048, 3072, 4096}, sg.RSABits) {
		fail("signing.rsa_bits must be 2048, 3072, or 4096")
	}
	switch {
	case sg.Bucket == "":
		fail("signing.bucket is required: a bucket URL such as file:///var/lib/tsiam, s3://bucket, or mem:// to keep keys only in memory")
	case c.EphemeralKeys():
		warn("signing.bucket is mem://: new keys are created at every start, so run a single instance, and relying parties that store an uploaded JWKS need it again after each restart")
		if sg.EncryptionKey != "" {
			warn("signing.encryption_key has no effect with mem://, since keys never leave memory")
		}
	default:
		checkBucketURL("signing.bucket", sg.Bucket, fail)
		switch {
		case sg.EncryptionKey != "":
		case sg.AllowUnencrypted:
			warn("signing.encryption_key isn't set: signing keys are stored unencrypted")
		default:
			fail("signing.encryption_key isn't set, so signing keys would be stored unencrypted: create a key with tsiam keygen, or use one in AWS KMS or Google Cloud KMS; set signing.allow_unencrypted to store them anyway")
		}
	}
	sg.Prefix = strings.TrimPrefix(sg.Prefix, "/")
	if sg.Prefix != "" && !strings.HasSuffix(sg.Prefix, "/") {
		sg.Prefix += "/"
	}
	if sg.EncryptionKey != "" {
		u, parseErr := url.Parse(sg.EncryptionKey)
		// The URL names where the key is, so neither it nor the parse error, which quotes it, is shown
		if parseErr != nil || !slices.Contains(encryptionSchemes, u.Scheme) {
			fail("signing.encryption_key must be an hpke:// URL, for a key created with tsiam keygen, or an awskms:// or gcpkms:// URL")
		}
	}
	for i, id := range sg.RevokedKeys {
		id = strings.TrimSpace(id)
		sg.RevokedKeys[i] = id
		if id == "" || !validate.IsPrintableASCII(id) {
			fail("signing.revoked_keys must be key IDs, the kid values that tsiam logs and publishes")
		}
	}
	// publish
	pb := &c.Publish
	if pb.Bucket != "" {
		checkBucketURL("publish.bucket", pb.Bucket, fail)
		if is.URL == "" {
			fail("publish.bucket needs issuer.url: the public URL that serves the published files")
		}
	} else if pb.Prefix != "" {
		fail("publish.prefix needs publish.bucket")
	}
	if pb.Bucket != "" && pb.Prefix == "" && is.URL != "" {
		// The files must be at <issuer>/.well-known/...
		u, parseErr := url.Parse(is.URL)
		// A parse error was already reported for issuer.url
		if parseErr == nil {
			pb.Prefix = strings.Trim(u.Path, "/")
		}
	}
	pb.Prefix = strings.TrimPrefix(pb.Prefix, "/")
	if pb.Prefix != "" && !strings.HasSuffix(pb.Prefix, "/") {
		pb.Prefix += "/"
	}
	// Where relying parties find the keys: Funnel, or issuer.url
	switch {
	case is.URL == "" && !ts.Funnel:
		warn("relying parties outside the tailnet can't fetch the discovery document: AWS and Microsoft Entra ID need it, so set tailscale.funnel, or issuer.url with publish.bucket; Google Cloud, OpenAI, and Anthropic also accept the output of tsiam jwks")
	case is.URL != "" && ts.Funnel:
		warn("issuer.url is set, so relying parties use it rather than the copy that tailscale.funnel serves")
	case is.URL != "" && pb.Bucket == "":
		warn("publish.bucket isn't set: make sure %s/.well-known/openid-configuration and %s/.well-known/jwks.json serve the output of tsiam jwks", is.URL, is.URL)
	}
	// log
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		fail("log.level must be debug, info, warn, or error")
	}
	switch c.Log.Format {
	case "auto", "text", "json":
	default:
		fail("log.format must be auto, text, or json")
	}
	return warnings, errors.Join(errs...)
}

func checkBucketURL(key string, value string, fail func(string, ...any)) {
	u, err := url.Parse(value)
	switch {
	case err != nil:
		fail("%s isn't a valid URL: %w", key, urlCause(err))
	case u.Scheme == "":
		fail("%s must be a bucket URL such as file:///var/lib/tsiam, s3://bucket, gs://bucket, or azblob://container", key)
	}
}

// The cause of a URL parse error, without the URL, which can hold credentials
func urlCause(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
