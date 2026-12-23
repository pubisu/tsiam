// Package config loads the tsiam configuration with viper, from a file, TSIAM_* environment variables, and command-line flags, and validates it.
package config

import (
	"strings"
	"time"
)

// Config is the tsiam configuration.
// Relying parties get the discovery document and JWKS through Tailscale Funnel, or from issuer.url, which publish.bucket fills.
type Config struct {
	Tailscale Tailscale `mapstructure:"tailscale"`
	Issuer    Issuer    `mapstructure:"issuer"`
	Signing   Signing   `mapstructure:"signing"`
	Publish   Publish   `mapstructure:"publish"`
	Log       Log       `mapstructure:"log"`
	Metrics   Metrics   `mapstructure:"metrics"`

	// Configuration file that was read, if any
	file string
}

// Tailscale configures the Tailscale node that tsiam runs as.
type Tailscale struct {
	// Name of the node in the tailnet
	Hostname string `mapstructure:"hostname"`
	// Auth key for the first login; afterwards the node uses its state
	AuthKey string `mapstructure:"auth_key"`
	// OAuth client, or workload identity federation client, to log in with
	ClientID string `mapstructure:"client_id"`
	// ID token for logging in with workload identity federation
	IDToken string `mapstructure:"id_token"`
	// File with the ID token, read once at startup
	IDTokenFile string `mapstructure:"id_token_file"`
	// Audience of the ID token to request from the environment's identity provider
	IDTokenAudience string `mapstructure:"id_token_audience"`
	// Directory for the node's state; tsnet's default if empty
	StateDir string `mapstructure:"state_dir"`
	// Remove the node from the tailnet when it goes offline
	Ephemeral bool `mapstructure:"ephemeral"`
	// ACL tags to advertise
	Tags []string `mapstructure:"tags"`
	// Serve the discovery document and JWKS on the internet with Tailscale Funnel
	Funnel bool `mapstructure:"funnel"`
	// Upload the node's logs to Tailscale, which its support relies on
	UploadLogs bool `mapstructure:"upload_logs"`
}

// Values of Issuer.Subject
const (
	SubjectNodeID   = "node_id"
	SubjectNodeName = "node_name"
	SubjectGrant    = "grant"
)

// DefaultClaim is the default name of the claim with the node's identity.
const DefaultClaim = "tailscale"

// DefaultCallerClaim is the default name of the claim with the claims a caller sets.
const DefaultCallerClaim = "caller"

// Issuer configures issued tokens.
type Issuer struct {
	// Public issuer URL; https://<node's MagicDNS name> if empty
	URL string `mapstructure:"url"`
	// Audiences that tokens can be issued for
	Audiences []string `mapstructure:"audiences"`
	// Token lifetime
	TTL time.Duration `mapstructure:"ttl"`
	// Only nodes with a tsiam grant in the ACL policy can get tokens
	RequireGrant bool `mapstructure:"require_grant"`
	// Value of sub: node_id, node_name, or grant
	Subject string `mapstructure:"subject"`
	// Name of the claim with the node's identity
	Claim string `mapstructure:"claim"`
	// Name of the claim with the claims a caller sets, as its grants allow
	CallerClaim string `mapstructure:"caller_claim"`
	// Add the node's tailnet addresses to the identity claim
	IncludeAddresses bool `mapstructure:"include_addresses"`
	// Add the login name of an untagged node's user to the identity claim
	IncludeUser bool `mapstructure:"include_user"`
	// Add the node's tsiam grants to the identity claim
	IncludeGrants bool `mapstructure:"include_grants"`
	// Token requests per minute from each node; 0 for no limit
	RateLimit int `mapstructure:"rate_limit"`
}

// Signing configures the keys that sign tokens.
type Signing struct {
	// Signature algorithms, one key each; the first is the default
	Algorithms []string `mapstructure:"algorithms"`
	// Size of new RSA keys
	RSABits int `mapstructure:"rsa_bits"`
	// Bucket for the private keys; with mem://, keys are created at every start and kept only in memory
	Bucket string `mapstructure:"bucket"`
	// Prefix for the key objects
	Prefix string `mapstructure:"prefix"`
	// URL of the key that encrypts the stored keys: hpke://, awskms://, or gcpkms://
	EncryptionKey string `mapstructure:"encryption_key"`
	// Store the keys unencrypted if there's no EncryptionKey, rather than refuse to start
	AllowUnencrypted bool `mapstructure:"allow_unencrypted"`
	// IDs of keys, such as stolen ones, that tsiam doesn't sign with and removes from the published JWKS
	RevokedKeys []string `mapstructure:"revoked_keys"`
}

// Publish configures writing the discovery document and JWKS to a bucket.
type Publish struct {
	// Bucket to write to; nothing is published if empty
	Bucket string `mapstructure:"bucket"`
	// Prefix for the .well-known objects; the issuer URL's path if empty
	Prefix string `mapstructure:"prefix"`
}

// Log configures logging.
type Log struct {
	// debug, info, warn, or error
	Level string `mapstructure:"level"`
	// auto, text, or json; auto is text on a terminal and JSON otherwise
	Format string `mapstructure:"format"`
	// Log requests to /health
	HealthChecks bool `mapstructure:"health_checks"`
}

// Metrics configures metrics.
type Metrics struct {
	// Add the node name as an attribute of the token counter
	NodeAttribute bool `mapstructure:"node_attribute"`
}

// File returns the configuration file that was read, or an empty string.
func (c *Config) File() string {
	return c.file
}

// EphemeralKeys reports whether signing keys are kept only in memory, because signing.bucket is mem://.
func (c *Config) EphemeralKeys() bool {
	return strings.HasPrefix(c.Signing.Bucket, "mem://")
}
