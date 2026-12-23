package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/pubisu/tsiam/internal/buildinfo"
	"github.com/pubisu/tsiam/internal/signing"
)

// EnvPrefix is the prefix of environment variables: tailscale.auth_key is TSIAM_TAILSCALE_AUTH_KEY.
const EnvPrefix = "TSIAM"

// EnvFile is the environment variable with the path of the configuration file.
const EnvFile = EnvPrefix + "_CONFIG"

// FileName is the configuration file's name without extension, searched for in SearchDirs.
const FileName = "tsiam"

// Defaults returns the default value of every option, by key.
// Every option must be listed, so viper knows the key and reads it from the environment.
func Defaults() map[string]any {
	return map[string]any{
		"tailscale.hostname":          buildinfo.AppName,
		"tailscale.auth_key":          "",
		"tailscale.client_id":         "",
		"tailscale.id_token":          "",
		"tailscale.id_token_file":     "",
		"tailscale.id_token_audience": "",
		"tailscale.state_dir":         "",
		"tailscale.ephemeral":         false,
		"tailscale.tags":              []string{},
		"tailscale.funnel":            false,
		"tailscale.upload_logs":       true,
		"issuer.url":                  "",
		"issuer.audiences":            []string{},
		"issuer.ttl":                  5 * time.Minute,
		"issuer.require_grant":        true,
		"issuer.subject":              SubjectNodeID,
		"issuer.claim":                DefaultClaim,
		"issuer.caller_claim":         DefaultCallerClaim,
		"issuer.include_addresses":    true,
		"issuer.include_user":         true,
		"issuer.include_grants":       false,
		"issuer.rate_limit":           60,
		"signing.algorithms":          []string{signing.DefaultAlgorithm},
		"signing.rsa_bits":            signing.DefaultRSABits,
		"signing.bucket":              "",
		"signing.prefix":              "",
		"signing.encryption_key":      "",
		"signing.allow_unencrypted":   false,
		"signing.revoked_keys":        []string{},
		"publish.bucket":              "",
		"publish.prefix":              "",
		"log.level":                   "info",
		"log.format":                  "auto",
		"log.health_checks":           false,
		"metrics.node_attribute":      false,
	}
}

// Flags that set an option, by flag name
var flagKeys = map[string]string{
	"hostname":   "tailscale.hostname",
	"state-dir":  "tailscale.state_dir",
	"funnel":     "tailscale.funnel",
	"issuer-url": "issuer.url",
	"log-level":  "log.level",
	"log-format": "log.format",
}

// AddFlags adds flags for the options most often set on the command line.
// A flag that is set takes precedence over the environment and the configuration file.
func AddFlags(fs *pflag.FlagSet) {
	fs.String("hostname", "", "name of the node in the tailnet (tailscale.hostname)")
	fs.String("state-dir", "", "directory for the node's state (tailscale.state_dir)")
	fs.Bool("funnel", false, "serve the discovery document and JWKS on the internet with Tailscale Funnel (tailscale.funnel)")
	fs.String("issuer-url", "", "public issuer URL (issuer.url)")
	fs.String("log-level", "", "debug, info, warn, or error (log.level)")
	fs.String("log-format", "", "auto, text, or json (log.format)")
}

// SearchDirs returns the directories searched for tsiam.yaml, tsiam.toml, or tsiam.json when no file is given.
func SearchDirs() []string {
	dirs := []string{"."}
	dir, err := os.UserConfigDir()
	if err == nil {
		dirs = append(dirs, filepath.Join(dir, buildinfo.AppName))
	}
	return append(dirs, filepath.Join("/etc", buildinfo.AppName))
}

// LoadOptions configures Load.
type LoadOptions struct {
	// Configuration file; if empty, TSIAM_CONFIG, or else the first file found in SearchDirs
	// Without any file, options come from the environment, flags, and defaults.
	File string
	// Flags added by AddFlags; may be nil
	Flags *pflag.FlagSet
}

// Load reads the configuration. Precedence: flags, then environment variables, then the file, then defaults.
// Unknown options in the file are an error. The result isn't validated.
func Load(opts LoadOptions) (*Config, error) {
	v := viper.New()
	for key, value := range Defaults() {
		v.SetDefault(key, value)
	}
	v.SetEnvPrefix(EnvPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	if opts.Flags != nil {
		for name, key := range flagKeys {
			f := opts.Flags.Lookup(name)
			if f == nil {
				continue
			}
			err := v.BindPFlag(key, f)
			if err != nil {
				return nil, fmt.Errorf("failed to bind flag --%s: %w", name, err)
			}
		}
	}
	file := opts.File
	if file == "" {
		file = os.Getenv(EnvFile)
	}
	if file != "" {
		v.SetConfigFile(file)
		err := v.ReadInConfig()
		if err != nil {
			return nil, fmt.Errorf("failed to read configuration file %s: %w", file, err)
		}
	} else {
		v.SetConfigName(FileName)
		for _, dir := range SearchDirs() {
			v.AddConfigPath(dir)
		}
		err := v.ReadInConfig()
		var notFound viper.ConfigFileNotFoundError
		if err != nil && !errors.As(err, &notFound) {
			return nil, fmt.Errorf("failed to read configuration file: %w", err)
		}
	}
	var cfg Config
	err := v.UnmarshalExact(&cfg)
	if err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	cfg.file = v.ConfigFileUsed()
	return &cfg, nil
}
