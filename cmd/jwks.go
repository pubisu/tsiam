package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/pubisu/tsiam/internal/oidc"
)

func newJWKSCommand(configFile *string) *cobra.Command {
	var discovery bool
	cmd := &cobra.Command{
		Use:   "jwks",
		Short: "Print the public keys as a JWKS",
		Long: `Prints the JWKS with the public signing keys, creating the keys that don't exist yet.

Upload it where a relying party accepts a key set instead of fetching it from the issuer: Google Cloud (--jwk-json-path), OpenAI (uploaded JWKS), or Anthropic (inline JWKS). With --discovery, prints the discovery document instead.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(cmd, *configFile)
			if err != nil {
				return err
			}
			if cfg.EphemeralKeys() {
				return errors.New("signing.bucket is mem://, so the keys change at every start: use publish.bucket or tailscale.funnel to give relying parties the current keys")
			}
			if discovery && cfg.Issuer.URL == "" {
				return errors.New("the discovery document needs issuer.url")
			}

			log := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			keys, err := loadKeys(cmd.Context(), cfg, log)
			if err != nil {
				return err
			}
			docs, err := oidc.Build(cfg.Issuer.URL, []string{cfg.Issuer.Claim, cfg.Issuer.CallerClaim}, keys)
			if err != nil {
				return err
			}

			doc := docs.JWKS
			if discovery {
				doc = docs.Discovery
			}
			var pretty bytes.Buffer
			err = json.Indent(&pretty, doc, "", "  ")
			if err != nil {
				return err
			}
			pretty.WriteByte('\n')
			_, err = cmd.OutOrStdout().Write(pretty.Bytes())
			return err
		},
	}
	cmd.Flags().BoolVar(&discovery, "discovery", false, "print the discovery document instead of the JWKS")
	return cmd
}
