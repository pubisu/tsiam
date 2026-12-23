package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/pubisu/tsiam/internal/buildinfo"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/hpkekeeper"
)

func newRootCommand() *cobra.Command {
	var configFile string
	root := &cobra.Command{
		Use:           buildinfo.AppName,
		Short:         "Workload identity tokens for Tailscale nodes",
		Long:          "tsiam issues JWTs to the nodes of a Tailscale tailnet, so they can authenticate to AWS, Microsoft Entra ID, Google Cloud, OpenAI, Anthropic, and other relying parties with workload identity federation.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&configFile, "config", "c", "", "configuration file (default: $TSIAM_CONFIG, or tsiam.yaml, .toml, or .json in the current directory, ~/.config/tsiam or your OS's equivalent, or /etc/tsiam)")
	root.AddCommand(
		newServeCommand(&configFile),
		newJWKSCommand(&configFile),
		newTokenCommand(),
		newKeygenCommand(),
		newVersionCommand(),
	)
	return root
}

// Loads and validates the configuration; flags added with config.AddFlags take precedence
func loadConfig(cmd *cobra.Command, file string) (*config.Config, []string, error) {
	cfg, err := config.Load(config.LoadOptions{File: file, Flags: cmd.Flags()})
	if err != nil {
		return nil, nil, err
	}
	warnings, err := cfg.Validate()
	if err != nil {
		return nil, nil, fmt.Errorf("invalid configuration:\n%w", err)
	}
	return cfg, warnings, nil
}

func newServeCommand(configFile *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Join the tailnet and issue tokens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, warnings, err := loadConfig(cmd, *configFile)
			if err != nil {
				return err
			}
			return serve(cmd.Context(), cfg, warnings, cmd.OutOrStdout())
		},
	}
	config.AddFlags(cmd.Flags())
	return cmd
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), buildinfo.String())
			return err
		},
	}
}

func newKeygenCommand() *cobra.Command {
	var (
		kem    string
		output string
		force  bool
	)
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Create a key for signing.encryption_key",
		Long: `Creates a key that tsiam uses to encrypt the signing keys before storing them in signing.bucket.

Without --output, the key is printed to stdout, for example to keep it in a secret manager and pass it in an environment variable (hpke://env/NAME).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, err := hpkekeeper.GenerateKey(kem)
			if err != nil {
				return err
			}
			text, err := key.MarshalText()
			if err != nil {
				return err
			}
			text = append(text, '\n')
			if output == "" {
				_, err = cmd.OutOrStdout().Write(text)
				return err
			}
			err = writeSecretFile(output, text, force)
			if err != nil {
				return err
			}
			abs, err := filepath.Abs(output)
			if err != nil {
				return fmt.Errorf("wrote the key to %s, but failed to resolve its absolute path: %w", output, err)
			}
			_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Wrote a %s key to %s\nSet signing.encryption_key to: hpke://%s\n", key.KEM(), output, filepath.ToSlash(abs))
			return err
		},
	}
	cmd.Flags().StringVar(&kem, "kem", hpkekeeper.DefaultKEM, "key encapsulation mechanism: "+strings.Join(hpkekeeper.KEMs(), ", "))
	cmd.Flags().StringVarP(&output, "output", "o", "", "file to write the key to, with mode 0600")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite the output file if it exists")
	return cmd
}

// Writes a file only its owner can read; unless force is set, it fails if the file exists
func writeSecretFile(path string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600) //nolint:gosec // The path comes from the operator
	if err != nil {
		return fmt.Errorf("failed to create key file (use --force to overwrite): %w", err)
	}
	// An overwritten file keeps its mode otherwise
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return fmt.Errorf("failed to write key file: %w", errors.Join(err, closeErr))
	}
	return nil
}
