package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/pubisu/tsiam/client"
)

const (
	// Shortest wait between refreshes, and the longest wait after a failure
	minRefreshInterval = 10 * time.Second
	maxRetryInterval   = time.Minute
)

// Transport of the token client; replaced in tests
var tokenTransport http.RoundTripper

// Options of the token command; flags, or TSIAM_TOKEN_* environment variables
type tokenOptions struct {
	Server    string
	Audience  string
	Algorithm string
	Lifetime  time.Duration
	Output    string
	Refresh   bool
	Timeout   time.Duration
	// Claims for the caller claim, as name=value
	Claims []string
	// wag for a workload authorization grant
	Profile  string
	Nickname string
	Scope    string
}

func newTokenCommand() *cobra.Command {
	v := viper.New()
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Get a token from a tsiam server",
		Long: `Gets a token from the tsiam server over the tailnet. Run it on the node that needs the token.

Without --output, prints the token. With --output, writes it to a file only its owner can read, which SDKs can read as a web identity token file. With --refresh, keeps running and replaces the token at half its lifetime.

--claim adds a claim to the token's caller claim, as the node's grants allow; repeat it for more.

--profile wag asks for a workload authorization grant: a token an agent presents to an authorization server, its audience, for an access token of its own. --nickname gives it a name to show, and --scope the scopes it asserts, as the node's grants allow. It lives five minutes at most.

Every flag can also be set with an environment variable: --server is TSIAM_TOKEN_SERVER, --audience is TSIAM_TOKEN_AUDIENCE, and so on. TSIAM_TOKEN_CLAIM takes claims separated by spaces.`,
		Example: `  tsiam token --server tsiam --audience sts.amazonaws.com
  tsiam token --server tsiam --audience api://AzureADTokenExchange --output /run/tsiam/azure.jwt --refresh
  tsiam token --server tsiam --audience https://api.example.com --claim agent=researcher --claim run=42
  tsiam token --server tsiam --audience https://auth.example.com --profile wag --nickname Researcher --scope metrics:read --claim agent=0193e7a0`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := v.BindPFlags(cmd.Flags())
			if err != nil {
				return fmt.Errorf("failed to read the flags: %w", err)
			}
			opts := tokenOptions{
				Server:    v.GetString("server"),
				Audience:  v.GetString("audience"),
				Algorithm: v.GetString("algorithm"),
				Lifetime:  v.GetDuration("lifetime"),
				Output:    v.GetString("output"),
				Refresh:   v.GetBool("refresh"),
				Timeout:   v.GetDuration("timeout"),
				Claims:    v.GetStringSlice("claim"),
				Profile:   v.GetString("profile"),
				Nickname:  v.GetString("nickname"),
				Scope:     v.GetString("scope"),
			}
			return runToken(cmd.Context(), opts, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	fs := cmd.Flags()
	fs.String("server", "", "tsiam server: its MagicDNS name or URL (required)")
	fs.String("audience", "", "audience of the token (required)")
	fs.String("algorithm", "", "signature algorithm (default: the server's first)")
	fs.Duration("lifetime", 0, "token lifetime, at least 1m; the server caps it at issuer.ttl (default: issuer.ttl)")
	fs.StringP("output", "o", "", "file to write the token to")
	fs.Bool("refresh", false, "keep running and refresh the token in --output")
	fs.Duration("timeout", 30*time.Second, "timeout of each request")
	fs.StringArray("claim", nil, "a claim for the token's caller claim, as name=value; repeat for more")
	fs.String("profile", "", "wag for a workload authorization grant (default: a token for any relying party)")
	fs.String("nickname", "", "a wag token's name to show, at most 64 characters")
	fs.String("scope", "", "the scopes a wag token asserts, separated by spaces, as the node's grants allow")
	v.SetEnvPrefix("TSIAM_TOKEN")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()
	return cmd
}

func runToken(ctx context.Context, opts tokenOptions, stdout io.Writer, stderr io.Writer) error {
	switch {
	case opts.Server == "":
		return errors.New("set --server or TSIAM_TOKEN_SERVER")
	case opts.Audience == "":
		return errors.New("set --audience or TSIAM_TOKEN_AUDIENCE")
	case opts.Refresh && opts.Output == "":
		return errors.New("--refresh needs --output")
	case opts.Timeout <= 0:
		return errors.New("--timeout must be positive")
	case opts.Lifetime != 0 && (opts.Lifetime < time.Minute || opts.Lifetime%time.Second != 0):
		return errors.New("--lifetime must be whole seconds, at least 1m")
	}
	_, err := client.Endpoint(opts.Server)
	if err != nil {
		return err
	}
	tokens := &client.Client{
		Server: opts.Server,
		HTTP:   &http.Client{Timeout: opts.Timeout, Transport: tokenTransport},
	}
	treq := client.Request{
		Audience:  opts.Audience,
		Algorithm: opts.Algorithm,
		Lifetime:  opts.Lifetime,
		Profile:   opts.Profile,
		Nickname:  opts.Nickname,
		Scope:     opts.Scope,
	}
	for _, c := range opts.Claims {
		name, value, ok := strings.Cut(c, "=")
		if !ok || name == "" {
			return fmt.Errorf("--claim %q isn't name=value", c)
		}
		if treq.Claims == nil {
			treq.Claims = map[string]string{}
		}
		treq.Claims[name] = value
	}

	if !opts.Refresh {
		tok, err := tokens.Token(ctx, treq)
		if err != nil {
			return err
		}
		if opts.Output == "" {
			_, err = fmt.Fprintln(stdout, tok.Token)
			return err
		}
		return writeTokenFile(opts.Output, tok.Token)
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	var current *client.Token
	retry := 2 * time.Second
	for {
		var wait time.Duration
		tok, err := tokens.Token(ctx, treq)
		if err == nil {
			err = writeTokenFile(opts.Output, tok.Token)
		}
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // Being stopped is a clean exit, whatever the last refresh did
		case err != nil:
			log.Warn("Failed to refresh the token", slog.Any("error", err))
			if current == nil || !time.Now().Before(current.ExpiresAt) {
				log.Warn("No valid token in the output file")
			}
			wait = retry
			retry = min(retry*2, maxRetryInterval)
		default:
			current = &tok
			retry = 2 * time.Second
			wait = max(time.Until(tok.ExpiresAt)/2, minRefreshInterval)
			log.Info("Wrote a token", slog.String("file", opts.Output), slog.Time("expires", tok.ExpiresAt))
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// Replaces the file atomically, so readers never see a partial token
func writeTokenFile(path string, token string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("failed to write the token file: %w", err)
	}
	tmp := f.Name()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.WriteString(token + "\n")
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		err = fmt.Errorf("failed to write the token file: %w", err)
		removeErr := os.Remove(tmp)
		if removeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to remove the temporary file: %w", removeErr))
		}
		return err
	}
	return nil
}
