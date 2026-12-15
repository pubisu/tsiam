package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/italypaleale/tsiam/internal/server"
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
}

func newTokenCommand() *cobra.Command {
	v := viper.New()
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Get a token from a tsiam server",
		Long: `Gets a token from the tsiam server over the tailnet. Run it on the node that needs the token.

Without --output, prints the token. With --output, writes it to a file only its owner can read, which SDKs can read as a web identity token file. With --refresh, keeps running and replaces the token at half its lifetime.

Every flag can also be set with an environment variable: --server is TSIAM_TOKEN_SERVER, --audience is TSIAM_TOKEN_AUDIENCE, and so on.`,
		Example: `  tsiam token --server tsiam --audience sts.amazonaws.com
  tsiam token --server tsiam --audience api://AzureADTokenExchange --output /run/tsiam/azure.jwt --refresh`,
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
	treq := server.TokenRequest{Audience: opts.Audience, Algorithm: opts.Algorithm, LifetimeSeconds: int64(opts.Lifetime / time.Second)}
	endpoint, err := tokenEndpoint(opts.Server)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: opts.Timeout, Transport: tokenTransport}

	if !opts.Refresh {
		tok, err := fetchToken(ctx, client, endpoint, treq)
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
	var current *server.TokenResponse
	retry := 2 * time.Second
	for {
		var wait time.Duration
		tok, err := fetchToken(ctx, client, endpoint, treq)
		if err == nil {
			err = writeTokenFile(opts.Output, tok.Token)
		}
		switch {
		case ctx.Err() != nil:
			return nil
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

// Accepts a URL, or a bare MagicDNS name for https://<name>
func tokenEndpoint(serverAddr string) (string, error) {
	if !strings.Contains(serverAddr, "://") {
		serverAddr = "https://" + serverAddr
	}
	u, err := url.Parse(serverAddr)
	if err != nil {
		return "", fmt.Errorf("invalid server: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("invalid server %q: use its MagicDNS name or an https:// URL", serverAddr)
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + server.PathToken
	u.RawQuery = ""
	return u.String(), nil
}

func fetchToken(ctx context.Context, client *http.Client, endpoint string, treq server.TokenRequest) (_ server.TokenResponse, err error) {
	body, err := json.Marshal(treq)
	if err != nil {
		return server.TokenResponse{}, fmt.Errorf("failed to encode the token request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return server.TokenResponse{}, fmt.Errorf("failed to create the token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return server.TokenResponse{}, fmt.Errorf("token request failed: %w", err)
	}
	defer func() {
		closeErr := resp.Body.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to close the token response: %w", closeErr))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return server.TokenResponse{}, fmt.Errorf("failed to read the token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return server.TokenResponse{}, responseError(resp, data)
	}

	var tok server.TokenResponse
	err = json.Unmarshal(data, &tok)
	if err != nil {
		return server.TokenResponse{}, fmt.Errorf("tsiam sent an invalid token response: %w", err)
	}
	if tok.Token == "" {
		return server.TokenResponse{}, errors.New("tsiam sent a token response without a token")
	}
	return tok, nil
}

// Describes an error response, with the problem details if tsiam sent them
func responseError(resp *http.Response, data []byte) error {
	// The media type's parameters, such as charset, aren't used
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("tsiam answered %s, with a malformed Content-Type: %w", resp.Status, err)
	}
	if mediaType != "application/problem+json" {
		return fmt.Errorf("tsiam answered %s", resp.Status)
	}
	var p struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	err = json.Unmarshal(data, &p)
	if err != nil {
		return fmt.Errorf("tsiam answered %s, with error details that aren't valid JSON: %w", resp.Status, err)
	}
	if p.Title == "" {
		return fmt.Errorf("tsiam answered %s", resp.Status)
	}
	msg := p.Title
	if p.Detail != "" {
		msg += ": " + p.Detail
	}
	return fmt.Errorf("tsiam refused the request (%d): %s", resp.StatusCode, msg)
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
