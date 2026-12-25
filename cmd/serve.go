package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/pubisu/tsiam/internal/buildinfo"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/keystore"
	"github.com/pubisu/tsiam/internal/oidc"
	"github.com/pubisu/tsiam/internal/publish"
	"github.com/pubisu/tsiam/internal/server"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/tailnet"
	"github.com/pubisu/tsiam/internal/telemetry"
)

const (
	keyTimeout       = 2 * time.Minute
	publishTimeout   = time.Minute
	joinTimeout      = 5 * time.Minute
	telemetryTimeout = 5 * time.Second

	// How long earlier keys stay in the published JWKS after their last token expires
	retainMargin = time.Minute
	// Wait before trying again to remove earlier keys from the published JWKS
	publishRetryInterval = time.Minute
)

// What serve needs from the Tailscale node
type node interface {
	Name() string
	Addrs() []netip.Addr
	Listen(funnel bool) (net.Listener, error)
	WhoIs(ctx context.Context, remoteAddr string) (tailnet.Identity, error)
	Close() error
}

// Replaced in tests
var startNode = func(ctx context.Context, opts tailnet.Options) (node, error) {
	return tailnet.Start(ctx, opts)
}

// serve runs tsiam until ctx is canceled.
// Errors while stopping, such as failing to leave the tailnet, are returned along with any earlier error.
func serve(ctx context.Context, cfg *config.Config, warnings []string, out io.Writer) (err error) {
	tel, err := telemetry.Setup(ctx, telemetry.Options{Level: cfg.Log.Level, JSON: jsonLogs(cfg.Log.Format, out), Writer: out})
	if err != nil {
		return err
	}
	defer func() {
		// The command prints the error to stderr, where the exported logs don't have it
		if err != nil {
			tel.Logger.Error("Stopped with an error", slog.Any("error", err))
		}
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), telemetryTimeout)
		defer cancel()
		shutdownErr := tel.Shutdown(shutdownCtx)
		if shutdownErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to flush telemetry: %w", shutdownErr))
		}
	}()
	log := tel.Logger
	slog.SetDefault(log)
	log.Info("Starting tsiam", slog.String("version", buildinfo.Version), slog.String("fips140", buildinfo.FIPS140()), slog.String("config", cfg.File()))
	for _, w := range warnings {
		log.Warn(w)
	}
	keys, err := loadKeys(ctx, cfg, log)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	cleanupCtx, cancelCleanup := context.WithCancel(ctx)
	defer wg.Wait()
	defer cancelCleanup()
	if cfg.Publish.Bucket != "" {
		cleanup, err := publishDocuments(ctx, cfg, keys, log)
		if err != nil {
			return err
		}
		if cleanup != nil {
			wg.Go(func() { cleanup(cleanupCtx) })
		}
	}
	idToken := cfg.Tailscale.IDToken
	if cfg.Tailscale.IDTokenFile != "" {
		data, err := os.ReadFile(cfg.Tailscale.IDTokenFile)
		if err != nil {
			return fmt.Errorf("failed to read tailscale.id_token_file: %w", err)
		}
		idToken = strings.TrimSpace(string(data))
	}
	joinCtx, cancel := context.WithTimeout(ctx, joinTimeout)
	n, err := startNode(joinCtx, tailnet.Options{
		Hostname:    cfg.Tailscale.Hostname,
		AuthKey:     cfg.Tailscale.AuthKey,
		ClientID:    cfg.Tailscale.ClientID,
		IDToken:     idToken,
		Audience:    cfg.Tailscale.IDTokenAudience,
		StateDir:    cfg.Tailscale.StateDir,
		Ephemeral:   cfg.Tailscale.Ephemeral,
		Tags:        cfg.Tailscale.Tags,
		NoLogUpload: !cfg.Tailscale.UploadLogs,
		Logger:      log,
		Verbose:     cfg.Log.Level == "debug",
	})
	cancel()
	if err != nil {
		return err
	}
	defer func() {
		closeErr := n.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to leave the tailnet: %w", closeErr))
		}
	}()
	issuerURL := cfg.Issuer.URL
	if issuerURL == "" {
		issuerURL = "https://" + n.Name()
	}
	issuer, err := signing.NewIssuer(signing.IssuerOptions{Issuer: issuerURL, Claim: cfg.Issuer.Claim, CallerClaim: cfg.Issuer.CallerClaim, Keys: keys})
	if err != nil {
		return err
	}
	ln, err := n.Listen(cfg.Tailscale.Funnel)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Options{
		Config:   cfg,
		Hostname: n.Name(),
		Issuer:   issuer,
		WhoIs:    n.WhoIs,
		Meter:    tel.Meter,
		Logger:   log,
	})
	if err != nil {
		closeErr := ln.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to close the listener: %w", closeErr))
		}
		return err
	}
	log.Info("Serving",
		slog.String("issuer", issuerURL),
		slog.String("tokenEndpoint", "https://"+n.Name()+server.PathToken),
		slog.Any("algorithms", issuer.Algorithms()),
		slog.Any("addresses", n.Addrs()),
		slog.Bool("funnel", cfg.Tailscale.Funnel),
	)
	err = srv.Serve(ctx, ln)
	log.Info("Stopped")
	return err
}

// Text on a terminal, JSON otherwise, unless the format is set
func jsonLogs(format string, out io.Writer) bool {
	switch format {
	case "json":
		return true
	case "text":
		return false
	}
	f, ok := out.(*os.File)
	return !ok || (!isatty.IsTerminal(f.Fd()) && !isatty.IsCygwinTerminal(f.Fd()))
}

// Loads a key for each algorithm in signing.algorithms, creating the ones that don't exist yet
func loadKeys(ctx context.Context, cfg *config.Config, log *slog.Logger) (keys []*signing.Key, err error) {
	ctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	store, err := keystore.Open(ctx, keystore.Options{
		BucketURL: cfg.Signing.Bucket,
		Prefix:    cfg.Signing.Prefix,
		KeeperURL: cfg.Signing.EncryptionKey,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open signing.bucket: %w", err)
	}
	defer func() {
		closeErr := store.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to close signing.bucket: %w", closeErr))
		}
	}()
	keys = make([]*signing.Key, 0, len(cfg.Signing.Algorithms))
	for _, alg := range cfg.Signing.Algorithms {
		key, created, err := store.LoadOrCreate(ctx, alg, signing.GenerateOptions{RSABits: cfg.Signing.RSABits})
		if err != nil {
			return nil, fmt.Errorf("failed to load the %s signing key: %w", alg, err)
		}
		if slices.Contains(cfg.Signing.RevokedKeys, key.ID()) {
			return nil, fmt.Errorf("the %s signing key %s is in signing.revoked_keys: delete the object %s from signing.bucket, so that tsiam creates a new key", alg, key.ID(), store.ObjectName(alg))
		}
		attrs := []any{slog.String("algorithm", alg), slog.String("kid", key.ID()), slog.Bool("encrypted", store.Encrypted())}
		switch {
		case cfg.EphemeralKeys():
			log.Info("Created a signing key in memory", attrs...)
		case created:
			log.Info("Created a signing key", attrs...)
		default:
			log.Info("Loaded a signing key", attrs...)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// Writes the discovery document and JWKS to publish.bucket.
// If the JWKS kept keys from an earlier run, it returns a function that removes each once its tokens have expired.
func publishDocuments(ctx context.Context, cfg *config.Config, keys []*signing.Key, log *slog.Logger) (func(context.Context), error) {
	docs, err := oidc.Build(cfg.Issuer.URL, []string{cfg.Issuer.Claim, cfg.Issuer.CallerClaim}, keys)
	if err != nil {
		return nil, err
	}
	pubCtx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()
	pub, err := publish.Open(pubCtx, cfg.Publish.Bucket, cfg.Publish.Prefix)
	if err != nil {
		return nil, err
	}
	closePub := func() error {
		closeErr := pub.Close()
		if closeErr != nil {
			return fmt.Errorf("failed to close publish.bucket: %w", closeErr)
		}
		return nil
	}
	retain := publish.Retain{For: cfg.Issuer.TTL + retainMargin, Revoked: cfg.Signing.RevokedKeys}
	res, err := pub.Publish(pubCtx, docs, retain)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to publish to publish.bucket: %w", err), closePub())
	}
	log.Info("Published the discovery document and JWKS",
		slog.String("discovery", cfg.Issuer.URL+oidc.DiscoveryPath),
		slog.String("object", pub.DiscoveryObject()),
		slog.Int("earlierKeys", res.Retained),
	)
	if res.Expired > 0 {
		log.Info("Removed earlier keys from the published JWKS", slog.Int("keys", res.Expired))
	}
	if res.Revoked > 0 {
		log.Warn("Removed revoked keys from the published JWKS", slog.Int("keys", res.Revoked))
	}
	if res.Dropped > 0 {
		log.Warn("Left earlier keys out of the published JWKS: over the limit, or invalid", slog.Int("dropped", res.Dropped), slog.Int("limit", publish.MaxRetainedKeys))
	}
	if res.ReplacedInvalid {
		log.Warn("Replaced a published JWKS that wasn't a valid key set", slog.String("object", pub.JWKSObject()))
	}
	if res.Retained == 0 {
		return nil, closePub()
	}
	return func(ctx context.Context) {
		defer func() {
			closeErr := closePub()
			if closeErr != nil {
				log.Warn("Failed to close publish.bucket", slog.Any("error", closeErr))
			}
		}()
		next := res.NextExpiry
		for !next.IsZero() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Until(next)):
			}
			pubCtx, cancel := context.WithTimeout(ctx, publishTimeout)
			res, err := pub.Publish(pubCtx, docs, retain)
			cancel()
			if err != nil {
				log.Warn("Failed to remove earlier keys from the published JWKS, trying again later", slog.Any("error", err))
				next = time.Now().Add(publishRetryInterval)
				continue
			}
			if res.Expired > 0 {
				log.Info("Removed earlier keys from the published JWKS", slog.Int("keys", res.Expired))
			}
			next = res.NextExpiry
		}
	}, nil
}
