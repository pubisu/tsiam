// Package server serves the tsiam HTTP API: the token endpoint for tailnet nodes, and the discovery document and JWKS for relying parties.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/oidc"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/tailnet"
)

const (
	// PathToken is the token endpoint.
	PathToken = "/v1/token"
	// PathHealth answers 200 when the server is up.
	PathHealth = "/health"

	maxBodyBytes        = 8 << 10
	publicRatePerSecond = 10
	publicCacheControl  = "public, max-age=300"
	shutdownTimeout     = 5 * time.Second
)

// Options configures New.
type Options struct {
	Config *config.Config
	// MagicDNS name of the node
	Hostname string
	// Signs tokens; its URL and keys go into the discovery document and JWKS
	Issuer *signing.Issuer
	// Identifies the tailnet node at a remote address
	WhoIs func(ctx context.Context, remoteAddr string) (tailnet.Identity, error)
	// Tells Funnel requests apart; tailnet.Classify if nil
	Classify func(r *http.Request) tailnet.Conn
	// Meter for tsiam.tokens.issued; no metrics if nil
	Meter metric.Meter
	// slog.Default() if nil. The records' contexts have the trace ID, which the logger's handler adds.
	Logger *slog.Logger
	// time.Now if nil
	Now func() time.Time
}

// Server is the tsiam HTTP API.
type Server struct {
	cfg      *config.Config
	hostname string
	issuer   *signing.Issuer
	whoIs    func(ctx context.Context, remoteAddr string) (tailnet.Identity, error)
	classify func(r *http.Request) tailnet.Conn
	log      *slog.Logger
	now      func() time.Time
	issued   metric.Int64Counter
	docs     oidc.Documents

	publicLimit middleware
	handler     http.Handler
}

// New creates the server.
func New(opts Options) (*Server, error) {
	switch {
	case opts.Config == nil:
		return nil, errors.New("server needs a configuration")
	case opts.Hostname == "":
		return nil, errors.New("server needs a hostname")
	case opts.Issuer == nil:
		return nil, errors.New("server needs an issuer")
	case opts.WhoIs == nil:
		return nil, errors.New("server needs a WhoIs function")
	}
	s := &Server{
		cfg:      opts.Config,
		hostname: opts.Hostname,
		issuer:   opts.Issuer,
		whoIs:    opts.WhoIs,
		classify: opts.Classify,
		log:      opts.Logger,
		now:      opts.Now,
	}
	if s.classify == nil {
		s.classify = tailnet.Classify
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	meter := opts.Meter
	if meter == nil {
		meter = noop.NewMeterProvider().Meter("")
	}
	var err error
	s.issued, err = meter.Int64Counter("tsiam.tokens.issued", metric.WithDescription("Tokens issued"), metric.WithUnit("{token}"))
	if err != nil {
		return nil, fmt.Errorf("failed to create the token counter: %w", err)
	}
	s.docs, err = oidc.Build(s.issuer.URL(), []string{s.issuer.Claim(), s.issuer.CallerClaim()}, s.issuer.Keys())
	if err != nil {
		return nil, err
	}
	s.publicLimit = s.rateLimit(publicRatePerSecond, time.Second)
	s.handler = s.routes()
	return s, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	tokenLimit := s.rateLimit(s.cfg.Issuer.RateLimit, time.Minute)
	mux.Handle("POST "+PathToken, chain(http.HandlerFunc(s.handleTokenPost),
		tokenLimit,
		s.tailnetOnly,
		s.rejectBrowsers,
		s.requireJSON,
	))
	mux.Handle("GET "+PathToken, chain(http.HandlerFunc(s.handleTokenGet),
		tokenLimit,
		s.tailnetOnly,
		s.rejectBrowsers,
		s.requireRequestHeader,
	))
	mux.Handle("GET "+oidc.JWKSPath, s.publicLimit(s.serveDocument(s.docs.JWKS)))
	mux.Handle("GET "+oidc.DiscoveryPath, s.publicLimit(s.serveDocument(s.docs.Discovery)))
	mux.Handle("GET "+PathHealth, s.tailnetOnly(http.HandlerFunc(s.handleHealth)))
	return chain(mux,
		s.recoverPanics,
		// Before tracing, which would record the header as the client's address
		stripForwardedFor,
		otelhttp.NewMiddleware("tsiam",
			otelhttp.WithServerName(net.JoinHostPort(s.hostname, "443")),
			otelhttp.WithPublicEndpointFn(func(r *http.Request) bool { return s.classify(r).Funnel }),
			otelhttp.WithRouteTracking(),
		),
		// Inside tracing, so the record's context has the trace ID
		s.accessLog(),
		// Inside both, since it adds to the span and to the log
		s.annotateFunnel,
		// Before the middleware that refuses requests, so refusals have the headers too
		securityHeaders,
		s.funnelGate,
		s.limitBody,
		s.knownHost,
		// Again inside the logging and tracing middleware, so they see the 500
		s.recoverPanics,
		// Around the mux: accessLog copies the request, so tracing doesn't see the route the mux sets on it
		otelhttp.RouteMiddleware,
	)
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Serve serves on ln until ctx is canceled, then shuts down gracefully.
// It returns an error if serving fails, or if connections don't finish in time and closing them fails too.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler,
		ConnContext:       tailnet.ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("server failed: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	var shutdownErr error
	err := srv.Shutdown(shutdownCtx)
	if err != nil {
		s.log.Warn("Server didn't shut down in time, closing the remaining connections", slog.Any("error", err))
		closeErr := srv.Close()
		if closeErr != nil {
			shutdownErr = fmt.Errorf("failed to close the server's connections: %w", closeErr)
		}
	}
	// After Shutdown or Close, Serve returns http.ErrServerClosed
	serveErr := <-errCh
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	} else if serveErr != nil {
		serveErr = fmt.Errorf("server failed: %w", serveErr)
	}
	return errors.Join(serveErr, shutdownErr)
}
