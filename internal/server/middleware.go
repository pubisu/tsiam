package server

import (
	"errors"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-chi/httprate"
	sloghttp "github.com/samber/slog-http"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
	"tailscale.com/net/tsaddr"

	"github.com/pubisu/tsiam/internal/oidc"
)

type middleware func(http.Handler) http.Handler

// chain wraps h so the first middleware runs first
func chain(h http.Handler, mws ...middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// Answers panics with a 500 error; a response that already started can't be changed, so the connection is dropped
func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := &trackingWriter{ResponseWriter: w}
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			err, ok := v.(error)
			if ok && errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
			s.log.ErrorContext(r.Context(), "Panic while serving a request", slog.Any("panic", v), slog.String("stack", string(debug.Stack())))
			if tw.started {
				panic(http.ErrAbortHandler)
			}
			s.writeProblem(tw, r, probInternal)
		}()
		next.ServeHTTP(tw, r)
	})
}

// Records whether the response has started
type trackingWriter struct {
	http.ResponseWriter

	started bool
}

func (t *trackingWriter) WriteHeader(code int) {
	t.started = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackingWriter) Write(b []byte) (int, error) {
	t.started = true
	return t.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer
func (t *trackingWriter) Unwrap() http.ResponseWriter {
	return t.ResponseWriter
}

// Token requests are small, so requests that announce a large body are rejected and the rest are capped
func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBodyBytes {
			w.Header().Set("Connection", "close")
			s.writeProblem(w, r, probBodyTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// Records the client address of Funnel requests in logs and traces
func (s *Server) annotateFunnel(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := s.classify(r)
		if c.Funnel && c.FunnelClient.IsValid() {
			ip := c.FunnelClient.String()
			trace.SpanFromContext(r.Context()).SetAttributes(semconv.ClientAddress(ip))
			sloghttp.AddCustomAttributes(r, slog.String("funnelClient", ip))
		}
		next.ServeHTTP(w, r)
	})
}

// Logs every request with the caller's address, so refused ones can be traced to a node or a Funnel client
func (s *Server) accessLog() middleware {
	var filters []sloghttp.Filter
	if !s.cfg.Log.HealthChecks {
		filters = append(filters, sloghttp.IgnorePath(PathHealth))
	}
	return sloghttp.NewWithConfig(s.log, sloghttp.Config{
		DefaultLevel:     slog.LevelInfo,
		ClientErrorLevel: slog.LevelWarn,
		ServerErrorLevel: slog.LevelError,
		WithUserAgent:    true,
		WithClientIP:     true,
		WithTraceID:      true,
		Filters:          filters,
	})
}

// tsiam is never behind a proxy, so the header can only be spoofed
func stripForwardedFor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Forwarded-For")
		next.ServeHTTP(w, r)
	})
}

// Funnel requests can only read the public endpoints; everything else is a 404 that counts against the public rate limit
func (s *Server) funnelGate(next http.Handler) http.Handler {
	reject := s.publicLimit(http.NotFoundHandler())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.classify(r).Funnel {
			next.ServeHTTP(w, r)
			return
		}
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		if read && (r.URL.Path == oidc.JWKSPath || r.URL.Path == oidc.DiscoveryPath) {
			next.ServeHTTP(w, r)
			return
		}
		reject.ServeHTTP(w, r)
	})
}

// Rejects requests for host names other than the node's
func (s *Server) knownHost(next http.Handler) http.Handler {
	short, _, _ := strings.Cut(s.hostname, ".")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil {
			host, port = r.Host, ""
		}
		host = strings.TrimSuffix(host, ".")
		if (port != "" && port != "443") || (!strings.EqualFold(host, s.hostname) && !strings.EqualFold(host, short)) {
			s.writeProblem(w, r, probWrongHost)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// Hides an endpoint from Funnel, and from connections that ConnContext didn't see
func (s *Server) tailnetOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := s.classify(r)
		if !c.Known || c.Funnel {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Token requests are JSON. Web pages can only send JSON cross-origin after a CORS preflight, which tsiam never answers.
func (s *Server) requireJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The media type's parameters, such as charset, aren't used
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			s.writeProblem(w, r, probMediaType.withDetail("The Content-Type header is malformed"))
			return
		}
		if mediaType != "application/json" {
			s.writeProblem(w, r, probMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// GET token requests carry a custom header. Web pages can only send one after a CORS preflight, which tsiam never answers.
func (s *Server) requireRequestHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderRequest) != "true" {
			s.writeProblem(w, r, probMissingHeader)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Headers that browsers add to cross-origin, fetch, and navigation requests
var browserHeaders = []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"}

// Rejects requests that come from a web browser
func (s *Server) rejectBrowsers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range browserHeaders {
			if _, found := r.Header[h]; found {
				s.writeProblem(w, r, probBrowser)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(limit int, window time.Duration) middleware {
	if limit <= 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return httprate.LimitBy(limit, window,
		func(r *http.Request) (string, error) { return s.clientKey(r), nil },
		httprate.WithLimitHandler(func(w http.ResponseWriter, r *http.Request) { s.writeProblem(w, r, probRateLimited) }),
	)
}

// Identifies the client for rate limits: the Funnel client, or the tailnet peer
func (s *Server) clientKey(r *http.Request) string {
	c := s.classify(r)
	if c.Funnel && c.FunnelClient.IsValid() {
		return "funnel:" + httprate.CanonicalizeIP(c.FunnelClient.String())
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap().WithZone("")
	// A node's IPv4 and IPv6 tailnet addresses share a limit
	v4, ok := tsaddr.Tailscale6to4(addr)
	if ok {
		addr = v4
	}
	return addr.String()
}
