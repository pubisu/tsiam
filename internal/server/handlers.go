package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/pubisu/tsiam/internal/authz"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/signing"
	"github.com/pubisu/tsiam/internal/tailnet"
	"github.com/pubisu/tsiam/internal/validate"
)

// HeaderRequest must be "true" on GET token requests.
// Web pages can't send it without a CORS preflight, which tsiam never answers.
const HeaderRequest = "Tsiam-Request"

// MinLifetimeSeconds is the shortest token lifetime a request can ask for.
const MinLifetimeSeconds = 60

// TokenRequest is a token request: the JSON body of a POST, or the query parameters of a GET.
type TokenRequest struct {
	Audience string `json:"audience"`
	// Signature algorithm; the first of signing.algorithms if empty
	Algorithm string `json:"algorithm,omitempty"`
	// Requested lifetime; issuer.ttl if 0. Longer requests get issuer.ttl.
	LifetimeSeconds int64 `json:"lifetime_seconds,omitempty"`
	// Claims for the caller claim, which the node's grants must allow; POST only
	Claims map[string]string `json:"claims,omitempty"`
}

// Query parameters of a GET token request
var tokenQueryParams = []string{"audience", "algorithm", "lifetime_seconds"}

// TokenResponse is the body of a successful token response.
type TokenResponse struct {
	Token     string    `json:"token"`
	Algorithm string    `json:"algorithm"`
	Audience  string    `json:"audience"`
	Subject   string    `json:"subject"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Claims in the caller claim, as the request set them
	Claims map[string]string `json:"claims,omitempty"`
}

// Value of the identity claim
type identityClaim struct {
	NodeID    string            `json:"node_id"`
	NodeName  string            `json:"node_name"`
	Host      string            `json:"host"`
	Tailnet   string            `json:"tailnet"`
	Addresses []string          `json:"addresses,omitempty"`
	User      string            `json:"user,omitempty"`
	Tags      []string          `json:"tags,omitempty"`
	Grants    []json.RawMessage `json:"grants,omitempty"`
}

// POST /v1/token, with a JSON body
func (s *Server) handleTokenPost(w http.ResponseWriter, r *http.Request) {
	req, prob := decodeTokenBody(r)
	if prob != nil {
		s.writeProblem(w, r, *prob)
		return
	}
	s.issueToken(w, r, req)
}

// GET /v1/token, with query parameters, for clients that can only send GET requests, such as Google Cloud's URL-sourced credentials
func (s *Server) handleTokenGet(w http.ResponseWriter, r *http.Request) {
	// The GET pattern also matches HEAD, which would issue a token and discard it
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeProblem(w, r, probMethodNotAllowed)
		return
	}
	req, prob := decodeTokenQuery(r.URL.RawQuery)
	if prob != nil {
		s.writeProblem(w, r, *prob)
		return
	}
	s.issueToken(w, r, req)
}

func (s *Server) issueToken(w http.ResponseWriter, r *http.Request, req TokenRequest) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")

	if req.Algorithm != "" && !slices.Contains(s.issuer.Algorithms(), req.Algorithm) {
		s.unknownAlgorithm(w, r)
		return
	}

	id, err := s.whoIs(ctx, r.RemoteAddr)
	if err != nil || id.NodeID == "" {
		s.log.ErrorContext(ctx, "Could not identify the caller", slog.String("remoteAddr", r.RemoteAddr), slog.Any("error", err))
		s.writeProblem(w, r, probUnknownNode)
		return
	}
	log := s.log.With(slog.String("nodeId", id.NodeID), slog.String("nodeName", id.Name), slog.String("audience", req.Audience))

	now := s.now()
	switch {
	case id.Shared || !authz.SameTailnet(id.Name, s.hostname):
		log.WarnContext(ctx, "Rejected a node from another tailnet", slog.Bool("shared", id.Shared))
		s.writeProblem(w, r, probForeignNode)
		return
	case id.KeyExpired || (!id.KeyExpiry.IsZero() && !now.Before(id.KeyExpiry)):
		log.WarnContext(ctx, "Rejected a node with an expired key")
		s.writeProblem(w, r, probExpiredKey)
		return
	case id.Jailed || id.PeerAPIOnly:
		log.WarnContext(ctx, "Rejected a restricted node", slog.Bool("jailed", id.Jailed), slog.Bool("peerApiOnly", id.PeerAPIOnly))
		s.writeProblem(w, r, probRestrictedNode)
		return
	}

	if !slices.Contains(s.cfg.Issuer.Audiences, req.Audience) {
		log.WarnContext(ctx, "Audience isn't in issuer.audiences")
		s.writeProblem(w, r, probAudienceUnknown)
		return
	}
	decision := authz.Authorize(id.CapMap, req.Audience, s.cfg.Issuer.RequireGrant)
	for _, invalid := range decision.Invalid {
		log.WarnContext(ctx, "Skipped an invalid tsiam grant in the ACL policy", slog.Any("error", invalid))
	}
	if !decision.Allowed {
		log.WarnContext(ctx, "Node's ACL grants don't allow the audience")
		s.writeProblem(w, r, probAudienceNotGrant)
		return
	}
	for _, name := range slices.Sorted(maps.Keys(req.Claims)) {
		if !slices.Contains(decision.Claims, name) {
			log.WarnContext(ctx, "Node's ACL grants don't allow a claim", slog.String("claim", name))
			s.writeProblem(w, r, probClaimNotGranted.withDetail("The grants don't allow the claim "+strconv.Quote(name)))
			return
		}
	}
	subject, err := authz.Subject(s.cfg.Issuer.Subject, id.NodeID, id.Name, decision.Subjects)
	if err != nil {
		log.WarnContext(ctx, "ACL grants for the audience set different subjects", slog.Any("subjects", decision.Subjects))
		s.writeProblem(w, r, probAmbiguousSubject)
		return
	}
	subject, err = authz.WithClaims(subject, decision.SubjectClaims, req.Claims)
	switch {
	case errors.Is(err, authz.ErrSubjectConflict):
		log.WarnContext(ctx, "ACL grants for the audience set different subject claims", slog.Any("subjectClaims", decision.SubjectClaims))
		s.writeProblem(w, r, probAmbiguousSubject)
		return
	case err != nil:
		s.writeProblem(w, r, probInvalidClaims.withDetail(err.Error()))
		return
	}

	// A request can ask for a shorter lifetime, and tokens don't outlive the node's key
	lifetime := s.cfg.Issuer.TTL
	if req.LifetimeSeconds > 0 {
		lifetime = min(lifetime, time.Duration(req.LifetimeSeconds)*time.Second)
	}
	if !id.KeyExpiry.IsZero() {
		lifetime = min(lifetime, id.KeyExpiry.Sub(now))
	}

	tok, err := s.issuer.Issue(signing.Request{
		Algorithm: req.Algorithm,
		Subject:   subject,
		Audience:  req.Audience,
		Lifetime:  lifetime,
		Identity:  s.identityClaim(id),
		Caller:    req.Claims,
	})
	switch {
	case errors.Is(err, signing.ErrUnknownAlgorithm):
		s.unknownAlgorithm(w, r)
		return
	case err != nil:
		log.ErrorContext(ctx, "Failed to issue a token", slog.Any("error", err))
		s.writeProblem(w, r, probInternal)
		return
	}

	log.InfoContext(ctx, "Issued a token", slog.String("jti", tok.ID), slog.String("subject", subject), slog.String("algorithm", tok.Algorithm), slog.Time("expires", tok.ExpiresAt), slog.Any("claims", req.Claims))
	attrs := []attribute.KeyValue{attribute.String("audience", req.Audience), attribute.String("algorithm", tok.Algorithm)}
	if s.cfg.Metrics.NodeAttribute {
		attrs = append(attrs, attribute.String("node", id.Name))
	}
	s.issued.Add(ctx, 1, metric.WithAttributes(attrs...))

	s.writeJSON(w, r, http.StatusOK, "application/json", TokenResponse{
		Token:     tok.Raw,
		Algorithm: tok.Algorithm,
		Audience:  req.Audience,
		Subject:   subject,
		IssuedAt:  tok.IssuedAt,
		ExpiresAt: tok.ExpiresAt,
		Claims:    req.Claims,
	})
}

// Decodes and checks the body; requireJSON and limitBody have already run
func decodeTokenBody(r *http.Request) (TokenRequest, *problem) {
	var req TokenRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return req, &probBodyTooLarge
	case err != nil:
		p := probInvalidRequest.withDetail(err.Error())
		return req, &p
	}
	_, err = dec.Token()
	if !errors.Is(err, io.EOF) {
		return req, &probTrailingJSONValue
	}
	return req, checkTokenRequest(req)
}

// Decodes and checks the query; unknown and repeated parameters are refused
func decodeTokenQuery(rawQuery string) (TokenRequest, *problem) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		p := probInvalidRequest.withDetail("The query string is malformed")
		return TokenRequest{}, &p
	}
	for key, values := range q {
		switch {
		case !slices.Contains(tokenQueryParams, key):
			p := probInvalidRequest.withDetail("Unknown query parameter " + strconv.Quote(key))
			return TokenRequest{}, &p
		case len(values) != 1:
			p := probInvalidRequest.withDetail("The query parameter " + strconv.Quote(key) + " is repeated")
			return TokenRequest{}, &p
		}
	}

	req := TokenRequest{Audience: q.Get("audience"), Algorithm: q.Get("algorithm")}
	if v := q.Get("lifetime_seconds"); v != "" {
		req.LifetimeSeconds, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			return req, &probInvalidLifetime
		}
	}
	return req, checkTokenRequest(req)
}

func checkTokenRequest(req TokenRequest) *problem {
	switch {
	case req.Audience == "":
		return &probMissingAudience
	case len(req.Audience) > config.MaxAudienceLength || validate.HasControlChars(req.Audience):
		return &probInvalidAudience
	case len(req.Algorithm) > 32 || !validate.IsPrintableASCII(req.Algorithm):
		return &probUnknownAlgorithm
	case req.LifetimeSeconds != 0 && req.LifetimeSeconds < MinLifetimeSeconds:
		return &probInvalidLifetime
	case len(req.Claims) > authz.MaxClaims:
		p := probInvalidClaims.withDetail(fmt.Sprintf("A request can set at most %d claims", authz.MaxClaims))
		return &p
	}
	for _, name := range slices.Sorted(maps.Keys(req.Claims)) {
		value := req.Claims[name]
		var detail string
		switch {
		case !authz.ValidClaimName(name):
			detail = fmt.Sprintf("The claim name %q isn't 1 to %d letters, digits, '_', '-', or '.'", name, authz.MaxClaimNameLength)
		case value == "" || len(value) > authz.MaxClaimValueLength:
			detail = fmt.Sprintf("The claim %q needs a value of 1 to %d bytes", name, authz.MaxClaimValueLength)
		case validate.HasControlChars(value):
			detail = fmt.Sprintf("The claim %q has control characters", name)
		default:
			continue
		}
		p := probInvalidClaims.withDetail(detail)
		return &p
	}
	return nil
}

func (s *Server) unknownAlgorithm(w http.ResponseWriter, r *http.Request) {
	s.writeProblem(w, r, probUnknownAlgorithm.withDetail("Available: "+strings.Join(s.issuer.Algorithms(), ", ")))
}

func (s *Server) identityClaim(id tailnet.Identity) identityClaim {
	host, tailnetName, _ := strings.Cut(id.Name, ".")
	claim := identityClaim{
		NodeID:   id.NodeID,
		NodeName: id.Name,
		Host:     host,
		Tailnet:  tailnetName,
		Tags:     id.Tags,
	}
	for _, ip := range []string{id.IP4, id.IP6} {
		if ip != "" {
			claim.Addresses = append(claim.Addresses, ip)
		}
	}
	// A tagged node belongs to its tags, not to the user who created it
	if len(id.Tags) == 0 {
		claim.User = id.LoginName
	}
	if s.cfg.Issuer.IncludeGrants {
		for _, raw := range id.CapMap[authz.Capability] {
			if json.Valid([]byte(raw)) {
				claim.Grants = append(claim.Grants, json.RawMessage(raw))
			}
		}
	}
	return claim
}

func (s *Server) serveDocument(body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", publicCacheControl)
		s.writeBody(w, r, body)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	s.writeBody(w, r, []byte("ok\n"))
}
