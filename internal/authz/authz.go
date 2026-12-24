// Package authz decides which audiences a node may request, from its tsiam grants in the Tailscale ACL policy.
//
// A grant is a JSON object under the app capability github.com/pubisu/tsiam:
//
//	{"audiences": ["sts.amazonaws.com"], "subject": "worker-fleet"}
//
// It can also let the node set claims of its own, in the caller claim, and
// add some of them to the subject:
//
//	{"audiences": ["https://api.example.com"], "subject": "agentd", "caller": ["agent", "run"], "subject_claims": ["agent"]}
//
// Or copy some of them to the top level of the token, for relying parties whose rules read only that:
//
//	{"audiences": ["https://auth.example.com"], "caller": ["agent_id", "team"], "claims": ["team"]}
//
// And the scopes a node may assert in a workload authorization grant's scope claim:
//
//	{"audiences": ["https://auth.example.com"], "scopes": ["metrics:read", "logs:read"]}
package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"github.com/pubisu/tsiam/internal/buildinfo"
	"github.com/pubisu/tsiam/internal/config"
	"github.com/pubisu/tsiam/internal/validate"
)

// Capability is the name of tsiam grants in the Tailscale ACL policy.
const Capability = peercap.Cap(buildinfo.Capability)

// MaxSubjectLength is the longest subject a grant can set; Google Cloud limits google.subject to 127 bytes.
const MaxSubjectLength = 127

// Limits of the claims a node sets in the caller claim
const (
	// MaxClaims is the most claims a grant can allow, and a request can set.
	MaxClaims = 16
	// MaxClaimNameLength is the longest claim name.
	MaxClaimNameLength = 64
	// MaxClaimValueLength is the longest claim value, in bytes.
	MaxClaimValueLength = 256
)

// Limits of the scopes a node asserts in a WAG's scope claim
const (
	// MaxScopes is the most scopes a grant can allow, and a request can assert.
	MaxScopes = 32
	// MaxScopeLength is the longest scope, in bytes.
	MaxScopeLength = 128
)

// Claims that relying parties take as the issuer's own word, or that mean something else already, so a grant can't let a
// caller set them at the top level
var reservedClaims = []string{
	// JWT, and its header
	"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "alg", "kid", "typ",
	// OAuth
	"scope", "scp", "client_id", "azp", "act", "may_act", "cnf", "authorization_details",
	// OpenID Connect: how a user signed in, and who it is
	"nonce", "auth_time", "acr", "amr", "at_hash", "c_hash", "sid", "name", "preferred_username", "email", "email_verified",
	// WAGs: a name to show, and which of an issuer's customers the agent belongs to
	"nickname", "tenant",
}

var (
	// ErrSubjectConflict means the grants that allow an audience set different subjects, or different subject claims.
	ErrSubjectConflict = errors.New("grants that allow the audience set different subjects")
	// ErrSubjectClaimValue means a subject claim's value has a colon, which would make the subject ambiguous.
	ErrSubjectClaimValue = errors.New("a subject claim's value has a colon")
	// ErrSubjectTooLong means the subject claims make the subject longer than MaxSubjectLength.
	ErrSubjectTooLong = fmt.Errorf("the subject claims make the subject longer than %d bytes", MaxSubjectLength)
)

// Grant is a tsiam grant.
type Grant struct {
	Audiences []string `json:"audiences"`
	Subject   string   `json:"subject,omitempty"`
	// Names of the claims a request may set, in the caller claim
	Caller []string `json:"caller,omitempty"`
	// Claims added to sub, in this order, as ":name:value", when the request sets them
	SubjectClaims []string `json:"subject_claims,omitempty"`
	// Which of the caller claims are also set at the top level of the token, when the request sets them
	Claims []string `json:"claims,omitempty"`
	// Scopes a request may assert in a WAG's scope claim
	Scopes []string `json:"scopes,omitempty"`
}

// ValidScope reports whether s is an OAuth scope token (RFC 6749 §3.3), at most MaxScopeLength bytes: printable ASCII
// without spaces, double quotes, or backslashes.
func ValidScope(s string) bool {
	if s == "" || len(s) > MaxScopeLength {
		return false
	}
	for _, b := range []byte(s) {
		if b <= ' ' || b > '~' || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}

// Scopes splits a scope claim's value into its scopes: one or more, separated by single spaces, each valid, none
// repeated, at most MaxScopes.
func Scopes(value string) ([]string, error) {
	scopes := strings.Split(value, " ")
	if len(scopes) > MaxScopes {
		return nil, fmt.Errorf("a scope asserts at most %d scopes", MaxScopes)
	}
	for i, s := range scopes {
		switch {
		case !ValidScope(s):
			return nil, fmt.Errorf("%q isn't a scope: 1 to %d printable characters, without spaces, '\"', or '\\', separated by single spaces", s, MaxScopeLength)
		case slices.Contains(scopes[:i], s):
			return nil, fmt.Errorf("the scope %q is repeated", s)
		}
	}
	return scopes, nil
}

// ValidClaimName reports whether name can be a claim name: 1 to MaxClaimNameLength letters, digits, '_', '-', or '.'.
func ValidClaimName(name string) bool {
	if name == "" || len(name) > MaxClaimNameLength {
		return false
	}
	for _, b := range []byte(name) {
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		case b == '_', b == '-', b == '.':
		default:
			return false
		}
	}
	return true
}

// ParseGrant decodes a grant, rejecting anything but an object with known fields.
func ParseGrant(raw tailcfg.RawMessage) (Grant, error) {
	var g Grant
	data := bytes.TrimSpace([]byte(raw))
	if !bytes.HasPrefix(data, []byte("{")) {
		return g, errors.New("grant is not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err := dec.Decode(&g)
	if err != nil {
		return g, fmt.Errorf("grant is invalid: %w", err)
	}
	_, err = dec.Token()
	if !errors.Is(err, io.EOF) {
		return g, errors.New("grant has data after the JSON object")
	}
	g.Subject = strings.TrimSpace(g.Subject)
	switch {
	case len(g.Subject) > MaxSubjectLength:
		return g, fmt.Errorf("grant subject is longer than %d bytes", MaxSubjectLength)
	case validate.HasControlChars(g.Subject):
		return g, errors.New("grant subject has control characters")
	case len(g.Caller) > MaxClaims:
		return g, fmt.Errorf("grant allows more than %d caller claims", MaxClaims)
	case len(g.Scopes) > MaxScopes:
		return g, fmt.Errorf("grant allows more than %d scopes", MaxScopes)
	}
	for _, name := range g.Caller {
		if !ValidClaimName(name) {
			return g, fmt.Errorf("grant caller claim %q isn't a valid claim name", name)
		}
	}
	for _, scope := range g.Scopes {
		if !ValidScope(scope) {
			return g, fmt.Errorf("grant scope %q isn't a valid scope", scope)
		}
	}
	for i, name := range g.SubjectClaims {
		switch {
		case !slices.Contains(g.Caller, name):
			return g, fmt.Errorf("grant subject claim %q isn't one of its caller claims", name)
		case slices.Contains(g.SubjectClaims[:i], name):
			return g, fmt.Errorf("grant subject claim %q is repeated", name)
		}
	}
	for i, name := range g.Claims {
		switch {
		case !slices.Contains(g.Caller, name):
			return g, fmt.Errorf("grant claim %q isn't one of its caller claims", name)
		case slices.Contains(g.Claims[:i], name):
			return g, fmt.Errorf("grant claim %q is repeated", name)
		case containsClaim(reservedClaims, name):
			return g, fmt.Errorf("grant claim %q has a meaning of its own", name)
		}
	}
	return g, nil
}

// Whether names has the claim, in any case: some JSON decoders, such as Go's, take "Sub" for "sub"
func containsClaim(names []string, name string) bool {
	return slices.ContainsFunc(names, func(s string) bool { return strings.EqualFold(s, name) })
}

// Decision is the result of Authorize.
type Decision struct {
	// Whether the audience is allowed
	Allowed bool
	// Distinct subjects, sorted, from the grants that allow the audience
	Subjects []string
	// Claims a request may set, sorted: those the grants that allow the audience list
	Caller []string
	// Scopes a request may assert, sorted: those the grants that allow the audience list
	Scopes []string
	// Distinct lists of subject claims from the grants that allow the audience
	SubjectClaims [][]string
	// Claims to also set at the top level of the token, sorted: those the grants that allow the audience list
	Claims []string
	// Grants that couldn't be parsed and were skipped
	Invalid []error
}

// Authorize decides whether a node with the capability map may request the audience.
// A node with no tsiam grants is allowed only if requireGrant is false.
// Grants can't put a claim at the top level under one of the names in taken, those of the claims tsiam adds itself.
func Authorize(capMap tailcfg.PeerCapMap, audience string, requireGrant bool, taken ...string) Decision {
	raws, ok := capMap[Capability]
	if !ok {
		return Decision{Allowed: !requireGrant}
	}
	var d Decision
	for i, raw := range raws {
		g, err := ParseGrant(raw)
		for _, name := range g.Claims {
			if err == nil && containsClaim(taken, name) {
				err = fmt.Errorf("grant claim %q is one that tsiam sets", name)
			}
		}
		if err != nil {
			d.Invalid = append(d.Invalid, fmt.Errorf("grant %d: %w", i, err))
			continue
		}
		if !slices.Contains(g.Audiences, audience) {
			continue
		}
		d.Allowed = true
		if g.Subject != "" && !slices.Contains(d.Subjects, g.Subject) {
			d.Subjects = append(d.Subjects, g.Subject)
		}
		for _, name := range g.Caller {
			if !slices.Contains(d.Caller, name) {
				d.Caller = append(d.Caller, name)
			}
		}
		for _, scope := range g.Scopes {
			if !slices.Contains(d.Scopes, scope) {
				d.Scopes = append(d.Scopes, scope)
			}
		}
		for _, name := range g.Claims {
			if !slices.Contains(d.Claims, name) {
				d.Claims = append(d.Claims, name)
			}
		}
		same := func(s []string) bool { return slices.Equal(s, g.SubjectClaims) }
		if !slices.ContainsFunc(d.SubjectClaims, same) {
			d.SubjectClaims = append(d.SubjectClaims, g.SubjectClaims)
		}
	}
	slices.Sort(d.Subjects)
	slices.Sort(d.Caller)
	slices.Sort(d.Scopes)
	slices.Sort(d.Claims)
	return d
}

// Subject returns the sub claim for the subject mode (one of the config.Subject* values).
func Subject(mode string, nodeID string, name string, subjects []string) (string, error) {
	switch mode {
	case config.SubjectNodeName:
		return name, nil
	case config.SubjectGrant:
		switch len(subjects) {
		case 0:
			return nodeID, nil
		case 1:
			return subjects[0], nil
		default:
			return "", ErrSubjectConflict
		}
	default:
		return nodeID, nil
	}
}

// WithClaims adds the subject claims to a subject, in their order, as ":name:value" for each that the request sets,
// as GitHub Actions does: "agentd" becomes "agentd:agent:researcher". The lists are a decision's SubjectClaims.
func WithClaims(subject string, lists [][]string, claims map[string]string) (string, error) {
	switch len(lists) {
	case 0:
		return subject, nil
	case 1:
	default:
		return "", ErrSubjectConflict
	}
	var b strings.Builder
	b.WriteString(subject)
	for _, name := range lists[0] {
		value, ok := claims[name]
		switch {
		case !ok:
			continue
		case strings.Contains(value, ":"):
			return "", fmt.Errorf("%w: %s", ErrSubjectClaimValue, name)
		}
		b.WriteString(":" + name + ":" + value)
	}
	if b.Len() > MaxSubjectLength {
		return "", ErrSubjectTooLong
	}
	return b.String(), nil
}

// SameTailnet reports whether the MagicDNS names belong to the same tailnet.
func SameTailnet(nodeName string, selfName string) bool {
	_, selfDomain, ok := strings.Cut(strings.TrimSuffix(selfName, "."), ".")
	if !ok || selfDomain == "" {
		return false
	}
	host, nodeDomain, ok := strings.Cut(strings.TrimSuffix(nodeName, "."), ".")
	return ok && host != "" && strings.EqualFold(nodeDomain, selfDomain)
}
