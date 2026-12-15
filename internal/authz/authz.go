// Package authz decides which audiences a node may request, from its tsiam grants in the Tailscale ACL policy.
//
// A grant is a JSON object under the app capability github.com/italypaleale/tsiam:
//
//	{"audiences": ["sts.amazonaws.com"], "subject": "worker-fleet"}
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

	"github.com/italypaleale/tsiam/internal/buildinfo"
	"github.com/italypaleale/tsiam/internal/config"
	"github.com/italypaleale/tsiam/internal/validate"
)

// Capability is the name of tsiam grants in the Tailscale ACL policy.
const Capability = tailcfg.PeerCapability(buildinfo.Capability)

// MaxSubjectLength is the longest subject a grant can set; Google Cloud limits google.subject to 127 bytes.
const MaxSubjectLength = 127

// ErrSubjectConflict means the grants that allow an audience set different subjects.
var ErrSubjectConflict = errors.New("grants that allow the audience set different subjects")

// Grant is a tsiam grant.
type Grant struct {
	Audiences []string `json:"audiences"`
	Subject   string   `json:"subject,omitempty"`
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
	}
	return g, nil
}

// Decision is the result of Authorize.
type Decision struct {
	// Whether the audience is allowed
	Allowed bool
	// Distinct subjects, sorted, from the grants that allow the audience
	Subjects []string
	// Grants that couldn't be parsed and were skipped
	Invalid []error
}

// Authorize decides whether a node with the capability map may request the audience.
// A node with no tsiam grants is allowed only if requireGrant is false.
func Authorize(capMap tailcfg.PeerCapMap, audience string, requireGrant bool) Decision {
	raws, ok := capMap[Capability]
	if !ok {
		return Decision{Allowed: !requireGrant}
	}

	var d Decision
	for i, raw := range raws {
		g, err := ParseGrant(raw)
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
	}
	slices.Sort(d.Subjects)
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

// SameTailnet reports whether the MagicDNS names belong to the same tailnet.
func SameTailnet(nodeName string, selfName string) bool {
	_, selfDomain, ok := strings.Cut(strings.TrimSuffix(selfName, "."), ".")
	if !ok || selfDomain == "" {
		return false
	}
	host, nodeDomain, ok := strings.Cut(strings.TrimSuffix(nodeName, "."), ".")
	return ok && host != "" && strings.EqualFold(nodeDomain, selfDomain)
}
