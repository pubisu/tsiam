package authz

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/pubisu/tsiam/internal/config"
)

func grants(raw ...string) tailcfg.PeerCapMap {
	msgs := make([]tailcfg.RawMessage, len(raw))
	for i, r := range raw {
		msgs[i] = tailcfg.RawMessage(r)
	}
	return tailcfg.PeerCapMap{Capability: msgs}
}

func TestParseGrant(t *testing.T) {
	g, err := ParseGrant(` {"audiences":["a","b"],"subject":"  fleet  "} `)
	require.NoError(t, err)
	assert.Equal(t, Grant{Audiences: []string{"a", "b"}, Subject: "fleet"}, g)

	for name, raw := range map[string]string{
		"array":           `["a"]`,
		"string":          `"a"`,
		"unknown field":   `{"audiences":["a"],"role":"admin"}`,
		"trailing data":   `{"audiences":["a"]}{}`,
		"wrong type":      `{"audiences":"a"}`,
		"long subject":    `{"subject":"` + strings.Repeat("s", 128) + `"}`,
		"control chars":   `{"subject":"a\u0000b"}`,
		"invalid JSON":    `{`,
		"empty":           ``,
		"bidi in subject": `{"subject":"a\u202eb"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(raw))
			require.Error(t, err)
		})
	}
}

func TestParseGrantClaims(t *testing.T) {
	g, err := ParseGrant(`{"audiences":["a"],"subject":"agentd","claims":["agent","run","x.y-z_1"],"subject_claims":["agent"]}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"agent", "run", "x.y-z_1"}, g.Claims)
	assert.Equal(t, []string{"agent"}, g.SubjectClaims)
	many := `"c0"` + strings.Repeat(`,"c"`, MaxClaims)
	for name, raw := range map[string]string{
		"invalid name":              `{"audiences":["a"],"claims":["a b"]}`,
		"empty name":                `{"audiences":["a"],"claims":[""]}`,
		"long name":                 `{"audiences":["a"],"claims":["` + strings.Repeat("n", MaxClaimNameLength+1) + `"]}`,
		"too many":                  `{"audiences":["a"],"claims":[` + many + `]}`,
		"subject claim not a claim": `{"audiences":["a"],"claims":["run"],"subject_claims":["agent"]}`,
		"subject claim repeated":    `{"audiences":["a"],"claims":["agent"],"subject_claims":["agent","agent"]}`,
		"claims not strings":        `{"audiences":["a"],"claims":[1]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(raw))
			require.Error(t, err)
		})
	}
}

func TestParseGrantScopes(t *testing.T) {
	g, err := ParseGrant(`{"audiences":["https://auth.example.com"],"scopes":["metrics:read","logs:read"]}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"metrics:read", "logs:read"}, g.Scopes)
	many := `"s0"` + strings.Repeat(`,"s"`, MaxScopes)
	for name, raw := range map[string]string{
		"a space":   `{"audiences":["a"],"scopes":["a b"]}`,
		"empty":     `{"audiences":["a"],"scopes":[""]}`,
		"a quote":   `{"audiences":["a"],"scopes":["a\"b"]}`,
		"too long":  `{"audiences":["a"],"scopes":["` + strings.Repeat("s", MaxScopeLength+1) + `"]}`,
		"too many":  `{"audiences":["a"],"scopes":[` + many + `]}`,
		"not lists": `{"audiences":["a"],"scopes":"read"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(raw))
			require.Error(t, err)
		})
	}
}

func TestScopes(t *testing.T) {
	scopes, err := Scopes("metrics:read logs:read")
	require.NoError(t, err)
	assert.Equal(t, []string{"metrics:read", "logs:read"}, scopes)
	for _, value := range []string{"", " read", "read ", "a  b", "a b a", "a\tb", `a"b`, `a\b`, "é", strings.TrimSuffix(strings.Repeat("s ", MaxScopes+1), " ")} {
		_, err := Scopes(value)
		assert.Error(t, err, value)
	}
}

func TestAuthorizeScopes(t *testing.T) {
	d := Authorize(tailcfg.PeerCapMap{Capability: []tailcfg.RawMessage{
		`{"audiences":["https://auth.example.com"],"scopes":["metrics:read","logs:read"]}`,
		`{"audiences":["https://auth.example.com"],"scopes":["logs:read","admin"]}`,
		`{"audiences":["https://other.example.com"],"scopes":["other"]}`,
	}}, "https://auth.example.com", true)
	assert.True(t, d.Allowed)
	assert.Equal(t, []string{"admin", "logs:read", "metrics:read"}, d.Scopes, "the grants' scopes for the audience, each once, sorted")
}

func TestValidClaimName(t *testing.T) {
	for _, name := range []string{"agent", "AGENT", "run_id", "agent-version", "a.b", "0"} {
		assert.True(t, ValidClaimName(name), name)
	}
	for _, name := range []string{"", "a b", "a:b", "a/b", "é", strings.Repeat("n", MaxClaimNameLength+1)} {
		assert.False(t, ValidClaimName(name), name)
	}
}

func TestAuthorize(t *testing.T) {
	t.Run("no grants", func(t *testing.T) {
		assert.False(t, Authorize(nil, "a", true).Allowed)
		assert.True(t, Authorize(nil, "a", false).Allowed)
		other := tailcfg.PeerCapMap{"example.com/other": []tailcfg.RawMessage{`{}`}}
		assert.False(t, Authorize(other, "a", true).Allowed)
	})

	t.Run("grants that don't list the audience deny it, even when nodes without grants are allowed", func(t *testing.T) {
		d := Authorize(grants(`{"audiences":["b"]}`), "a", false)
		assert.False(t, d.Allowed)
	})

	t.Run("matching grant", func(t *testing.T) {
		d := Authorize(grants(`{"audiences":["b"]}`, `{"audiences":["a"]}`), "a", true)
		assert.True(t, d.Allowed)
		assert.Empty(t, d.Subjects)
		assert.Empty(t, d.Invalid)
	})

	t.Run("audiences match exactly", func(t *testing.T) {
		assert.False(t, Authorize(grants(`{"audiences":["A"]}`), "a", true).Allowed)
		assert.False(t, Authorize(grants(`{"audiences":["a "]}`), "a", true).Allowed)
	})

	t.Run("subjects from matching grants only, deduplicated and sorted", func(t *testing.T) {
		d := Authorize(grants(
			`{"audiences":["a"],"subject":"zeta"}`,
			`{"audiences":["a"],"subject":"alpha"}`,
			`{"audiences":["a"],"subject":"zeta"}`,
			`{"audiences":["b"],"subject":"other"}`,
		), "a", false)
		assert.True(t, d.Allowed)
		assert.Equal(t, []string{"alpha", "zeta"}, d.Subjects)
	})

	t.Run("invalid grants are skipped and reported", func(t *testing.T) {
		d := Authorize(grants(`{"audiences":["a"],"extra":1}`, `{"audiences":["a"]}`), "a", true)
		assert.True(t, d.Allowed)
		require.Len(t, d.Invalid, 1)
		assert.Contains(t, d.Invalid[0].Error(), "grant 0")

		d = Authorize(grants(`["a"]`), "a", false)
		assert.False(t, d.Allowed, "a node with only invalid grants still has grants")
	})
	t.Run("claims from matching grants only, deduplicated and sorted", func(t *testing.T) {
		d := Authorize(grants(
			`{"audiences":["a"],"claims":["run","agent"]}`,
			`{"audiences":["a"],"claims":["agent","person"]}`,
			`{"audiences":["b"],"claims":["secret"]}`,
		), "a", true)
		assert.True(t, d.Allowed)
		assert.Equal(t, []string{"agent", "person", "run"}, d.Claims)
		assert.Len(t, d.SubjectClaims, 1, "neither grant has subject claims")
	})
	t.Run("no claims without grants", func(t *testing.T) {
		d := Authorize(nil, "a", false)
		assert.True(t, d.Allowed)
		assert.Empty(t, d.Claims)
		assert.Empty(t, d.SubjectClaims)
	})
	t.Run("distinct subject claims", func(t *testing.T) {
		d := Authorize(grants(
			`{"audiences":["a"],"claims":["agent","run"],"subject_claims":["agent"]}`,
			`{"audiences":["a"],"claims":["agent"],"subject_claims":["agent"]}`,
		), "a", true)
		assert.Equal(t, [][]string{{"agent"}}, d.SubjectClaims)
		d = Authorize(grants(
			`{"audiences":["a"],"claims":["agent"],"subject_claims":["agent"]}`,
			`{"audiences":["a"],"claims":["agent"]}`,
		), "a", true)
		assert.Len(t, d.SubjectClaims, 2)
	})
}

func TestWithClaims(t *testing.T) {
	claims := map[string]string{"agent": "researcher", "run": "42", "version": "7"}
	tests := []struct {
		name  string
		lists [][]string
		want  string
	}{
		{"no grants", nil, "agentd"},
		{"no subject claims", [][]string{nil}, "agentd"},
		{"in the grant's order", [][]string{{"version", "agent"}}, "agentd:version:7:agent:researcher"},
		{"claims the request doesn't set are left out", [][]string{{"person", "agent"}}, "agentd:agent:researcher"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := WithClaims("agentd", tt.lists, claims)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
	_, err := WithClaims("agentd", [][]string{{"agent"}, nil}, claims)
	require.ErrorIs(t, err, ErrSubjectConflict)
	_, err = WithClaims("agentd", [][]string{{"agent"}}, map[string]string{"agent": "a:b"})
	require.ErrorIs(t, err, ErrSubjectClaimValue)
	_, err = WithClaims("agentd", [][]string{{"agent"}}, map[string]string{"agent": strings.Repeat("a", MaxSubjectLength)})
	require.ErrorIs(t, err, ErrSubjectTooLong)
}

func TestSubject(t *testing.T) {
	tests := []struct {
		mode     string
		subjects []string
		want     string
		wantErr  bool
	}{
		{config.SubjectNodeID, []string{"fleet"}, "nNODE", false},
		{config.SubjectNodeName, nil, "web.example.ts.net", false},
		{config.SubjectGrant, nil, "nNODE", false},
		{config.SubjectGrant, []string{"fleet"}, "fleet", false},
		{config.SubjectGrant, []string{"a", "b"}, "", true},
		{"", nil, "nNODE", false},
	}
	for _, tt := range tests {
		got, err := Subject(tt.mode, "nNODE", "web.example.ts.net", tt.subjects)
		if tt.wantErr {
			require.ErrorIs(t, err, ErrSubjectConflict)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, tt.want, got)
	}
}

func TestSameTailnet(t *testing.T) {
	self := "tsiam.example.ts.net"
	assert.True(t, SameTailnet("web.example.ts.net", self))
	assert.True(t, SameTailnet("WEB.Example.TS.net.", self+"."))
	assert.False(t, SameTailnet("web.other.ts.net", self))
	assert.False(t, SameTailnet("web", self))
	assert.False(t, SameTailnet(".example.ts.net", self))
	assert.False(t, SameTailnet("web.example.ts.net", "tsiam"))
	assert.False(t, SameTailnet("a.b.example.ts.net", self))
}
