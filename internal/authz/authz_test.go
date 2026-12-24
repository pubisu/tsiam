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

func TestParseGrantCaller(t *testing.T) {
	g, err := ParseGrant(`{"audiences":["a"],"subject":"agentd","caller":["agent","run","x.y-z_1"],"subject_claims":["agent"]}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"agent", "run", "x.y-z_1"}, g.Caller)
	assert.Equal(t, []string{"agent"}, g.SubjectClaims)
	many := `"c0"` + strings.Repeat(`,"c"`, MaxClaims)
	for name, raw := range map[string]string{
		"invalid name":                     `{"audiences":["a"],"caller":["a b"]}`,
		"empty name":                       `{"audiences":["a"],"caller":[""]}`,
		"long name":                        `{"audiences":["a"],"caller":["` + strings.Repeat("n", MaxClaimNameLength+1) + `"]}`,
		"too many":                         `{"audiences":["a"],"caller":[` + many + `]}`,
		"subject claim not a caller claim": `{"audiences":["a"],"caller":["run"],"subject_claims":["agent"]}`,
		"subject claim repeated":           `{"audiences":["a"],"caller":["agent"],"subject_claims":["agent","agent"]}`,
		"claims not strings":               `{"audiences":["a"],"caller":[1]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(raw))
			require.Error(t, err)
		})
	}
}

func TestParseGrantClaims(t *testing.T) {
	g, err := ParseGrant(`{"audiences":["a"],"caller":["agent_id","team","aud_tenant"],"subject_claims":["agent_id"],"claims":["team","aud_tenant","agent_id"]}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"team", "aud_tenant", "agent_id"}, g.Claims)
	for name, tt := range map[string]struct{ raw, want string }{
		"not a caller claim": {`{"audiences":["a"],"caller":["run"],"claims":["team"]}`, "isn't one of its caller claims"},
		"repeated":           {`{"audiences":["a"],"caller":["team"],"claims":["team","team"]}`, "is repeated"},
		"not strings":        {`{"audiences":["a"],"caller":["team"],"claims":[1]}`, "grant is invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(tt.raw))
			require.ErrorContains(t, err, tt.want)
		})
	}
	// In any case, as some JSON decoders ignore it
	for _, name := range append([]string{"Sub", "AUD", "Scope"}, reservedClaims...) {
		t.Run("reserved "+name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(`{"audiences":["a"],"caller":["` + name + `"],"claims":["` + name + `"]}`))
			require.ErrorContains(t, err, "has a meaning of its own")
			_, err = ParseGrant(tailcfg.RawMessage(`{"audiences":["a"],"caller":["` + name + `"]}`))
			require.NoError(t, err, "in the caller claim, any name will do")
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
			`{"audiences":["a"],"caller":["run","agent"]}`,
			`{"audiences":["a"],"caller":["agent","person"]}`,
			`{"audiences":["b"],"caller":["secret"]}`,
		), "a", true)
		assert.True(t, d.Allowed)
		assert.Equal(t, []string{"agent", "person", "run"}, d.Caller)
		assert.Len(t, d.SubjectClaims, 1, "neither grant has subject claims")
	})
	t.Run("no claims without grants", func(t *testing.T) {
		d := Authorize(nil, "a", false)
		assert.True(t, d.Allowed)
		assert.Empty(t, d.Caller)
		assert.Empty(t, d.SubjectClaims)
	})
	t.Run("claims from matching grants only, deduplicated and sorted", func(t *testing.T) {
		d := Authorize(grants(
			`{"audiences":["a"],"caller":["team","agent"],"claims":["team"]}`,
			`{"audiences":["a"],"caller":["team","env"],"claims":["team","env"]}`,
			`{"audiences":["a"],"caller":["run"]}`,
			`{"audiences":["b"],"caller":["secret"],"claims":["secret"]}`,
		), "a", true, "tailscale", "caller")
		assert.Empty(t, d.Invalid)
		assert.Equal(t, []string{"env", "team"}, d.Claims)
	})
	// Before v0.2.0, a grant's claims were what caller lists now
	t.Run("a grant with the earlier claims is skipped, next to one with caller", func(t *testing.T) {
		const earlier = `{"audiences":["a"],"subject":"agentd","claims":["agent","run"],"subject_claims":["agent"]}`
		d := Authorize(grants(earlier), "a", false)
		assert.False(t, d.Allowed)
		require.Len(t, d.Invalid, 1)
		d = Authorize(grants(earlier, `{"audiences":["a"],"subject":"agentd","caller":["agent","run"],"subject_claims":["agent"]}`), "a", true)
		assert.True(t, d.Allowed)
		require.Len(t, d.Invalid, 1)
		assert.Equal(t, []string{"agent", "run"}, d.Caller)
		assert.Empty(t, d.Claims)
		assert.Equal(t, [][]string{{"agent"}}, d.SubjectClaims)
	})
	t.Run("claims can't be the ones tsiam sets", func(t *testing.T) {
		for _, name := range []string{"node", "work", "Work"} {
			g := grants(`{"audiences":["a"],"caller":["` + name + `"],"claims":["` + name + `"]}`)
			d := Authorize(g, "a", false, "node", "work")
			assert.False(t, d.Allowed, "the grant is skipped")
			require.Len(t, d.Invalid, 1)
			require.ErrorContains(t, d.Invalid[0], "is one that tsiam sets")
			assert.Empty(t, d.Claims)
			assert.True(t, Authorize(g, "a", false, "tailscale", "caller").Allowed, "under other names, it's allowed")
		}
	})
	t.Run("distinct subject claims", func(t *testing.T) {
		d := Authorize(grants(
			`{"audiences":["a"],"caller":["agent","run"],"subject_claims":["agent"]}`,
			`{"audiences":["a"],"caller":["agent"],"subject_claims":["agent"]}`,
		), "a", true)
		assert.Equal(t, [][]string{{"agent"}}, d.SubjectClaims)
		d = Authorize(grants(
			`{"audiences":["a"],"caller":["agent"],"subject_claims":["agent"]}`,
			`{"audiences":["a"],"caller":["agent"]}`,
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
