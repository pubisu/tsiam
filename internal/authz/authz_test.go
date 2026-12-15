package authz

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/italypaleale/tsiam/internal/config"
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
		"bidi in subject": `{"subject":"a‮b"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(tailcfg.RawMessage(raw))
			require.Error(t, err)
		})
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
