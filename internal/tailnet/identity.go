package tailnet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

// Identity describes a node in the tailnet.
type Identity struct {
	// Stable node ID
	NodeID string
	// MagicDNS name, without the trailing dot
	Name string
	IP4  string
	IP6  string
	// Login name of the node's owner
	LoginName string
	// ACL tags
	Tags []string
	// Application capabilities granted to the node by the ACL policy
	CapMap tailcfg.PeerCapMap
	// Whether the node is shared from another tailnet
	Shared bool
	// Whether the node's key has expired
	KeyExpired bool
	// When the node's key expires; zero if it doesn't
	KeyExpiry time.Time
	// Whether the node is restricted in the tailnet
	Jailed bool
	// Whether only the unsigned PeerAPI of the node is known
	PeerAPIOnly bool
}

func identityFromWhoIs(resp *apitype.WhoIsResponse) (Identity, error) {
	if resp == nil || resp.Node == nil {
		return Identity{}, errors.New("whois response has no node")
	}
	n := resp.Node
	id := Identity{
		NodeID:      string(n.StableID),
		Name:        strings.TrimSuffix(n.Name, "."),
		Tags:        n.Tags,
		CapMap:      resp.CapMap,
		Shared:      !n.Sharer.IsZero(),
		KeyExpired:  n.Expired,
		KeyExpiry:   n.KeyExpiry,
		Jailed:      n.IsJailed,
		PeerAPIOnly: n.UnsignedPeerAPIOnly,
	}
	if resp.UserProfile != nil {
		id.LoginName = resp.UserProfile.LoginName
	}
	for _, p := range n.Addresses {
		a := p.Addr()
		switch {
		case !p.IsValid():
		case a.Is4():
			id.IP4 = a.String()
		case a.Is6():
			id.IP6 = a.String()
		}
	}
	return id, nil
}

// Conn describes how a connection reached the node.
type Conn struct {
	// Whether ConnContext saw the connection
	Known bool
	// Whether the connection came through Tailscale Funnel
	Funnel bool
	// Client address of a Funnel connection
	FunnelClient netip.Addr
}

type connKey struct{}

// ConnContext is meant for http.Server.ConnContext: it records whether a connection came through Funnel, for Classify.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	info := Conn{Known: true}
	// Unwrap TLS and other wrappers
	for c != nil {
		fc, ok := c.(*ipn.FunnelConn)
		if ok {
			info.Funnel = true
			info.FunnelClient = fc.Src.Addr()
			break
		}
		w, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		c = w.NetConn()
	}
	return context.WithValue(ctx, connKey{}, info)
}

// Classify returns how the request's connection reached the node.
// Requests on servers without ConnContext aren't Known.
func Classify(r *http.Request) Conn {
	info, ok := r.Context().Value(connKey{}).(Conn)
	if !ok {
		// Not seen by ConnContext: treated as untrusted
		return Conn{}
	}
	return info
}
