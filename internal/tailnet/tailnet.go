// Package tailnet runs tsiam's Tailscale node and identifies the nodes that call it.
package tailnet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	_ "tailscale.com/feature/identityfederation" // Lets the node join with workload identity federation
	"tailscale.com/tsnet"
)

// Port the node serves HTTPS on.
const Port = 443

// Options configures Start.
type Options struct {
	Hostname  string
	AuthKey   string
	ClientID  string
	IDToken   string
	Audience  string
	StateDir  string
	Ephemeral bool
	Tags      []string
	// Don't upload the node's logs to Tailscale. Tailnets that require network flow logs refuse such nodes.
	NoLogUpload bool
	// Destination for the node's logs; slog.Default() if nil
	Logger *slog.Logger
	// If true, also logs tsnet's internal messages, at the debug level
	Verbose bool
}

// Node is a running Tailscale node.
type Node struct {
	srv   *tsnet.Server
	lc    *local.Client
	name  string
	addrs []netip.Addr
}

// Start joins the tailnet and waits until the node is up.
func Start(ctx context.Context, opts Options) (*Node, error) {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	log = log.With(slog.String("component", "tsnet"))
	if opts.NoLogUpload {
		envknob.SetNoLogsNoSupport()
	}
	srv := &tsnet.Server{
		Hostname:      opts.Hostname,
		AuthKey:       opts.AuthKey,
		ClientID:      opts.ClientID,
		IDToken:       opts.IDToken,
		Audience:      opts.Audience,
		Dir:           opts.StateDir,
		Ephemeral:     opts.Ephemeral,
		AdvertiseTags: opts.Tags,
		UserLogf:      func(format string, args ...any) { log.Info(fmt.Sprintf(format, args...)) },
		Logf:          func(string, ...any) {},
	}
	if opts.Verbose {
		srv.Logf = func(format string, args ...any) { log.Debug(fmt.Sprintf(format, args...)) }
	}
	// Stops the node after a failed start, keeping both errors
	fail := func(err error) (*Node, error) {
		closeErr := srv.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to stop the Tailscale node: %w", closeErr))
		}
		return nil, err
	}
	err := srv.Start()
	if err != nil {
		return fail(fmt.Errorf("failed to start Tailscale node: %w", err))
	}
	st, err := srv.Up(ctx)
	if err != nil {
		return fail(fmt.Errorf("failed to join the tailnet: %w", err))
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return fail(fmt.Errorf("failed to get Tailscale local client: %w", err))
	}
	if st.Self == nil || st.Self.DNSName == "" {
		return fail(errors.New("tailnet didn't assign a MagicDNS name: enable MagicDNS in the tailnet"))
	}
	if st.CurrentTailnet == nil || !st.CurrentTailnet.MagicDNSEnabled || len(st.CertDomains) == 0 {
		return fail(errors.New("tailnet must have MagicDNS and HTTPS certificates enabled: see https://tailscale.com/kb/1153/enabling-https"))
	}
	return &Node{
		srv:   srv,
		lc:    lc,
		name:  strings.TrimSuffix(st.Self.DNSName, "."),
		addrs: st.TailscaleIPs,
	}, nil
}

// Name returns the node's MagicDNS name.
func (n *Node) Name() string { return n.name }

// Addrs returns the node's tailnet addresses.
func (n *Node) Addrs() []netip.Addr { return n.addrs }

// Listen returns a TLS listener on the HTTPS port, with a certificate for the node's MagicDNS name.
// With funnel, the listener also accepts connections from the internet through Tailscale Funnel.
func (n *Node) Listen(funnel bool) (net.Listener, error) {
	cfg := TLSConfig(n.lc.GetCertificate)
	addr := fmt.Sprintf(":%d", Port)
	if funnel {
		ln, err := n.srv.ListenFunnel("tcp", addr, tsnet.FunnelTLSConfig(cfg))
		if err != nil {
			return nil, fmt.Errorf("failed to listen with Funnel: %w", err)
		}
		return ln, nil
	}
	ln, err := n.srv.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen: %w", err)
	}
	return tls.NewListener(ln, cfg), nil
}

// TLSConfig returns the server TLS configuration.
// It prefers hybrid ML-KEM key exchange, and offers X25519, P-256, and P-384 to clients without it. In FIPS 140-3 mode, crypto/tls leaves out X25519.
func TLSConfig(getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		GetCertificate: getCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
		MinVersion:     tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
}

// WhoIs identifies the node at remoteAddr, an "ip:port" in the tailnet.
func (n *Node) WhoIs(ctx context.Context, remoteAddr string) (Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := n.lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return Identity{}, fmt.Errorf("whois failed: %w", err)
	}
	return identityFromWhoIs(resp)
}

// Close leaves the tailnet.
func (n *Node) Close() error {
	return n.srv.Close()
}
