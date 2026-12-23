package tailnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

func TestIdentityFromWhoIs(t *testing.T) {
	_, err := identityFromWhoIs(nil)
	require.Error(t, err)
	_, err = identityFromWhoIs(&apitype.WhoIsResponse{})
	require.Error(t, err)
	expiry := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	caps := tailcfg.PeerCapMap{"github.com/pubisu/tsiam": []tailcfg.RawMessage{`{"audiences":["a"]}`}}
	id, err := identityFromWhoIs(&apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			StableID:  "nSTABLE",
			Name:      "web.example.ts.net.",
			Tags:      []string{"tag:web"},
			KeyExpiry: expiry,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("100.101.102.103/32"),
				netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
				{},
			},
		},
		UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
		CapMap:      caps,
	})
	require.NoError(t, err)
	assert.Equal(t, Identity{
		NodeID:    "nSTABLE",
		Name:      "web.example.ts.net",
		IP4:       "100.101.102.103",
		IP6:       "fd7a:115c:a1e0::1",
		LoginName: "alice@example.com",
		Tags:      []string{"tag:web"},
		CapMap:    caps,
		KeyExpiry: expiry,
	}, id)
	id, err = identityFromWhoIs(&apitype.WhoIsResponse{
		Node: &tailcfg.Node{StableID: "n2", Sharer: 7, Expired: true, IsJailed: true, UnsignedPeerAPIOnly: true},
	})
	require.NoError(t, err)
	assert.True(t, id.Shared)
	assert.True(t, id.KeyExpired)
	assert.True(t, id.Jailed)
	assert.True(t, id.PeerAPIOnly)
}

func TestClassify(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() {
		assert.NoError(t, a.Close())
		assert.NoError(t, b.Close())
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	assert.Equal(t, Conn{}, Classify(req), "requests without ConnContext are unknown")
	req = req.WithContext(ConnContext(t.Context(), a))
	assert.Equal(t, Conn{Known: true}, Classify(req))
	client := netip.MustParseAddrPort("198.51.100.7:51000")
	fc := &ipn.FunnelConn{Conn: a, Src: client}
	for name, c := range map[string]net.Conn{
		"funnel":        fc,
		"funnel in TLS": tls.Server(fc, &tls.Config{MinVersion: tls.VersionTLS12}),
	} {
		t.Run(name, func(t *testing.T) {
			r := req.WithContext(ConnContext(t.Context(), c))
			assert.Equal(t, Conn{Known: true, Funnel: true, FunnelClient: client.Addr()}, Classify(r))
		})
	}
}

func TestTLSConfig(t *testing.T) {
	cfg := TLSConfig(nil)
	assert.Equal(t, []string{"h2", "http/1.1"}, cfg.NextProtos)
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	require.NotEmpty(t, cfg.CurvePreferences)
	assert.Equal(t, tls.X25519MLKEM768, cfg.CurvePreferences[0], "ML-KEM key exchange comes first")
}

// The key exchanges of clients without ML-KEM that NIST approves
func TestTLSHandshakeCurves(t *testing.T) {
	for _, curve := range []tls.CurveID{tls.CurveP256, tls.CurveP384} {
		assert.Equal(t, curve, handshake(t, &tls.Config{CurvePreferences: []tls.CurveID{curve}}).CurveID)
	}
}

func TestTLSHandshakeUsesMLKEM(t *testing.T) {
	assert.Equal(t, tls.X25519MLKEM768, handshake(t, &tls.Config{}).CurveID)
}

// Connects to a server with TLSConfig
func handshake(t *testing.T, client *tls.Config) tls.ConnectionState {
	t.Helper()
	cert := selfSigned(t)
	cfg := TLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil })
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, ln.Close()) })
	serverErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		tc, ok := c.(*tls.Conn)
		if !ok {
			serverErr <- errors.Join(fmt.Errorf("accepted a %T, not a TLS connection", c), c.Close())
			return
		}
		serverErr <- errors.Join(tc.Handshake(), tc.Close())
	}()
	client.InsecureSkipVerify = true // Self-signed test certificate
	client.MinVersion = tls.VersionTLS13
	conn, err := tls.Dial("tcp", ln.Addr().String(), client)
	require.NoError(t, err)
	require.NoError(t, <-serverErr)
	require.NoError(t, conn.Close())
	return conn.ConnectionState()
}

func TestNoLogUpload(t *testing.T) {
	// Restores the variable that Start sets
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "")
	t.Setenv("TS_CONTROL_URL", "http://127.0.0.1:9")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start := func(noUpload bool) {
		_, err := Start(ctx, Options{Hostname: "tsiam", StateDir: t.TempDir(), NoLogUpload: noUpload})
		require.ErrorContains(t, err, "failed to join the tailnet")
	}
	start(false)
	assert.False(t, envknob.NoLogsNoSupport())
	start(true)
	assert.True(t, envknob.NoLogsNoSupport())
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tsiam.example.ts.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
