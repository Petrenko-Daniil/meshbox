//go:build with_wireguard && with_awg && with_gvisor

package meshbox_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/netip"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func generateWGKeyPair(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func TestAWGPeerAddRemoveIntegration(t *testing.T) {
	echo := startEchoTCP(t)
	_, echoPort, err := net.SplitHostPort(echo)
	if err != nil {
		t.Fatal(err)
	}
	// Dialing the server's WireGuard address routes through the tunnel and
	// sing-box's wireguard endpoint rewrites it to 127.0.0.1:<echoPort>.
	tunTarget := net.JoinHostPort("10.99.0.1", echoPort)
	srvPriv, srvPub := generateWGKeyPair(t)
	p1Priv, p1Pub := generateWGKeyPair(t)
	p2Priv, p2Pub := generateWGKeyPair(t)

	awgOpts := &meshbox.AWGOptions{
		Jc:   2,
		Jmin: 10,
		Jmax: 20,
		S1:   15,
		S2:   20,
		H1:   "100",
		H2:   "200",
		H3:   "300",
		H4:   "400",
	}

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const p1Key = "uid_1:d1"
	const p2Key = "uid_2:d1"

	if err := srv.UpsertInbound(meshbox.AWGInbound{
		Tag:        "awg-in",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")},
		PrivateKey: srvPriv,
		Peers: []meshbox.AWGPeer{
			{
				UserKey:    p1Key,
				PublicKey:  p1Pub,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
			},
		},
		AWG: awgOpts,
	}); err != nil {
		t.Fatalf("UpsertInbound AWG: %v", err)
	}
	port, err := srv.InboundPort("awg-in")
	if err != nil {
		t.Fatal(err)
	}

	newClientEP := func(priv, addr string) map[string]any {
		return map[string]any{
			"type":        "wireguard",
			"tag":         "wg-cli",
			"system":      false,
			"address":     []string{addr},
			"private_key": priv,
			"jc":          awgOpts.Jc,
			"jmin":        awgOpts.Jmin,
			"jmax":        awgOpts.Jmax,
			"s1":          awgOpts.S1,
			"s2":          awgOpts.S2,
			"h1":          awgOpts.H1,
			"h2":          awgOpts.H2,
			"h3":          awgOpts.H3,
			"h4":          awgOpts.H4,
			"peers": []any{
				map[string]any{
					"address":     "127.0.0.1",
					"port":        port,
					"public_key":  srvPub,
					"allowed_ips": []string{"0.0.0.0/0"},
				},
			},
		}
	}

	_, socks1 := startClientBox(t, nil, newClientEP(p1Priv, "10.99.0.2/24"))
	c1, err := socks5Dial(socks1, tunTarget)
	if err != nil {
		t.Fatalf("peer1 connect over AWG: %v", err)
	}
	defer func() { _ = c1.Close() }()
	if err := echoRoundTrip(c1); err != nil {
		t.Fatalf("peer1 roundtrip over AWG: %v", err)
	}

	sessions := srv.Sessions()
	if len(sessions[p1Key]) != 1 || sessions[p1Key][0].Inbound != "awg-in" {
		t.Fatalf("Sessions = %+v, want 1 session for %s", sessions, p1Key)
	}

	// Add peer2 online without restarting the server.
	if err := srv.AddAWGPeer("awg-in", meshbox.AWGPeer{
		UserKey:    p2Key,
		PublicKey:  p2Pub,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
	}); err != nil {
		t.Fatalf("AddAWGPeer: %v", err)
	}
	_, socks2 := startClientBox(t, nil, newClientEP(p2Priv, "10.99.0.3/24"))
	c2, err := socks5Dial(socks2, tunTarget)
	if err != nil {
		t.Fatalf("peer2 connect over AWG after AddAWGPeer: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("peer2 roundtrip over AWG: %v", err)
	}

	// Kill peer1's live session (<= 2s), then remove peer1 online; peer2 survives.
	if killed := srv.KillSessions(p1Key); killed == 0 {
		t.Fatalf("KillSessions(%s) = %d, want >= 1", p1Key, killed)
	}
	took := waitConnClosed(t, c1, 2*time.Second)
	t.Logf("peer1 live AWG session ended in %v", took)
	// Reconnect so that removal itself has a live session to retire.
	again, err := socks5Dial(socks1, tunTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if err := echoRoundTrip(again); err != nil {
		t.Fatal(err)
	}
	if err := srv.RemoveAWGPeer("awg-in", p1Pub); err != nil {
		t.Fatalf("RemoveAWGPeer: %v", err)
	}
	if len(srv.Sessions()[p1Key]) != 0 {
		t.Fatalf("Sessions[%s] non-empty after removal: %+v", p1Key, srv.Sessions()[p1Key])
	}
	// Removed peer1 must no longer be able to establish/round-trip traffic.
	if blocked, bErr := socks5Dial(socks1, tunTarget); bErr == nil {
		if rErr := echoRoundTrip(blocked); rErr == nil {
			_ = blocked.Close()
			t.Fatal("removed peer1 still completed roundtrip over AWG")
		}
		_ = blocked.Close()
	}

	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("peer2 broken after removing peer1: %v", err)
	}

	// ReplaceAWGPeers leaving only peer2.
	if err := srv.ReplaceAWGPeers("awg-in", []meshbox.AWGPeer{
		{
			UserKey:    p2Key,
			PublicKey:  p2Pub,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
		},
	}); err != nil {
		t.Fatalf("ReplaceAWGPeers: %v", err)
	}
	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("peer2 broken after ReplaceAWGPeers: %v", err)
	}

	if err := srv.ReplaceAWGPeers("awg-in", nil); err != nil {
		t.Fatal(err)
	}
	if len(srv.Sessions()[p2Key]) != 0 {
		t.Fatal("replacement left removed peer active")
	}
}
