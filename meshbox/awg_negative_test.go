//go:build with_wireguard && with_awg && with_gvisor

package meshbox_test

// Negative and validation tests for AmneziaWG/WireGuard server endpoints.

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func TestAWGNegativeAndValidation(t *testing.T) {
	srvPriv, srvPub := generateWGKeyPair(t)
	cliPriv, cliPub := generateWGKeyPair(t)
	_, wrongPub := generateWGKeyPair(t)
	_, psk1 := generateWGKeyPair(t)
	_, psk2 := generateWGKeyPair(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	t.Run("spec-validation", func(t *testing.T) {
		if err := srv.UpsertInbound(meshbox.AWGInbound{
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.98.0.1/24")},
			PrivateKey: srvPriv,
		}); err == nil {
			t.Fatal("expected error for missing tag")
		}
		if err := srv.UpsertInbound(meshbox.AWGInbound{
			Tag:       "awg-no-key",
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.98.0.1/24")},
		}); err == nil {
			t.Fatal("expected error for missing private key")
		}
		if err := srv.UpsertInbound(meshbox.AWGInbound{
			Tag:        "awg-no-addr",
			PrivateKey: srvPriv,
		}); err == nil {
			t.Fatal("expected error for empty addresses")
		}
		if err := srv.UpsertInbound(meshbox.AWGInbound{
			Tag:        "awg-peer-no-pub",
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.98.0.1/24")},
			PrivateKey: srvPriv,
			Peers: []meshbox.AWGPeer{
				{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.98.0.2/32")}},
			},
		}); err == nil {
			t.Fatal("expected error for peer missing public key")
		}
		if err := srv.UpsertInbound(meshbox.AWGInbound{
			Tag:        "awg-peer-no-ips",
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.98.0.1/24")},
			PrivateKey: srvPriv,
			Peers:      []meshbox.AWGPeer{{PublicKey: cliPub}},
		}); err == nil {
			t.Fatal("expected error for peer missing AllowedIPs")
		}
	})

	t.Run("parameter-and-key-mismatches-rejected", func(t *testing.T) {
		echo := startEchoTCP(t)
		_, echoPort, err := net.SplitHostPort(echo)
		if err != nil {
			t.Fatal(err)
		}
		tunTarget := net.JoinHostPort("10.98.0.1", echoPort)

		awgOpts := &meshbox.AWGOptions{
			Jc: 2, Jmin: 10, Jmax: 20, S1: 15, S2: 20,
			H1: "101", H2: "202", H3: "303", H4: "404",
		}
		if err := srv.UpsertInbound(meshbox.AWGInbound{
			Tag:        "awg-neg",
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.98.0.1/24")},
			PrivateKey: srvPriv,
			Peers: []meshbox.AWGPeer{{
				UserKey:      "uid_1:d1",
				PublicKey:    cliPub,
				PreSharedKey: psk1,
				AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("10.98.0.2/32")},
			}},
			AWG: awgOpts,
		}); err != nil {
			t.Fatal(err)
		}
		port, err := srv.InboundPort("awg-neg")
		if err != nil {
			t.Fatal(err)
		}

		makeEP := func(peerPub, psk string, s1 uint32, h1 string) map[string]any {
			return map[string]any{
				"type":        "wireguard",
				"tag":         "wg-cli",
				"system":      false,
				"address":     []string{"10.98.0.2/24"},
				"private_key": cliPriv,
				"jc":          awgOpts.Jc,
				"jmin":        awgOpts.Jmin,
				"jmax":        awgOpts.Jmax,
				"s1":          s1,
				"s2":          awgOpts.S2,
				"h1":          h1,
				"h2":          awgOpts.H2,
				"h3":          awgOpts.H3,
				"h4":          awgOpts.H4,
				"peers": []any{map[string]any{
					"address":        "127.0.0.1",
					"port":           port,
					"public_key":     peerPub,
					"pre_shared_key": psk,
					"allowed_ips":    []string{"0.0.0.0/0"},
				}},
			}
		}

		// Control: matching parameters and PSK succeed.
		_, okSocks := startClientBox(t, nil, makeEP(srvPub, psk1, awgOpts.S1, awgOpts.H1))
		c, err := socks5Dial(okSocks, tunTarget)
		if err != nil {
			t.Fatalf("matching AWG dial: %v", err)
		}
		if err := echoRoundTrip(c); err != nil {
			_ = c.Close()
			t.Fatalf("matching AWG echo: %v", err)
		}
		_ = c.Close()

		for _, tc := range []struct {
			name string
			ep   map[string]any
		}{
			{name: "wrong-server-pubkey", ep: makeEP(wrongPub, psk1, awgOpts.S1, awgOpts.H1)},
			{name: "wrong-psk", ep: makeEP(srvPub, psk2, awgOpts.S1, awgOpts.H1)},
			{name: "wrong-s1", ep: makeEP(srvPub, psk1, awgOpts.S1+5, awgOpts.H1)},
			{name: "wrong-h1", ep: makeEP(srvPub, psk1, awgOpts.S1, "999")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, socks := startClientBox(t, nil, tc.ep)
				if bad, err := socks5Dial(socks, tunTarget); err == nil {
					_ = bad.SetDeadline(time.Now().Add(2 * time.Second))
					err = echoRoundTrip(bad)
					_ = bad.Close()
					if err == nil {
						t.Fatalf("expected AWG mismatch %s to fail", tc.name)
					}
				}
			})
		}
	})
}
