package meshbox_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func TestApplyRoutingRejectsRemovingReferencedOrDefaultOutbound(t *testing.T) {
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)

	// bob goes through the default "direct" outbound.
	bob := dialLive(t, proxy, "bob", "b", echo)

	// 1. Removing the default outbound must fail without killing live sessions.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Remove: []string{"direct"},
	}); err == nil {
		t.Fatal("ApplyRouting allowed removing default outbound")
	}
	if err := echoRoundTrip(bob); err != nil {
		t.Fatalf("bob session killed by rejected default-outbound removal: %v", err)
	}

	// Install out-1 and route alice through it.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "out-1"})},
		Rules:     routeAliceVia(t, "out-1"),
	}); err != nil {
		t.Fatalf("add out-1: %v", err)
	}
	alice := dialLive(t, proxy, "alice", "a", echo)

	// 2. Removing out-1 while kept rules (Rules == nil) still reference it
	// must fail and keep out-1 and alice's session alive.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Remove: []string{"out-1"},
	}); err == nil {
		t.Fatal("ApplyRouting allowed removing out-1 still referenced by kept rules")
	}
	if _, ok := srv.Box().Outbound().Outbound("out-1"); !ok {
		t.Fatal("out-1 removed despite kept rule referencing it")
	}
	if err := echoRoundTrip(alice); err != nil {
		t.Fatalf("alice session killed by rejected removal (kept rule): %v", err)
	}

	// 3. Removing out-1 while new rules still reference it must fail and keep
	// out-1 and alice's session alive.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules:  routeAliceVia(t, "out-1"),
		Remove: []string{"out-1"},
	}); err == nil {
		t.Fatal("ApplyRouting allowed removing out-1 still referenced by new rules")
	}
	if _, ok := srv.Box().Outbound().Outbound("out-1"); !ok {
		t.Fatal("out-1 removed despite new rule referencing it")
	}
	if err := echoRoundTrip(alice); err != nil {
		t.Fatalf("alice session killed by rejected removal (new rule): %v", err)
	}

	// 4. Removing a dependency of a kept outbound (detour target) must fail
	// without swapping rules or killing live sessions.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{
			rawOutbound(t, map[string]any{
				"type":        "socks",
				"tag":         "chained",
				"server":      "127.0.0.1",
				"server_port": 1,
				"detour":      "out-1",
			}),
		},
	}); err != nil {
		t.Fatalf("add chained: %v", err)
	}
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules:  routeAliceVia(t, "direct"),
		Remove: []string{"out-1"},
	}); err == nil {
		t.Fatal("ApplyRouting allowed removing out-1 still used by chained")
	}
	if _, ok := srv.Box().Outbound().Outbound("out-1"); !ok {
		t.Fatal("out-1 removed despite chained depending on it")
	}
	if err := echoRoundTrip(alice); err != nil {
		t.Fatalf("alice session killed by rejected dependency removal: %v", err)
	}
	// New connection for alice must still route (rules must not have swapped).
	aliceCheck := dialLive(t, proxy, "alice", "a", echo)
	_ = aliceCheck.Close()

	// Removing chained and out-1 together while moving alice to direct works.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules:  routeAliceVia(t, "direct"),
		Remove: []string{"chained", "out-1"},
	}); err != nil {
		t.Fatalf("remove chained and out-1: %v", err)
	}
	waitConnClosed(t, alice, 2*time.Second)
	if err := echoRoundTrip(bob); err != nil {
		t.Fatalf("bob broken after valid removal: %v", err)
	}
}

func TestRemoveInboundClosesExistingSessions(t *testing.T) {
	echo := startEchoTCP(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	p1 := freeTCPPort(t)
	p2 := freeTCPPort(t)
	for p2 == p1 {
		p2 = freeTCPPort(t)
	}
	addSocks := func(tag string, port uint16) {
		raw, err := json.Marshal(map[string]any{
			"type": "socks", "tag": tag, "listen": "127.0.0.1", "listen_port": port,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.UpsertInbound(meshbox.RawInboundSpec{Tag: tag, Type: "socks", Raw: raw}); err != nil {
			t.Fatalf("UpsertInbound(%s): %v", tag, err)
		}
	}
	addSocks("in-1", p1)
	addSocks("in-2", p2)

	c1, err := socks5Dial(fmt.Sprintf("127.0.0.1:%d", p1), echo)
	if err != nil {
		t.Fatalf("dial in-1: %v", err)
	}
	t.Cleanup(func() { _ = c1.Close() })
	if err := echoRoundTrip(c1); err != nil {
		t.Fatalf("echo in-1: %v", err)
	}

	c2, err := socks5Dial(fmt.Sprintf("127.0.0.1:%d", p2), echo)
	if err != nil {
		t.Fatalf("dial in-2: %v", err)
	}
	t.Cleanup(func() { _ = c2.Close() })
	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("echo in-2: %v", err)
	}

	if err := srv.RemoveInbound("in-1"); err != nil {
		t.Fatalf("RemoveInbound(in-1): %v", err)
	}
	waitConnClosed(t, c1, 2*time.Second)

	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("in-2 session broken after removing in-1: %v", err)
	}
}

func TestServerStartUpsertCloseConcurrency(t *testing.T) {
	for range 10 {
		srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
		if err != nil {
			t.Fatal(err)
		}
		port := freeTCPPort(t)
		raw, err := json.Marshal(map[string]any{
			"type": "socks", "tag": "concurrent-in", "listen": "127.0.0.1", "listen_port": port,
		})
		if err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = srv.Start()
		}()
		go func() {
			defer wg.Done()
			_ = srv.Start()
		}()
		go func() {
			defer wg.Done()
			_ = srv.UpsertInbound(meshbox.RawInboundSpec{Tag: "concurrent-in", Type: "socks", Raw: raw})
		}()
		wg.Wait()

		// If the inbound was upserted before Close, it must be listening now.
		if ins := srv.Inbounds(); len(ins) == 1 {
			echo := startEchoTCP(t)
			c, err := socks5Dial(fmt.Sprintf("127.0.0.1:%d", port), echo)
			if err != nil {
				t.Fatalf("concurrently upserted inbound is not listening: %v", err)
			}
			_ = c.Close()
		}
		_ = srv.Close()
	}
}

func TestAWGPeerJSONSplitsEndpointPort(t *testing.T) {
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if !meshbox.CompiledFeatures().AWG {
		t.Skip("AWG not compiled")
	}
	srvKey, _ := generateWGKeyPair(t)
	_, peerPub := generateWGKeyPair(t)
	err = srv.UpsertInbound(meshbox.AWGInbound{
		Tag:        "awg-ep",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.1.1/24")},
		PrivateKey: srvKey,
		Peers: []meshbox.AWGPeer{
			{
				UserKey:    "uid_1:d1",
				PublicKey:  peerPub,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.1.2/32")},
				Endpoint:   "198.51.100.1:51820",
			},
		},
	})
	if err != nil {
		t.Fatalf("UpsertInbound AWG with host:port endpoint failed: %v", err)
	}
}
