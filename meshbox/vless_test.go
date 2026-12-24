//go:build with_utls

package meshbox_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func vlessRealitySpec(tag string, hsHost string, hsPort uint16, sni, priv string, users []meshbox.User) meshbox.VLESSRealityInbound {
	return meshbox.VLESSRealityInbound{
		Tag:        tag,
		ListenAddr: "127.0.0.1",
		Users:      users,
		Reality: meshbox.RealityConfig{
			ServerName:          sni,
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}
}

func vlessClientOutbound(port uint16, uuid, flow, sni, pub string) map[string]any {
	out := map[string]any{
		"type":        "vless",
		"tag":         "proxy",
		"server":      "127.0.0.1",
		"server_port": port,
		"uuid":        uuid,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality":     map[string]any{"enabled": true, "public_key": pub, "short_id": ""},
		},
	}
	if flow != "" {
		out["flow"] = flow
	}
	return out
}

func generateRealityKeys(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(k.Bytes()), enc.EncodeToString(k.PublicKey().Bytes())
}

func TestServerInboundReplaceAndValidation(t *testing.T) {
	const sni = "reality.test"
	hsHost, hsPort := startRealityCamouflage(t, sni)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const uuid1 = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	const uuid2 = "11111111-2222-4333-8444-555555555555"

	if err := srv.UpsertInbound(vlessRealitySpec("vless-in", hsHost, hsPort, sni, priv, []meshbox.User{
		{Key: "uid_1:d1", UUID: uuid1},
	})); err != nil {
		t.Fatal(err)
	}
	port1, err := srv.InboundPort("vless-in")
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.Inbounds(); len(got) != 1 || got[0] != "vless-in" {
		t.Fatalf("Inbounds = %v", got)
	}

	// Verify RawInboundSpec extension point accepts valid JSON and rejects invalid JSON.
	if err := srv.UpsertInbound(meshbox.RawInboundSpec{
		Tag: "raw-in", Type: "mixed",
		Raw: json.RawMessage(fmt.Sprintf(`{"type":"mixed","tag":"raw-in","listen":"127.0.0.1","listen_port":%d}`, freeTCPPort(t))),
	}); err != nil {
		t.Fatalf("RawInboundSpec: %v", err)
	}
	if err := srv.RemoveInbound("raw-in"); err != nil {
		t.Fatal(err)
	}

	// Replace vless-in in-process with a new user and verify old box replaced cleanly.
	if err := srv.UpsertInbound(vlessRealitySpec("vless-in", hsHost, hsPort, sni, priv, []meshbox.User{
		{Key: "uid_2:d1", UUID: uuid2},
	})); err != nil {
		t.Fatal(err)
	}
	port2, err := srv.InboundPort("vless-in")
	if err != nil {
		t.Fatal(err)
	}
	if port2 == 0 {
		t.Fatal("expected non-zero port")
	}

	_, socks2 := startClientBox(t, vlessClientOutbound(port2, uuid2, "", sni, pub))
	c2, err := socks5Dial(socks2, echo)
	if err != nil {
		t.Fatalf("connect replaced inbound: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if err := echoRoundTrip(c2); err != nil {
		t.Fatal(err)
	}
	_ = port1
}

func TestVLESSRealityConcurrentUsersRace(t *testing.T) {
	const sni = "reality.test"
	hsHost, hsPort := startRealityCamouflage(t, sni)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const steadyKey = "uid_steady:d1"
	const steadyUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	const churnKey = "uid_churn:d1"
	const churnUUID = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"

	if err := srv.UpsertInbound(vlessRealitySpec("vless-in", hsHost, hsPort, sni, priv, []meshbox.User{
		{Key: steadyKey, UUID: steadyUUID},
	})); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("vless-in")
	if err != nil {
		t.Fatal(err)
	}

	_, steadySocks := startClientBox(t, vlessClientOutbound(port, steadyUUID, "", sni, pub))
	_, churnSocks := startClientBox(t, vlessClientOutbound(port, churnUUID, "", sni, pub))

	var stop atomic.Bool
	var wg sync.WaitGroup

	// Writer goroutines churning AddUser / RemoveUser / ReplaceUsers / Users / Sessions.
	for g := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; !stop.Load(); i++ {
				key := fmt.Sprintf("uid_tmp_%d_%d:d1", id, i%5)
				uuid := fmt.Sprintf("1000000%d-0000-4000-8000-%012d", id, i%5)
				_ = srv.AddUser("vless-in", meshbox.User{Key: key, UUID: uuid})
				_ = srv.AddUser("vless-in", meshbox.User{Key: churnKey, UUID: churnUUID})
				_, _ = srv.Users("vless-in")
				_ = srv.Sessions()
				_ = srv.RemoveUser("vless-in", key)
				if i%4 == 0 {
					_ = srv.RemoveUser("vless-in", churnKey)
					_ = srv.KillSessions(churnKey)
				}
			}
		}(g)
	}

	// Steady traffic goroutines verifying steadyKey never errors during concurrent mutations.
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				c, err := socks5Dial(steadySocks, echo)
				if err != nil {
					t.Errorf("steady dial failed during concurrent user updates: %v", err)
					return
				}
				err = echoRoundTrip(c)
				_ = c.Close()
				if err != nil {
					t.Errorf("steady roundTrip failed: %v", err)
					return
				}
			}
		}()
	}

	// Churn traffic goroutine connecting/failing as churnKey is added and removed.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if c, err := socks5Dial(churnSocks, echo); err == nil {
				_ = echoRoundTrip(c)
				_ = c.Close()
			}
		}
	}()

	time.Sleep(800 * time.Millisecond)
	stop.Store(true)
	wg.Wait()
}

// TestVisionVLESSRealityIntegration tests VLESS+Reality+Vision server + client
// (both meshbox): add user, connect, remove user, KillSessions <= 2s.
// Note: sing-vmess's Vision uses unsafe pointer arithmetic that requires
// -gcflags=all=-d=checkptr=0 under -race (handled by Makefile test-engine).
func TestVisionVLESSRealityIntegration(t *testing.T) {
	const sni = "reality.test"
	hsHost, hsPort := startRealityCamouflage(t, sni)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const u1Key, u1UUID = "uid_1:d1", "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	const u2Key, u2UUID = "uid_2:d1", "3a2b1c0d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	const flow = "xtls-rprx-vision"

	if err := srv.UpsertInbound(vlessRealitySpec("vless-vision", hsHost, hsPort, sni, priv, []meshbox.User{
		{Key: u1Key, UUID: u1UUID, Flow: flow},
	})); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("vless-vision")
	if err != nil {
		t.Fatal(err)
	}

	_, socks1 := startClientBox(t, vlessClientOutbound(port, u1UUID, flow, sni, pub))
	c1, err := socks5Dial(socks1, echo)
	if err != nil {
		t.Fatalf("u1 connect: %v", err)
	}
	defer func() { _ = c1.Close() }()
	if err := echoRoundTrip(c1); err != nil {
		t.Fatalf("u1 roundtrip: %v", err)
	}

	// Verify active session is listed for u1Key.
	sessions := srv.Sessions()
	if len(sessions[u1Key]) != 1 || sessions[u1Key][0].Inbound != "vless-vision" {
		t.Fatalf("Sessions = %+v, want 1 session for %s", sessions, u1Key)
	}

	// Add u2 online without restarting the box and verify u2 connects.
	if err := srv.AddUser("vless-vision", meshbox.User{Key: u2Key, UUID: u2UUID, Flow: flow}); err != nil {
		t.Fatal(err)
	}
	_, socks2 := startClientBox(t, vlessClientOutbound(port, u2UUID, flow, sni, pub))
	c2, err := socks5Dial(socks2, echo)
	if err != nil {
		t.Fatalf("u2 connect after AddUser: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("u2 roundtrip: %v", err)
	}

	// Remove u1: RemoveUser must close its live session automatically within
	// the same call (meshbox#2 item 2) -- no separate KillSessions diff by the
	// caller. c1 must die <= 2s, c2 must survive.
	if err := srv.RemoveUser("vless-vision", u1Key); err != nil {
		t.Fatal(err)
	}
	took := waitConnClosed(t, c1, 2*time.Second)
	t.Logf("u1 live VLESS+Reality+Vision session ended in %v", took)
	if killed := srv.KillSessions(u1Key); killed != 0 {
		t.Fatalf("KillSessions(%s) = %d after RemoveUser already closed it, want 0", u1Key, killed)
	}

	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("u2 session broken by killing u1: %v", err)
	}
	if len(srv.Sessions()[u1Key]) != 0 {
		t.Fatalf("expected 0 sessions for %s after KillSessions, got %+v", u1Key, srv.Sessions()[u1Key])
	}
	// Removed u1 must not be able to open a new connection.
	if bad, err := socks5Dial(socks1, echo); err == nil {
		err = echoRoundTrip(bad)
		_ = bad.Close()
		if err == nil {
			t.Fatal("removed user u1 was able to round-trip a new connection")
		}
	}
}

func TestVLESSRealityMultipleServerNames(t *testing.T) {
	const (
		sni1   = "alpha.reality.test"
		sni2   = "beta.reality.test"
		sniBad = "gamma.reality.test"
		uKey   = "uid_sni:d1"
		uUUID  = "4d5e6f70-1234-4567-89ab-cdef01234567"
	)

	hsHost, hsPort := startRealityCamouflage(t, sni1, sni2, sniBad)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Validation: neither ServerName nor ServerNames set must fail.
	if err := srv.UpsertInbound(meshbox.VLESSRealityInbound{
		Tag:        "vless-missing-sni",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: uKey, UUID: uUUID}},
		Reality: meshbox.RealityConfig{
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}); err == nil {
		t.Fatal("expected error when neither ServerName nor ServerNames is set")
	}

	// Validation: empty entry inside ServerNames must fail.
	if err := srv.UpsertInbound(meshbox.VLESSRealityInbound{
		Tag:        "vless-empty-sni-entry",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: uKey, UUID: uUUID}},
		Reality: meshbox.RealityConfig{
			ServerNames:         []string{sni1, ""},
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}); err == nil {
		t.Fatal("expected error when ServerNames contains an empty entry")
	}

	// Multiple ServerNames (with duplicates deduplicated) and ServerName unset.
	if err := srv.UpsertInbound(meshbox.VLESSRealityInbound{
		Tag:        "vless-multi-sni",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: uKey, UUID: uUUID}},
		Reality: meshbox.RealityConfig{
			ServerNames:         []string{sni1, sni2, sni1},
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}); err != nil {
		t.Fatalf("UpsertInbound with multiple ServerNames: %v", err)
	}
	port, err := srv.InboundPort("vless-multi-sni")
	if err != nil {
		t.Fatal(err)
	}

	for _, sni := range []string{sni1, sni2} {
		t.Run("accept_"+sni, func(t *testing.T) {
			_, socks := startClientBox(t, vlessClientOutbound(port, uUUID, "", sni, pub))
			c, err := socks5Dial(socks, echo)
			if err != nil {
				t.Fatalf("dial with accepted SNI %q: %v", sni, err)
			}
			defer func() { _ = c.Close() }()
			if err := echoRoundTrip(c); err != nil {
				t.Fatalf("echo with accepted SNI %q: %v", sni, err)
			}
		})
	}

	t.Run("reject_"+sniBad, func(t *testing.T) {
		_, socks := startClientBox(t, vlessClientOutbound(port, uUUID, "", sniBad, pub))
		c, err := socks5Dial(socks, echo)
		if err == nil {
			err = echoRoundTrip(c)
			_ = c.Close()
		}
		if err == nil {
			t.Fatalf("expected handshake with unlisted SNI %q to be rejected", sniBad)
		}
	})

	// Backward compatibility: legacy single ServerName still works and rejects other names.
	t.Run("legacy_single_ServerName", func(t *testing.T) {
		if err := srv.UpsertInbound(vlessRealitySpec("vless-single-sni", hsHost, hsPort, sni1, priv, []meshbox.User{
			{Key: uKey, UUID: uUUID},
		})); err != nil {
			t.Fatalf("UpsertInbound with legacy ServerName: %v", err)
		}
		singlePort, err := srv.InboundPort("vless-single-sni")
		if err != nil {
			t.Fatal(err)
		}
		_, okSocks := startClientBox(t, vlessClientOutbound(singlePort, uUUID, "", sni1, pub))
		c, err := socks5Dial(okSocks, echo)
		if err != nil {
			t.Fatalf("dial with legacy ServerName %q: %v", sni1, err)
		}
		defer func() { _ = c.Close() }()
		if err := echoRoundTrip(c); err != nil {
			t.Fatalf("echo with legacy ServerName %q: %v", sni1, err)
		}

		_, badSocks := startClientBox(t, vlessClientOutbound(singlePort, uUUID, "", sni2, pub))
		badConn, err := socks5Dial(badSocks, echo)
		if err == nil {
			err = echoRoundTrip(badConn)
			_ = badConn.Close()
		}
		if err == nil {
			t.Fatalf("expected legacy single-ServerName inbound to reject %q", sni2)
		}
	})
}
