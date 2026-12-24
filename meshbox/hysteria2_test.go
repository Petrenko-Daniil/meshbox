//go:build with_quic

package meshbox_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"meshvpn.local/engine/meshbox"
)

func hysteria2ClientOutbound(port uint16, password, sni string) map[string]any {
	return map[string]any{
		"type":        "hysteria2",
		"tag":         "proxy",
		"server":      "127.0.0.1",
		"server_port": port,
		"password":    password,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    true,
		},
	}
}

func TestHysteria2IntegrationAndKillQUICSession(t *testing.T) {
	const sni = "hy2.test"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const u1Key, u1Pass = "uid_1:d1", "secret-pass-1"
	const u2Key, u2Pass = "uid_2:d1", "secret-pass-2"

	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-in",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: u1Key, Password: u1Pass}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("hy2-in")
	if err != nil {
		t.Fatal(err)
	}

	_, socks1 := startClientBox(t, hysteria2ClientOutbound(port, u1Pass, sni))
	c1, err := socks5Dial(socks1, echo)
	if err != nil {
		t.Fatalf("u1 hy2 connect: %v", err)
	}
	defer func() { _ = c1.Close() }()
	if err := echoRoundTrip(c1); err != nil {
		t.Fatalf("u1 hy2 roundtrip: %v", err)
	}

	sessions := srv.Sessions()
	if len(sessions[u1Key]) != 1 || sessions[u1Key][0].Inbound != "hy2-in" {
		t.Fatalf("Sessions = %+v, want 1 session for %s", sessions, u1Key)
	}

	// Add u2 online without restarting box.
	if err := srv.AddUser("hy2-in", meshbox.User{Key: u2Key, Password: u2Pass}); err != nil {
		t.Fatal(err)
	}
	_, socks2 := startClientBox(t, hysteria2ClientOutbound(port, u2Pass, sni))
	c2, err := socks5Dial(socks2, echo)
	if err != nil {
		t.Fatalf("u2 hy2 connect: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("u2 hy2 roundtrip: %v", err)
	}

	// Remove u1: RemoveUser must close its live sessions automatically
	// (including the underlying QUIC conn), within the same call, with no
	// separate KillSessions diff by the caller (meshbox#2 item 2).
	if err := srv.RemoveUser("hy2-in", u1Key); err != nil {
		t.Fatal(err)
	}
	took := waitConnClosed(t, c1, 2*time.Second)
	t.Logf("u1 live Hysteria2 stream ended in %v", took)
	if killed := srv.KillSessions(u1Key); killed != 0 {
		t.Fatalf("KillSessions(%s) = %d after RemoveUser already closed it, want 0", u1Key, killed)
	}

	// Opening a new stream on the same Hysteria2 client must ALSO fail because
	// the authenticated QUIC session was closed and u1 is removed.
	if bad, err := socks5Dial(socks1, echo); err == nil {
		err = echoRoundTrip(bad)
		_ = bad.Close()
		if err == nil {
			t.Fatal("removed user u1 reused existing QUIC session for a new stream")
		}
	}

	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("u2 hy2 session broken by killing u1: %v", err)
	}
}

func TestHysteria2UDPSessionKill(t *testing.T) {
	const sni = "hy2udp.test"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	udpEcho := startEchoUDP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const u1Key, u1Pass = "uid_udp:d1", "udp-secret-1"
	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-udp",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: u1Key, Password: u1Pass}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("hy2-udp")
	if err != nil {
		t.Fatal(err)
	}

	cli, _ := startClientBox(t, hysteria2ClientOutbound(port, u1Pass, sni))
	out, ok := cli.Outbound().Outbound("proxy")
	if !ok {
		t.Fatal("missing proxy outbound")
	}
	dst := M.ParseSocksaddr(udpEcho)
	pc, err := out.ListenPacket(context.Background(), dst)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	if _, err := pc.WriteTo([]byte("udp-ping"), dst.UDPAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp-ping" {
		t.Fatalf("UDP echo = %q, err=%v", buf[:n], err)
	}
	_ = pc.SetReadDeadline(time.Time{})

	if len(srv.Sessions()[u1Key]) != 1 {
		t.Fatalf("expected 1 UDP session for %s, got %+v", u1Key, srv.Sessions()[u1Key])
	}
	// RemoveUser must close the live UDP session automatically, with no
	// separate KillSessions diff by the caller (meshbox#2 item 2).
	if err := srv.RemoveUser("hy2-udp", u1Key); err != nil {
		t.Fatal(err)
	}
	if killed := srv.KillSessions(u1Key); killed != 0 {
		t.Fatalf("KillSessions(%s) = %d after RemoveUser already closed it, want 0", u1Key, killed)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("expected UDP packet conn read to fail after KillSessions")
	} else {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("UDP session stayed open > 2s after KillSessions: %v", err)
		}
	}
}

func TestHysteria2ConcurrentUsersRace(t *testing.T) {
	const sni = "hy2.test"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const steadyKey, steadyPass = "uid_steady:d1", "steady-pass"
	const churnKey, churnPass = "uid_churn:d1", "churn-pass"

	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-race",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: steadyKey, Password: steadyPass}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("hy2-race")
	if err != nil {
		t.Fatal(err)
	}

	_, steadySocks := startClientBox(t, hysteria2ClientOutbound(port, steadyPass, sni))

	var stop atomic.Bool
	var wg sync.WaitGroup

	for g := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; !stop.Load(); i++ {
				key := fmt.Sprintf("uid_tmp_%d_%d:d1", id, i%4)
				_ = srv.AddUser("hy2-race", meshbox.User{Key: key, Password: "pw-" + key})
				_ = srv.AddUser("hy2-race", meshbox.User{Key: churnKey, Password: churnPass})
				_ = srv.Sessions()
				_ = srv.RemoveUser("hy2-race", key)
				if i%3 == 0 {
					_ = srv.RemoveUser("hy2-race", churnKey)
					_ = srv.KillSessions(churnKey)
				}
			}
		}(g)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			c, err := socks5Dial(steadySocks, echo)
			if err != nil {
				t.Errorf("steady hy2 dial failed: %v", err)
				return
			}
			err = echoRoundTrip(c)
			_ = c.Close()
			if err != nil {
				t.Errorf("steady hy2 roundtrip failed: %v", err)
				return
			}
		}
	}()

	// Repeatedly connect fresh Hysteria2 clients while AddUser/RemoveUser runs.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_, s := startClientBox(t, hysteria2ClientOutbound(port, churnPass, sni))
			if c, err := socks5Dial(s, echo); err == nil {
				_ = echoRoundTrip(c)
				_ = c.Close()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	time.Sleep(800 * time.Millisecond)
	stop.Store(true)
	wg.Wait()
}

// TestHysteria2MultiCredentialSlot covers meshbox issue #2 item 1: a single
// user slot (one Key, such as "uid_N:d") carrying two live credentials at
// once, as meshd needs during a credential rotation grace window. It checks:
//   - adding a second credential to an existing slot does not disrupt the
//     first credential's live session;
//   - sessions/stats stay keyed per credential, not collapsed across the slot;
//   - removing one credential keeps the other credential's session alive and
//     able to open new connections, while the removed credential cannot;
//   - the legacy single-credential path (no Credentials set) is unaffected.
func TestHysteria2MultiCredentialSlot(t *testing.T) {
	const sni = "hy2multi.test"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const slotKey = "uid_1:d"
	const passA = "secret-cred-a"
	const passB = "secret-cred-b"
	const credBID = "credhashB"
	slotBName := slotKey + "#" + credBID

	// Start with the legacy single-credential slot (no Credentials set): the
	// old path meshd callers that never touch this feature still get.
	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-multi",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: slotKey, Password: passA}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("hy2-multi")
	if err != nil {
		t.Fatal(err)
	}

	_, socksA := startClientBox(t, hysteria2ClientOutbound(port, passA, sni))
	cA, err := socks5Dial(socksA, echo)
	if err != nil {
		t.Fatalf("credA connect: %v", err)
	}
	defer func() { _ = cA.Close() }()
	if err := echoRoundTrip(cA); err != nil {
		t.Fatalf("credA roundtrip: %v", err)
	}
	if got := srv.Sessions()[slotKey]; len(got) != 1 {
		t.Fatalf("Sessions()[%s] = %+v, want 1 (legacy single-credential path)", slotKey, got)
	}

	// Add a second, independently keyed credential to the same slot, as a
	// rotation grace window would. The first credential's live session must
	// survive untouched.
	if err := srv.AddCredential("hy2-multi", slotKey, meshbox.Credential{ID: credBID, Password: passB}); err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if err := echoRoundTrip(cA); err != nil {
		t.Fatalf("credA session disrupted by AddCredential: %v", err)
	}

	users, err := srv.Users("hy2-multi")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Key != slotKey || len(users[0].Credentials) != 2 {
		t.Fatalf("Users() = %+v, want one slot %q with 2 credentials", users, slotKey)
	}

	// New connections using the second credential must authenticate, and get
	// their own session keyed by "Key#ID", separate from the first.
	_, socksB := startClientBox(t, hysteria2ClientOutbound(port, passB, sni))
	cB, err := socks5Dial(socksB, echo)
	if err != nil {
		t.Fatalf("credB connect: %v", err)
	}
	defer func() { _ = cB.Close() }()
	if err := echoRoundTrip(cB); err != nil {
		t.Fatalf("credB roundtrip: %v", err)
	}

	sessions := srv.Sessions()
	if len(sessions[slotKey]) != 1 {
		t.Fatalf("Sessions()[%s] = %+v, want 1 (credA session kept separate)", slotKey, sessions[slotKey])
	}
	if len(sessions[slotBName]) != 1 {
		t.Fatalf("Sessions()[%s] = %+v, want 1 (credB session tracked under its own key)", slotBName, sessions[slotBName])
	}

	// Remove credential A only; credential B (and its session) must keep
	// working, and credA must stop being able to authenticate new connections.
	// RemoveCredential must close credA's live session automatically, within
	// the same call, with no separate KillSessions diff (meshbox#2 item 2).
	if err := srv.RemoveCredential("hy2-multi", slotKey, ""); err != nil {
		t.Fatalf("RemoveCredential: %v", err)
	}
	waitConnClosed(t, cA, 2*time.Second)
	if killed := srv.KillSessions(slotKey); killed != 0 {
		t.Fatalf("KillSessions(%s) = %d after RemoveCredential already closed it, want 0", slotKey, killed)
	}

	if _, err := socks5Dial(socksA, echo); err == nil {
		t.Fatal("removed credential A was able to open a new connection")
	}

	if err := echoRoundTrip(cB); err != nil {
		t.Fatalf("credB session broken by removing credA: %v", err)
	}
	if got := srv.Sessions()[slotBName]; len(got) != 1 {
		t.Fatalf("Sessions()[%s] = %+v, want credB session still tracked after RemoveCredential", slotBName, got)
	}

	users, err = srv.Users("hy2-multi")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || len(users[0].Credentials) != 1 || users[0].Credentials[0].ID != credBID {
		t.Fatalf("Users() after RemoveCredential = %+v, want only credB left", users)
	}

	// Removing the last remaining credential of a slot must fail; RemoveUser
	// is the way to delete the whole slot.
	if err := srv.RemoveCredential("hy2-multi", slotKey, credBID); err == nil {
		t.Fatal("RemoveCredential of the last credential should have failed")
	}

	// RemoveUser still removes the whole slot regardless of credential count,
	// and must close credB's live session automatically too.
	if err := srv.RemoveUser("hy2-multi", slotKey); err != nil {
		t.Fatalf("RemoveUser: %v", err)
	}
	waitConnClosed(t, cB, 2*time.Second)
	if killed := srv.KillSessions(slotBName); killed != 0 {
		t.Fatalf("KillSessions(%s) = %d after RemoveUser already closed it, want 0", slotBName, killed)
	}
}
