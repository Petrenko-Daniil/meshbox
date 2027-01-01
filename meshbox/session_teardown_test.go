//go:build with_quic

package meshbox_test

import (
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

// teardownLimit bounds how quickly RemoveCredential/ReplaceUsers must close a
// live session in tests: well under the <= 2s production target from
// meshbox#2 item 2, so a regression (teardown left to happen on its own, or
// not at all) is caught fast instead of by a flaky near-2s timeout.
const teardownLimit = 500 * time.Millisecond

// TestRemoveCredentialClosesOnlyItsOwnSession covers meshbox#2 item 2:
// removing one credential from a multi-credential slot must close that
// credential's own live session automatically, within the RemoveCredential
// call itself -- no separate KillSessions diff by the caller -- while the
// slot's other live credential keeps working untouched.
func TestRemoveCredentialClosesOnlyItsOwnSession(t *testing.T) {
	const sni = "teardown-cred.test"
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

	const slotKey = "uid_cred:d"
	const passA, passB = "teardown-secret-a", "teardown-secret-b"
	const credBID = "credhash-b"
	slotBName := slotKey + "#" + credBID

	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-teardown-cred",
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
	port, err := srv.InboundPort("hy2-teardown-cred")
	if err != nil {
		t.Fatal(err)
	}

	if err := srv.AddCredential("hy2-teardown-cred", slotKey, meshbox.Credential{ID: credBID, Password: passB}); err != nil {
		t.Fatalf("AddCredential: %v", err)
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

	_, socksB := startClientBox(t, hysteria2ClientOutbound(port, passB, sni))
	cB, err := socks5Dial(socksB, echo)
	if err != nil {
		t.Fatalf("credB connect: %v", err)
	}
	defer func() { _ = cB.Close() }()
	if err := echoRoundTrip(cB); err != nil {
		t.Fatalf("credB roundtrip: %v", err)
	}

	if len(srv.Sessions()[slotKey]) != 1 || len(srv.Sessions()[slotBName]) != 1 {
		t.Fatalf("Sessions() = %+v, want 1 session each for %s and %s", srv.Sessions(), slotKey, slotBName)
	}

	// Remove credential A only: its live session must close quickly and
	// automatically, while credential B's session is left untouched.
	if err := srv.RemoveCredential("hy2-teardown-cred", slotKey, ""); err != nil {
		t.Fatalf("RemoveCredential: %v", err)
	}
	waitConnClosed(t, cA, teardownLimit)

	if err := echoRoundTrip(cB); err != nil {
		t.Fatalf("credB session disrupted by RemoveCredential of credA: %v", err)
	}
	if got := srv.Sessions()[slotBName]; len(got) != 1 {
		t.Fatalf("Sessions()[%s] = %+v, want credB session still tracked after RemoveCredential", slotBName, got)
	}
	if got := srv.Sessions()[slotKey]; len(got) != 0 {
		t.Fatalf("Sessions()[%s] = %+v, want 0 after RemoveCredential closed it", slotKey, got)
	}
	// Reusing the ID with a new secret must also retire the old QUIC connection.
	users, err := srv.Users("hy2-teardown-cred")
	if err != nil {
		t.Fatal(err)
	}
	next := &users[0].Credentials[0]
	next.Password = "replacement-password"
	if err := srv.AddCredential("hy2-teardown-cred", slotKey, *next); err != nil {
		t.Fatal(err)
	}
	waitConnClosed(t, cB, teardownLimit)
	if got := srv.KillSessions(slotBName); got != 0 {
		t.Fatalf("rotation left %d live sessions", got)
	}
}

// TestReplaceUsersClosesRemovedUserSession covers the ReplaceUsers side of
// meshbox#2 item 2: dropping a whole user from the list must close its live
// session automatically, within the ReplaceUsers call itself, while another
// user kept in the new list is unaffected.
func TestReplaceUsersClosesRemovedUserSession(t *testing.T) {
	const sni = "teardown-replace.test"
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

	const u1Key, u1Pass = "uid_replace1:d", "teardown-replace-1"
	const u2Key, u2Pass = "uid_replace2:d", "teardown-replace-2"

	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-teardown-replace",
		ListenAddr: "127.0.0.1",
		Users: []meshbox.User{
			{Key: u1Key, Password: u1Pass},
			{Key: u2Key, Password: u2Pass},
		},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("hy2-teardown-replace")
	if err != nil {
		t.Fatal(err)
	}

	_, socks1 := startClientBox(t, hysteria2ClientOutbound(port, u1Pass, sni))
	c1, err := socks5Dial(socks1, echo)
	if err != nil {
		t.Fatalf("u1 connect: %v", err)
	}
	defer func() { _ = c1.Close() }()
	if err := echoRoundTrip(c1); err != nil {
		t.Fatalf("u1 roundtrip: %v", err)
	}

	_, socks2 := startClientBox(t, hysteria2ClientOutbound(port, u2Pass, sni))
	c2, err := socks5Dial(socks2, echo)
	if err != nil {
		t.Fatalf("u2 connect: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("u2 roundtrip: %v", err)
	}

	// Replace the user list dropping u1 only: its session must close quickly
	// and automatically, without a separate KillSessions call, while u2's
	// session survives.
	if err := srv.ReplaceUsers("hy2-teardown-replace", []meshbox.User{{Key: u2Key, Password: u2Pass}}); err != nil {
		t.Fatalf("ReplaceUsers: %v", err)
	}
	waitConnClosed(t, c1, teardownLimit)

	if err := echoRoundTrip(c2); err != nil {
		t.Fatalf("u2 session disrupted by ReplaceUsers dropping u1: %v", err)
	}
	if got := srv.Sessions()[u1Key]; len(got) != 0 {
		t.Fatalf("Sessions()[%s] = %+v, want 0 after ReplaceUsers closed it", u1Key, got)
	}
	if got := srv.Sessions()[u2Key]; len(got) != 1 {
		t.Fatalf("Sessions()[%s] = %+v, want u2 session still tracked after ReplaceUsers", u2Key, got)
	}

	// u1 must also no longer be able to authenticate a new connection.
	if bad, err := socks5Dial(socks1, echo); err == nil {
		err = echoRoundTrip(bad)
		_ = bad.Close()
		if err == nil {
			t.Fatal("removed user u1 was able to round-trip a new connection after ReplaceUsers")
		}
	}
}
