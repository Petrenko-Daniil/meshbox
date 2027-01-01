package meshbox

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

func testRealityKey(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes())
}

func TestUserLookupAfterAddReplaceRemove(t *testing.T) {
	if !featureUTLS {
		t.Skip("requires with_utls build tag")
	}
	srv, err := NewServer(ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	priv := testRealityKey(t)
	const (
		tag   = "vless-in"
		uuid1 = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a71"
		uuid2 = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a72"
		uuid3 = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a73"
		uuid4 = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a74"
		uuid5 = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a75"
	)

	makeSpec := func(users []User) VLESSRealityInbound {
		return VLESSRealityInbound{
			Tag:        tag,
			ListenAddr: "127.0.0.1",
			Users:      users,
			Reality: RealityConfig{
				ServerName:      "example.com",
				HandshakeServer: "192.0.2.1",
				PrivateKey:      priv,
			},
		}
	}

	assertAllowed := func(want map[string]bool) {
		t.Helper()
		for name, expected := range want {
			if got := srv.isUserAllowed(tag, name); got != expected {
				t.Errorf("isUserAllowed(%q, %q) = %v, want %v", tag, name, got, expected)
			}
		}
	}

	if err := srv.UpsertInbound(makeSpec([]User{
		{Key: "u1", UUID: uuid1},
		{Key: "u2", Credentials: []Credential{
			{ID: "c1", UUID: uuid2},
			{ID: "c2", UUID: uuid3},
		}},
	})); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u1":      true,
		"u2#c1":   true,
		"u2#c2":   true,
		"u2":      false,
		"u3":      false,
		"missing": false,
	})

	// Add a new single-credential user.
	if err := srv.AddUser(tag, User{Key: "u3", UUID: uuid4}); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u1": true,
		"u3": true,
	})

	// Replace u1 with a multi-credential slot; bare "u1" must be revoked.
	if err := srv.AddUser(tag, User{Key: "u1", Credentials: []Credential{
		{ID: "a", UUID: uuid1},
		{ID: "b", UUID: uuid5},
	}}); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u1":   false,
		"u1#a": true,
		"u1#b": true,
	})

	// Add and remove individual credentials on u2.
	if err := srv.AddCredential(tag, "u2", Credential{ID: "c3", UUID: uuid4}); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u2#c1": true,
		"u2#c2": true,
		"u2#c3": true,
	})
	if err := srv.RemoveCredential(tag, "u2", "c1"); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u2#c1": false,
		"u2#c2": true,
		"u2#c3": true,
	})

	// Failed update must leave the previous allowed set intact.
	if err := srv.AddUser(tag, User{Key: "bad", UUID: ""}); err == nil {
		t.Fatal("expected error for user with empty UUID")
	}
	assertAllowed(map[string]bool{
		"bad":   false,
		"u1#a":  true,
		"u2#c2": true,
		"u3":    true,
	})

	// Remove a user slot.
	if err := srv.RemoveUser(tag, "u3"); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u3":   false,
		"u1#a": true,
	})

	// Replace the entire user list.
	if err := srv.ReplaceUsers(tag, []User{{Key: "u4", UUID: uuid5}}); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u1#a":  false,
		"u1#b":  false,
		"u2#c2": false,
		"u2#c3": false,
		"u3":    false,
		"u4":    true,
	})

	// Replace with an empty user list.
	if err := srv.ReplaceUsers(tag, nil); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{"u4": false})

	// UpsertInbound replaces an existing inbound's user set.
	if err := srv.UpsertInbound(makeSpec([]User{{Key: "u5", UUID: uuid1}})); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{
		"u4": false,
		"u5": true,
	})

	// Failed UpsertInbound during parse happens before removeLocked, so the
	// existing inbound, users, and userIndex must remain intact.
	if err := srv.UpsertInbound(RawInboundSpec{
		Tag:  tag,
		Type: "nonexistent-test-type",
		Raw:  json.RawMessage(`{"type":"nonexistent-test-type","tag":"vless-in"}`),
	}); err == nil {
		t.Fatal("expected error for unknown inbound type")
	}
	assertAllowed(map[string]bool{"u5": true, "u4": false})

	// Failed StartInbound after removeLocked must not leave stale users or index entries behind.
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	busySpec := makeSpec([]User{{Key: "u-busy", UUID: uuid3}})
	busySpec.ListenPort = uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // G115: a TCP port fits
	if err := srv.UpsertInbound(busySpec); err == nil {
		t.Fatal("expected error starting inbound on busy port")
	}
	srv.mu.RLock()
	_, hasUsers := srv.users[tag]
	_, hasIdx := srv.userIndex[tag]
	srv.mu.RUnlock()
	if hasUsers || hasIdx {
		t.Fatalf("expected users and userIndex for %q to be deleted after failed StartInbound (hasUsers=%v hasIdx=%v)", tag, hasUsers, hasIdx)
	}

	// Verify RemoveInbound clears both users and userIndex cleanly.
	if err := srv.UpsertInbound(makeSpec([]User{{Key: "u6", UUID: uuid2}})); err != nil {
		t.Fatal(err)
	}
	assertAllowed(map[string]bool{"u6": true, "u5": false})
	if err := srv.RemoveInbound(tag); err != nil {
		t.Fatal(err)
	}
	srv.mu.RLock()
	_, hasUsers = srv.users[tag]
	_, hasIdx = srv.userIndex[tag]
	srv.mu.RUnlock()
	if hasUsers || hasIdx {
		t.Fatalf("expected users and userIndex for %q to be deleted after RemoveInbound (hasUsers=%v hasIdx=%v)", tag, hasUsers, hasIdx)
	}
}

func TestAWGLookupExactAndOverlap(t *testing.T) {
	s := &Server{
		entries: map[string]managedEntry{"wg": {isEndpoint: true}},
		awgPeer: make(map[string][]AWGPeer),
		awgIPs:  make(map[string][]awgPrefixOwner),
	}
	s.tracker = newSessionTracker(s.resolveAWGUser)
	s.tracker.isUserAllowed = s.isUserAllowed

	pWide := AWGPeer{UserKey: "wide", PublicKey: "p-wide", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	pFirst := AWGPeer{UserKey: "exact-first", PublicKey: "p-first", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}}
	pMid := AWGPeer{UserKey: "mid", PublicKey: "p-mid", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	pLast := AWGPeer{UserKey: "exact-last", PublicKey: "p-last", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}}
	pV6Exact := AWGPeer{UserKey: "v6-exact", PublicKey: "p-v6", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("2001:db8::1/128")}}
	pV6Net := AWGPeer{UserKey: "v6-net", PublicKey: "p-v6net", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}}
	pV4In6 := AWGPeer{UserKey: "v4in6", PublicKey: "p-v4in6", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.1/128")}}
	pV4Only := AWGPeer{UserKey: "v4-only", PublicKey: "p-v4", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}

	s.setAWGPeersLocked("wg", []AWGPeer{pWide, pFirst, pMid, pLast, pV6Exact, pV6Net, pV4In6, pV4Only})

	cases := []struct {
		addr     string
		wantUser string
		wantPeer string
		wantOK   bool
	}{
		{"10.0.0.1", "exact-last", "p-last", true},
		{"10.0.0.2", "mid", "p-mid", true},
		{"10.1.2.3", "wide", "p-wide", true},
		{"198.51.100.1", "", "", false},
		{"2001:db8::1", "v6-exact", "p-v6", true},
		{"2001:db8::2", "v6-net", "p-v6net", true},
		{"2001:db8::1%eth0", "", "", false},
		{"::ffff:192.0.2.1", "v4in6", "p-v4in6", true},
		{"192.0.2.1", "v4-only", "p-v4", true},
	}
	for _, tc := range cases {
		u, p, ok := s.resolveAWGUser("wg", netip.MustParseAddr(tc.addr))
		if u != tc.wantUser || p != tc.wantPeer || ok != tc.wantOK {
			t.Errorf("resolveAWGUser(%s) = (%q, %q, %v), want (%q, %q, %v)",
				tc.addr, u, p, ok, tc.wantUser, tc.wantPeer, tc.wantOK)
		}
	}
	if u, p, ok := s.resolveAWGUser("wg", netip.Addr{}); ok || u != "" || p != "" {
		t.Errorf("resolveAWGUser(invalid) = (%q, %q, %v), want empty/false", u, p, ok)
	}
	for _, user := range []string{"wide", "exact-first", "mid", "exact-last", "v6-exact", "v6-net", "v4in6", "v4-only"} {
		if !s.isUserAllowed("wg", user) {
			t.Errorf("isUserAllowed(wg, %q) = false, want true", user)
		}
	}
	if s.isUserAllowed("wg", "unknown") {
		t.Error("isUserAllowed(wg, unknown) = true, want false")
	}

	// Remove exact-last and v6-exact; earlier overlapping entries must take over.
	s.setAWGPeersLocked("wg", []AWGPeer{pWide, pFirst, pMid, pV6Net})
	if u, p, ok := s.resolveAWGUser("wg", netip.MustParseAddr("10.0.0.1")); u != "exact-first" || p != "p-first" || !ok {
		t.Errorf("after removing exact-last: got (%q, %q, %v), want (exact-first, p-first, true)", u, p, ok)
	}
	if u, p, ok := s.resolveAWGUser("wg", netip.MustParseAddr("2001:db8::1")); u != "v6-net" || p != "p-v6net" || !ok {
		t.Errorf("after removing v6-exact: got (%q, %q, %v), want (v6-net, p-v6net, true)", u, p, ok)
	}
	if s.isUserAllowed("wg", "exact-last") {
		t.Error("revoked exact-last still allowed")
	}

	// Replace with prefix-only peer; no stale exact entry may survive.
	s.setAWGPeersLocked("wg", []AWGPeer{pMid})
	if u, p, ok := s.resolveAWGUser("wg", netip.MustParseAddr("10.0.0.1")); u != "mid" || p != "p-mid" || !ok {
		t.Errorf("after prefix-only replace: got (%q, %q, %v), want (mid, p-mid, true)", u, p, ok)
	}

	// Empty peer list remains managed and denies everything.
	s.setAWGPeersLocked("wg", nil)
	if u, p, ok := s.resolveAWGUser("wg", netip.MustParseAddr("10.0.0.1")); ok || u != "" || p != "" {
		t.Errorf("after clearing peers: got (%q, %q, %v), want empty/false", u, p, ok)
	}
	if s.isUserAllowed("wg", "mid") {
		t.Error("revoked mid still allowed after clearing peers")
	}

	// Unmanaged endpoint remains allowed.
	if u, p, ok := s.resolveAWGUser("other", netip.MustParseAddr("10.0.0.1")); !ok || u != "" || p != "" {
		t.Errorf("unmanaged endpoint: got (%q, %q, %v), want empty/true", u, p, ok)
	}
}

const benchUserCount = 5000

func newBenchUserServer(b *testing.B) *Server {
	b.Helper()
	if !featureUTLS {
		b.Skip("requires with_utls build tag")
	}
	srv, err := NewServer(ServerConfig{LogLevel: "error"})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = srv.Close() })

	users := make([]User, benchUserCount)
	for i := range users {
		users[i] = User{
			Key:  fmt.Sprintf("uid_%d:d1", i),
			UUID: fmt.Sprintf("9f0e5c0a-3c1a-4e57-9b1e-%012d", i),
		}
	}

	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	priv := base64.RawURLEncoding.EncodeToString(k.Bytes())
	if err := srv.UpsertInbound(VLESSRealityInbound{
		Tag:        "vless-in",
		ListenAddr: "127.0.0.1",
		Users:      users,
		Reality: RealityConfig{
			ServerName:      "example.com",
			HandshakeServer: "192.0.2.1",
			PrivateKey:      priv,
		},
	}); err != nil {
		b.Fatal(err)
	}
	return srv
}

func newBenchAWGServer(b *testing.B) (*Server, netip.Addr) {
	b.Helper()
	s := &Server{
		entries: map[string]managedEntry{"wg": {isEndpoint: true}},
		awgPeer: make(map[string][]AWGPeer),
		awgIPs:  make(map[string][]awgPrefixOwner),
	}
	s.tracker = newSessionTracker(s.resolveAWGUser)
	s.tracker.isUserAllowed = s.isUserAllowed

	peers := make([]AWGPeer, benchUserCount)
	var lastAddr netip.Addr
	for i := range peers {
		// Use 10.x.y.z unique /32 addresses.
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		lastAddr = addr
		peers[i] = AWGPeer{
			UserKey:    fmt.Sprintf("uid_%d:d1", i),
			PublicKey:  fmt.Sprintf("peer_%d", i),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, 32)},
		}
	}
	s.setAWGPeersLocked("wg", peers)
	return s, lastAddr
}

func BenchmarkIsUserAllowed5000(b *testing.B) {
	srv := newBenchUserServer(b)
	target := fmt.Sprintf("uid_%d:d1", benchUserCount-1)

	b.Run("Hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !srv.isUserAllowed("vless-in", target) {
				b.Fatal("expected user to be allowed")
			}
		}
	})
	b.Run("Miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if srv.isUserAllowed("vless-in", "uid_missing:d1") {
				b.Fatal("expected user to be denied")
			}
		}
	})
}

func BenchmarkResolveAWGUser5000(b *testing.B) {
	srv, lastAddr := newBenchAWGServer(b)
	missAddr := netip.MustParseAddr("198.51.100.1")

	b.Run("ExactHit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, ok := srv.resolveAWGUser("wg", lastAddr); !ok {
				b.Fatal("expected exact address match")
			}
		}
	})
	b.Run("Miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, ok := srv.resolveAWGUser("wg", missAddr); ok {
				b.Fatal("expected miss")
			}
		}
	})
}

func BenchmarkIsUserAllowedAWG5000(b *testing.B) {
	srv, _ := newBenchAWGServer(b)
	target := fmt.Sprintf("uid_%d:d1", benchUserCount-1)

	b.Run("Hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !srv.isUserAllowed("wg", target) {
				b.Fatal("expected AWG user to be allowed")
			}
		}
	})
	b.Run("Miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if srv.isUserAllowed("wg", "uid_missing:d1") {
				b.Fatal("expected AWG user to be denied")
			}
		}
	})
}
