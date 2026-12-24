package meshbox_test

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

// socks5DialAuth opens a CONNECT through a SOCKS5 proxy with username/password
// auth. The proxy then attributes the session to user.
func socks5DialAuth(proxy, user, pass, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, 3*time.Second)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { _ = c.Close(); return nil, err }
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 2, 0, 2}); err != nil {
		return fail(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(c, sel); err != nil || sel[1] != 2 {
		return fail(fmt.Errorf("socks method select %v: %w", sel, err))
	}
	if len(user) > 255 || len(pass) > 255 {
		return fail(errors.New("socks credentials too long"))
	}
	auth := append([]byte{1, byte(len(user))}, user...) //nolint:gosec // length checked above
	auth = append(auth, byte(len(pass)))                //nolint:gosec // length checked above
	auth = append(auth, pass...)
	if _, err := c.Write(auth); err != nil {
		return fail(err)
	}
	ar := make([]byte, 2)
	if _, err := io.ReadFull(c, ar); err != nil || ar[1] != 0 {
		return fail(fmt.Errorf("socks auth %v: %w", ar, err))
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fail(err)
	}
	req := []byte{5, 1, 0, 1}
	req = append(req, net.ParseIP(host).To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(port)) //nolint:gosec // port from listener
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0 {
		return fail(fmt.Errorf("socks connect %v: %w", resp, err))
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// routeAliceVia is the route rule list that sends alice's sessions to out and
// leaves everything else on the final direct outbound.
func routeAliceVia(t *testing.T, out string) []json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"auth_user": []string{"alice"}, "action": "route", "outbound": out,
	})
	if err != nil {
		t.Fatal(err)
	}
	return []json.RawMessage{raw}
}

func rawOutbound(t *testing.T, v map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// startRoutingServer starts a server with one socks inbound that has two users
// (alice, bob) and only the direct outbound.
func startRoutingServer(t *testing.T) (*meshbox.Server, string) {
	t.Helper()
	port := freeTCPPort(t)
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{
				map[string]any{"username": "alice", "password": "a"},
				map[string]any{"username": "bob", "password": "b"},
			},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, fmt.Sprintf("127.0.0.1:%d", port)
}

func dialLive(t *testing.T, proxy, user, pass, target string) net.Conn {
	t.Helper()
	c, err := socks5DialAuth(proxy, user, pass, target)
	if err != nil {
		t.Fatalf("dial as %s: %v", user, err)
	}
	if err := echoRoundTrip(c); err != nil {
		t.Fatalf("echo as %s: %v", user, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestApplyRoutingLive(t *testing.T) {
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)

	// bob's session is unrelated to every change below: it must survive all.
	bob := dialLive(t, proxy, "bob", "b", echo)

	// Add out-1 and route alice through it.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "out-1"})},
		Rules:     routeAliceVia(t, "out-1"),
	}); err != nil {
		t.Fatalf("add: %v", err)
	}
	alice1 := dialLive(t, proxy, "alice", "a", echo)
	if err := echoRoundTrip(bob); err != nil {
		t.Fatalf("bob after add: %v", err)
	}

	// Replace out-1 by out-2 (new tag): alice1 goes through out-1 and must end.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "out-2"})},
		Rules:     routeAliceVia(t, "out-2"),
		Remove:    []string{"out-1"},
	}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if d := waitConnClosed(t, alice1, 2*time.Second); d > 2*time.Second {
		t.Fatalf("alice1 closed too late: %v", d)
	}
	if err := echoRoundTrip(bob); err != nil {
		t.Fatalf("bob after replace: %v", err)
	}
	alice2 := dialLive(t, proxy, "alice", "a", echo)

	// A replace whose new rules reference a missing outbound fails: the new
	// outbound is rolled back and alice2 (through out-2) keeps working.
	err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "out-3"})},
		Rules:     routeAliceVia(t, "missing"),
		Remove:    []string{"out-2"},
	})
	if err == nil {
		t.Fatal("replace with a dangling rule succeeded")
	}
	if _, ok := srv.Box().Outbound().Outbound("out-3"); ok {
		t.Fatal("failed replace left out-3 behind")
	}
	if err := echoRoundTrip(alice2); err != nil {
		t.Fatalf("alice2 after failed replace: %v", err)
	}
	if err := echoRoundTrip(bob); err != nil {
		t.Fatalf("bob after failed replace: %v", err)
	}

	// A failure while starting the new outbounds (x2 depends on a detour that
	// does not exist) rolls back x1, which was created and started before it.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{
			rawOutbound(t, map[string]any{"type": "direct", "tag": "x1"}),
			rawOutbound(t, map[string]any{"type": "socks", "tag": "x2", "server": "127.0.0.1", "server_port": 1, "detour": "nope"}),
		},
	}); err == nil {
		t.Fatal("outbound with a missing detour started")
	}
	if _, ok := srv.Box().Outbound().Outbound("x1"); ok {
		t.Fatal("failed start left x1 behind")
	}
	if err := echoRoundTrip(alice2); err != nil {
		t.Fatalf("alice2 after failed start: %v", err)
	}

	// An invalid outbound is rejected before any side effect.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{json.RawMessage(`{"type":"no-such-type","tag":"bad"}`)},
	}); err == nil {
		t.Fatal("invalid outbound accepted")
	}

	// Remove out-2: alice2 (through out-2) must end, bob must not.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules:  routeAliceVia(t, "direct"),
		Remove: []string{"out-2"},
	}); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if d := waitConnClosed(t, alice2, 2*time.Second); d > 2*time.Second {
		t.Fatalf("alice2 closed too late: %v", d)
	}
	if err := echoRoundTrip(bob); err != nil {
		t.Fatalf("bob after remove: %v", err)
	}
	if _, ok := srv.Box().Outbound().Outbound("out-2"); ok {
		t.Fatal("out-2 still present after removal")
	}
}

// TestApplyRoutingNoLeak repeats add/replace/remove and checks that goroutines
// do not accumulate.
func TestApplyRoutingNoLeak(t *testing.T) {
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)
	cycle := func(i int) {
		in := fmt.Sprintf("out-%d", i)
		if err := srv.ApplyRouting(meshbox.RoutingUpdate{
			Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": in})},
			Rules:     routeAliceVia(t, in),
		}); err != nil {
			t.Fatalf("add %s: %v", in, err)
		}
		c := dialLive(t, proxy, "alice", "a", echo)
		_ = c.Close()
		if err := srv.ApplyRouting(meshbox.RoutingUpdate{
			Rules:  routeAliceVia(t, "direct"),
			Remove: []string{in},
		}); err != nil {
			t.Fatalf("remove %s: %v", in, err)
		}
	}
	drainSplicePool := func() {
		// Go's internal/poll.splicePipePool is a sync.Pool of pipe FDs whose
		// entries survive one GC in the victim cache and are closed
		// asynchronously via runtime.AddCleanup after the second GC.
		runtime.GC()
		runtime.GC()
		time.Sleep(100 * time.Millisecond)
	}
	// Warm up before taking the baseline.
	for i := 0; i < 30; i++ {
		cycle(i)
	}
	time.Sleep(200 * time.Millisecond)
	drainSplicePool()
	before := runtime.NumGoroutine()
	fdsBefore := openFDs(t)
	for i := 30; i < 50; i++ {
		cycle(i)
	}
	time.Sleep(500 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Fatalf("goroutines grew from %d to %d over 20 cycles after warm-up", before, after)
	}
	drainSplicePool()
	fdsAfter := openFDs(t)
	for deadline := time.Now().Add(time.Second); fdsAfter > fdsBefore+2 && time.Now().Before(deadline); {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
		fdsAfter = openFDs(t)
	}
	if fdsAfter > fdsBefore+2 {
		t.Fatalf("open descriptors grew from %d to %d over 20 cycles after warm-up", fdsBefore, fdsAfter)
	}
}

// TestApplyRoutingClosesUnauthenticatedInboundSessions verifies that
// ApplyRouting closes live sessions routed through a retired outbound even when
// they entered via an unauthenticated inbound (such as a gateway seat's
// loopback SOCKS5 inbound), while leaving Sessions() free of unauthenticated
// entries and keeping unrelated sessions alive.
func TestApplyRoutingClosesUnauthenticatedInboundSessions(t *testing.T) {
	echo := startEchoTCP(t)
	seatPort := freeTCPPort(t)
	otherPort := freeTCPPort(t)
	for otherPort == seatPort {
		otherPort = freeTCPPort(t)
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{
			map[string]any{"type": "socks", "tag": "seat-in", "listen": "127.0.0.1", "listen_port": seatPort},
			map[string]any{"type": "socks", "tag": "other-in", "listen": "127.0.0.1", "listen_port": otherPort},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "direct", "tag": "seat-out-1"},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"inbound": []string{"seat-in"}, "action": "route", "outbound": "seat-out-1"},
			},
			"final": "direct",
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	seatConn, err := socks5Dial(fmt.Sprintf("127.0.0.1:%d", seatPort), echo)
	if err != nil {
		t.Fatalf("dial seat-in: %v", err)
	}
	t.Cleanup(func() { _ = seatConn.Close() })
	if err := echoRoundTrip(seatConn); err != nil {
		t.Fatalf("echo seat-in: %v", err)
	}

	otherConn, err := socks5Dial(fmt.Sprintf("127.0.0.1:%d", otherPort), echo)
	if err != nil {
		t.Fatalf("dial other-in: %v", err)
	}
	t.Cleanup(func() { _ = otherConn.Close() })
	if err := echoRoundTrip(otherConn); err != nil {
		t.Fatalf("echo other-in: %v", err)
	}

	// Unauthenticated sessions must not appear in the per-user Sessions() map.
	if got := srv.Sessions(); len(got) != 0 {
		t.Fatalf("Sessions() = %v, want empty for unauthenticated inbounds", got)
	}

	// Replace seat-out-1 with seat-out-2: seatConn must close, otherConn must survive.
	newRule, err := json.Marshal(map[string]any{
		"inbound": []string{"seat-in"}, "action": "route", "outbound": "seat-out-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "seat-out-2"})},
		Rules:     []json.RawMessage{newRule},
		Remove:    []string{"seat-out-1"},
	}); err != nil {
		t.Fatalf("ApplyRouting replace: %v", err)
	}
	if d := waitConnClosed(t, seatConn, 2*time.Second); d > 2*time.Second {
		t.Fatalf("unauthenticated seat session closed too late: %v", d)
	}
	if err := echoRoundTrip(otherConn); err != nil {
		t.Fatalf("unrelated session dropped across replace: %v", err)
	}
}

// routeInboundVia is a route rule that sends everything entering inboundTag
// to out, matching by the stock sing-box "inbound" rule field (no meshbox
// extension involved).
func routeInboundVia(t *testing.T, inboundTag, out string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"inbound": []string{inboundTag}, "action": "route", "outbound": out,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// startTwoInboundServer starts a server with two unauthenticated socks
// inbounds (in-a, in-b) and only the direct outbound; final route is direct.
func startTwoInboundServer(t *testing.T) (srv *meshbox.Server, proxyA, proxyB string) {
	t.Helper()
	portA := freeTCPPort(t)
	portB := freeTCPPort(t)
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{
			map[string]any{"type": "socks", "tag": "in-a", "listen": "127.0.0.1", "listen_port": portA},
			map[string]any{"type": "socks", "tag": "in-b", "listen": "127.0.0.1", "listen_port": portB},
		},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, fmt.Sprintf("127.0.0.1:%d", portA), fmt.Sprintf("127.0.0.1:%d", portB)
}

// TestApplyRoutingInboundTargetedRouting demonstrates meshbox#2 item 3
// ("set an inbound's outbound online") using the stock sing-box "inbound"
// route-rule field (matching by inbound tag, not by user) through the
// existing ApplyRouting transaction: no meshbox-side code change is needed
// for this, since option.Rule's Inbound field and its matching RuleItem
// (route/rule.InboundItem) are unconditionally registered by sing-box's
// own DefaultRule construction and ApplyRouting parses and installs
// arbitrary option.Rule JSON.
//
// It creates two inbounds and, live and without restart, routes in-a's
// traffic through out-a and in-b's traffic through out-b, confirms each
// inbound's sessions are attributed to its own outbound (removing one
// outbound ends only the session that was routed through it), then swaps
// in-b to a third outbound (out-c) and confirms traffic switches: the old
// in-b session (on out-b) ends and a new in-b session lands on out-c.
func TestApplyRoutingInboundTargetedRouting(t *testing.T) {
	srv, proxyA, proxyB := startTwoInboundServer(t)
	echo := startEchoTCP(t)

	dial := func(proxy string) net.Conn {
		t.Helper()
		c, err := socks5Dial(proxy, echo)
		if err != nil {
			t.Fatalf("dial %s: %v", proxy, err)
		}
		if err := echoRoundTrip(c); err != nil {
			t.Fatalf("echo %s: %v", proxy, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	// Route in-a via out-a and in-b via out-b, live.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{
			rawOutbound(t, map[string]any{"type": "direct", "tag": "out-a"}),
			rawOutbound(t, map[string]any{"type": "direct", "tag": "out-b"}),
		},
		Rules: []json.RawMessage{
			routeInboundVia(t, "in-a", "out-a"),
			routeInboundVia(t, "in-b", "out-b"),
		},
	}); err != nil {
		t.Fatalf("route in-a via out-a, in-b via out-b: %v", err)
	}

	connA := dial(proxyA)
	connB1 := dial(proxyB)

	// Removing out-a (and re-pointing in-a at direct) must end only connA,
	// which proves in-a's sessions were attributed to out-a specifically,
	// not to some shared default.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules: []json.RawMessage{
			routeInboundVia(t, "in-a", "direct"),
			routeInboundVia(t, "in-b", "out-b"),
		},
		Remove: []string{"out-a"},
	}); err != nil {
		t.Fatalf("remove out-a: %v", err)
	}
	if d := waitConnClosed(t, connA, 2*time.Second); d > 2*time.Second {
		t.Fatalf("connA (in-a via out-a) closed too late: %v", d)
	}
	if err := echoRoundTrip(connB1); err != nil {
		t.Fatalf("connB1 (in-b via out-b) dropped when out-a was removed: %v", err)
	}

	// Swap in-b from out-b to a new out-c, live: the old connB1 session
	// (still attributed to out-b) must end, and a fresh in-b dial must land
	// on out-c.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "out-c"})},
		Rules: []json.RawMessage{
			routeInboundVia(t, "in-a", "direct"),
			routeInboundVia(t, "in-b", "out-c"),
		},
		Remove: []string{"out-b"},
	}); err != nil {
		t.Fatalf("swap in-b to out-c: %v", err)
	}
	if d := waitConnClosed(t, connB1, 2*time.Second); d > 2*time.Second {
		t.Fatalf("connB1 (in-b via out-b) closed too late after swap: %v", d)
	}
	connB2 := dial(proxyB)

	// Confirm connB2 now rides out-c: removing out-c must end it.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules:  []json.RawMessage{routeInboundVia(t, "in-b", "direct")},
		Remove: []string{"out-c"},
	}); err != nil {
		t.Fatalf("remove out-c: %v", err)
	}
	if d := waitConnClosed(t, connB2, 2*time.Second); d > 2*time.Second {
		t.Fatalf("connB2 (in-b via out-c) closed too late: %v", d)
	}
}

// openFDs counts this process's open file descriptors (Linux only).
func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	return len(entries)
}
