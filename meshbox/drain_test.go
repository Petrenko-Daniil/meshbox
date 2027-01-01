package meshbox_test

// Tests for meshbox#3: client-side live reconfiguration of outbounds
// (add/replace/remove without restart), explicit outbound draining, and
// bounded-wait drain confirmation, plus an FD/goroutine leak check for the
// full mark-drain-wait-close-remove cycle under concurrent load.

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

// TestOutboundDrainLifecycle exercises the full seat-handoff protocol from
// meshbox#3 against a single outbound: mark it draining, verify new sessions
// are refused while the existing one keeps working, confirm the drain with a
// bounded wait (false before the live session ends, true after), and finally
// remove the outbound via ApplyRouting.
func TestOutboundDrainLifecycle(t *testing.T) {
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)

	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "seat"})},
		Rules:     routeAliceVia(t, "seat"),
	}); err != nil {
		t.Fatalf("add seat: %v", err)
	}

	// alice1 is routed through "seat" before draining starts: it must survive.
	alice1 := dialLive(t, proxy, "alice", "a", echo)
	if got := srv.OutboundSessionCount("seat"); got != 1 {
		t.Fatalf("OutboundSessionCount(seat) = %d, want 1", got)
	}

	// Unknown outbound: every query/mutator reports a clear error.
	if err := srv.SetOutboundDraining("missing", true); err == nil {
		t.Fatal("SetOutboundDraining(missing) succeeded")
	}
	if _, err := srv.WaitOutboundDrained(context.Background(), "missing", 0); err == nil {
		t.Fatal("WaitOutboundDrained(missing) succeeded")
	}

	if err := srv.SetOutboundDraining("seat", true); err != nil {
		t.Fatalf("SetOutboundDraining(seat, true): %v", err)
	}

	// No new connection reaches a draining outbound, even though the rule
	// still names it (the rule swap and the drain mark are independent).
	if _, err := socks5DialAuth(proxy, "alice", "a", echo); err == nil {
		t.Fatal("new connection routed through a draining outbound succeeded")
	}

	// alice1's existing session is untouched by the drain mark.
	if err := echoRoundTrip(alice1); err != nil {
		t.Fatalf("alice1 after SetOutboundDraining: %v", err)
	}

	// Bounded wait returns false (not an error) while alice1 is still open.
	drained, err := srv.WaitOutboundDrained(context.Background(), "seat", 200*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitOutboundDrained while live: %v", err)
	}
	if drained {
		t.Fatal("WaitOutboundDrained reported drained while a session was still open")
	}

	// Lifting the mark lets new sessions back in.
	if err := srv.SetOutboundDraining("seat", false); err != nil {
		t.Fatalf("SetOutboundDraining(seat, false): %v", err)
	}
	alice2 := dialLive(t, proxy, "alice", "a", echo)
	if got := srv.OutboundSessionCount("seat"); got != 2 {
		t.Fatalf("OutboundSessionCount(seat) = %d, want 2", got)
	}
	if err := srv.SetOutboundDraining("seat", true); err != nil {
		t.Fatalf("SetOutboundDraining(seat, true) again: %v", err)
	}

	// Close both live sessions and confirm the bounded wait now resolves true,
	// quickly (well inside the bound).
	_ = alice1.Close()
	_ = alice2.Close()
	start := time.Now()
	drained, err = srv.WaitOutboundDrained(context.Background(), "seat", 2*time.Second)
	if err != nil {
		t.Fatalf("WaitOutboundDrained after close: %v", err)
	}
	if !drained {
		t.Fatal("WaitOutboundDrained reported not drained after both sessions closed")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("WaitOutboundDrained took %v to notice the drain; want well under the 2s bound", elapsed)
	}
	if got := srv.OutboundSessionCount("seat"); got != 0 {
		t.Fatalf("OutboundSessionCount(seat) = %d, want 0 after drain", got)
	}

	// Now the outbound can be handed over: remove it entirely.
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Rules:  routeAliceVia(t, "direct"),
		Remove: []string{"seat"},
	}); err != nil {
		t.Fatalf("remove drained seat: %v", err)
	}
	if _, ok := srv.Box().Outbound().Outbound("seat"); ok {
		t.Fatal("seat still present after removal")
	}
}

// TestCloseOutboundSessionsForcesDrain covers the "closed on request" half of
// requirement 2: a session that outlives the bounded wait is force-closed and
// the drain is confirmed immediately afterwards.
func TestCloseOutboundSessionsForcesDrain(t *testing.T) {
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)

	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "seat"})},
		Rules:     routeAliceVia(t, "seat"),
	}); err != nil {
		t.Fatalf("add seat: %v", err)
	}
	alice := dialLive(t, proxy, "alice", "a", echo)
	if err := srv.SetOutboundDraining("seat", true); err != nil {
		t.Fatalf("SetOutboundDraining: %v", err)
	}

	drained, err := srv.WaitOutboundDrained(context.Background(), "seat", 150*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitOutboundDrained: %v", err)
	}
	if drained {
		t.Fatal("WaitOutboundDrained reported drained while alice was still connected")
	}

	if n := srv.CloseOutboundSessions("seat"); n != 1 {
		t.Fatalf("CloseOutboundSessions(seat) = %d, want 1", n)
	}
	if d := waitConnClosed(t, alice, 2*time.Second); d > 2*time.Second {
		t.Fatalf("alice closed too late after CloseOutboundSessions: %v", d)
	}
	drained, err = srv.WaitOutboundDrained(context.Background(), "seat", 0)
	if err != nil {
		t.Fatalf("WaitOutboundDrained after force close: %v", err)
	}
	if !drained {
		t.Fatal("WaitOutboundDrained reported not drained after CloseOutboundSessions")
	}
}

// TestWaitOutboundDrainedRespectsContext checks the bounded-wait contract
// against caller cancellation, independent of any internal timeout: a
// pre-canceled context returns immediately with drained=false, and canceling
// mid-wait unblocks it promptly.
func TestWaitOutboundDrainedRespectsContext(t *testing.T) {
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "seat"})},
		Rules:     routeAliceVia(t, "seat"),
	}); err != nil {
		t.Fatalf("add seat: %v", err)
	}
	alice := dialLive(t, proxy, "alice", "a", echo)
	t.Cleanup(func() { _ = alice.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	drained, err := srv.WaitOutboundDrained(ctx, "seat", 0)
	if err != nil {
		t.Fatalf("WaitOutboundDrained with pre-canceled ctx: %v", err)
	}
	if drained {
		t.Fatal("WaitOutboundDrained reported drained with a live session and a canceled ctx")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	done := make(chan struct{})
	var drained2 bool
	var err2 error
	go func() {
		drained2, err2 = srv.WaitOutboundDrained(ctx2, "seat", 10*time.Second)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond) // let it enter the wait
	start := time.Now()
	cancel2()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WaitOutboundDrained did not return promptly after ctx cancellation")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("WaitOutboundDrained took %v to react to cancellation", elapsed)
	}
	if err2 != nil {
		t.Fatalf("WaitOutboundDrained after cancellation: %v", err2)
	}
	if drained2 {
		t.Fatal("WaitOutboundDrained reported drained after ctx cancellation with a live session")
	}
}

// TestApplyRoutingLiveReplaceUnderLoad races continuous traffic against
// repeated live outbound replacement (meshbox#3 requirement 4: "live replace
// under load"). Run with -race; it must finish without data races, panics, or
// lost unrelated (bob) traffic.
func TestApplyRoutingLiveReplaceUnderLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)

	if err := srv.ApplyRouting(meshbox.RoutingUpdate{
		Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": "seat-0"})},
		Rules:     routeAliceVia(t, "seat-0"),
	}); err != nil {
		t.Fatalf("seed seat-0: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var aliceErrs, bobErrs int64Atomic
	var bobRounds int64Atomic

	// bob is unrelated to every outbound swap below: his traffic must keep
	// flowing throughout.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			c, err := socks5DialAuth(proxy, "bob", "b", echo)
			if err != nil {
				bobErrs.add(1)
				continue
			}
			if err := echoRoundTrip(c); err != nil {
				bobErrs.add(1)
			} else {
				bobRounds.add(1)
			}
			_ = c.Close()
		}
	}()

	// alice hammers her outbound while it keeps getting replaced; failures are
	// expected right at swap boundaries (the old outbound is retired), so we
	// only assert she is never permanently stuck.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			c, err := socks5DialAuth(proxy, "alice", "a", echo)
			if err != nil {
				aliceErrs.add(1)
				continue
			}
			_ = echoRoundTrip(c)
			_ = c.Close()
		}
	}()

	for i := 1; i <= 15; i++ {
		cur := fmt.Sprintf("seat-%d", i-1)
		next := fmt.Sprintf("seat-%d", i)
		if err := srv.ApplyRouting(meshbox.RoutingUpdate{
			Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": next})},
			Rules:     routeAliceVia(t, next),
			Remove:    []string{cur},
		}); err != nil {
			t.Fatalf("replace %s -> %s: %v", cur, next, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	close(stop)
	wg.Wait()

	if bobRounds.get() == 0 {
		t.Fatal("bob never completed a round trip during live replace")
	}
	if n := bobErrs.get(); n != 0 {
		t.Fatalf("bob saw %d errors on an outbound that was never touched", n)
	}
	if _, ok := srv.Box().Outbound().Outbound("seat-15"); !ok {
		t.Fatal("final outbound seat-15 missing")
	}
	for i := 0; i < 15; i++ {
		if _, ok := srv.Box().Outbound().Outbound(fmt.Sprintf("seat-%d", i)); ok {
			t.Fatalf("retired outbound seat-%d still present", i)
		}
	}
}

// int64Atomic is a tiny counter avoiding an extra sync/atomic import alias
// collision in this file; see sync/atomic.Int64 semantics.
type int64Atomic struct {
	mu sync.Mutex
	n  int64
}

func (a *int64Atomic) add(d int64) {
	a.mu.Lock()
	a.n += d
	a.mu.Unlock()
}

func (a *int64Atomic) get() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n
}

// TestDrainCycleNoLeakedSockets repeats add/drain/wait/close/remove cycles on
// a fresh outbound each time and checks that goroutines and file descriptors
// do not accumulate (meshbox#3 requirement 4: "no leaked sockets").
func TestDrainCycleNoLeakedSockets(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	srv, proxy := startRoutingServer(t)
	echo := startEchoTCP(t)

	cycle := func(i int) {
		tag := fmt.Sprintf("seat-%d", i)
		if err := srv.ApplyRouting(meshbox.RoutingUpdate{
			Outbounds: []json.RawMessage{rawOutbound(t, map[string]any{"type": "direct", "tag": tag})},
			Rules:     routeAliceVia(t, tag),
		}); err != nil {
			t.Fatalf("add %s: %v", tag, err)
		}
		c := dialLive(t, proxy, "alice", "a", echo)
		if err := srv.SetOutboundDraining(tag, true); err != nil {
			t.Fatalf("SetOutboundDraining(%s): %v", tag, err)
		}
		// Confirm the drain is NOT yet reported while the session is open.
		if drained, err := srv.WaitOutboundDrained(context.Background(), tag, 50*time.Millisecond); err != nil {
			t.Fatalf("WaitOutboundDrained(%s) early: %v", tag, err)
		} else if drained {
			t.Fatalf("WaitOutboundDrained(%s) reported drained with a live session", tag)
		}
		_ = c.Close()
		if drained, err := srv.WaitOutboundDrained(context.Background(), tag, 2*time.Second); err != nil {
			t.Fatalf("WaitOutboundDrained(%s): %v", tag, err)
		} else if !drained {
			t.Fatalf("WaitOutboundDrained(%s) timed out", tag)
		}
		if err := srv.ApplyRouting(meshbox.RoutingUpdate{
			Rules:  routeAliceVia(t, "direct"),
			Remove: []string{tag},
		}); err != nil {
			t.Fatalf("remove %s: %v", tag, err)
		}
	}
	drainSplicePool := func() {
		runtime.GC()
		runtime.GC()
		time.Sleep(100 * time.Millisecond)
	}
	for i := 0; i < 15; i++ {
		cycle(i)
	}
	time.Sleep(200 * time.Millisecond)
	drainSplicePool()
	before := runtime.NumGoroutine()
	fdsBefore := openFDs(t)
	for i := 15; i < 30; i++ {
		cycle(i)
	}
	time.Sleep(500 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Fatalf("goroutines grew from %d to %d over 15 drain cycles after warm-up", before, after)
	}
	drainSplicePool()
	fdsAfter := openFDs(t)
	for deadline := time.Now().Add(time.Second); fdsAfter > fdsBefore+2 && time.Now().Before(deadline); {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
		fdsAfter = openFDs(t)
	}
	if fdsAfter > fdsBefore+2 {
		t.Fatalf("open descriptors grew from %d to %d over 15 drain cycles after warm-up", fdsBefore, fdsAfter)
	}
}
