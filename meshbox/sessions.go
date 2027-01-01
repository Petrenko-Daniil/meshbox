package meshbox

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// SessionInfo describes one currently active routed session for a user key.
// Client IP addresses are never stored.
type SessionInfo struct {
	ID           uint64
	UserKey      string
	Inbound      string
	InboundType  string
	Network      string
	RemoteFamily string
	OpenedAt     time.Time
}

type activeSession struct {
	info     SessionInfo
	peer     string // AWG public key, internal only
	outbound string // tag of the outbound the connection was routed to
	close    func()
}

type sessionTracker struct {
	nextID         atomic.Uint64
	authRev        atomic.Uint64
	resolve        func(inbound string, source netip.Addr) (string, string, bool)
	isUserAllowed  func(inbound, userKey string) bool
	outboundExists func(tag string) bool

	mu       sync.Mutex
	cond     *sync.Cond
	sessions map[uint64]*activeSession
	byUser   map[string]map[uint64]*activeSession
	retiring map[string]int
	// draining holds outbound tags explicitly marked by the caller (via
	// Server.SetOutboundDraining) as not accepting new connections. Unlike
	// retiring (reference-counted, used internally by ApplyRouting's atomic
	// remove step), draining is a long-lived, idempotent marker the caller
	// controls directly as part of a live-reconfiguration handoff.
	draining map[string]bool
}

func newSessionTracker(resolve func(inbound string, source netip.Addr) (string, string, bool)) *sessionTracker {
	t := &sessionTracker{
		resolve:  resolve,
		sessions: make(map[uint64]*activeSession),
		byUser:   make(map[string]map[uint64]*activeSession),
		retiring: make(map[string]int),
		draining: make(map[string]bool),
	}
	t.cond = sync.NewCond(&t.mu)
	return t
}

func (t *sessionTracker) beginRetire(tags map[string]struct{}) {
	t.mu.Lock()
	for tag := range tags {
		t.retiring[tag]++
	}
	t.authRev.Add(1)
	t.mu.Unlock()
}

func (t *sessionTracker) endRetire(tags map[string]struct{}) {
	t.mu.Lock()
	for tag := range tags {
		if n := t.retiring[tag]; n <= 1 {
			delete(t.retiring, tag)
		} else {
			t.retiring[tag] = n - 1
		}
	}
	t.authRev.Add(1)
	t.mu.Unlock()
}

func (t *sessionTracker) addIfAllowed(id uint64, userKey string, metadata adapter.InboundContext, network string, outbound string, closeFn func()) bool {
	s := &activeSession{
		outbound: outbound,
		info: SessionInfo{
			ID:           id,
			UserKey:      userKey,
			Inbound:      metadata.Inbound,
			InboundType:  metadata.InboundType,
			Network:      network,
			RemoteFamily: remoteFamily(metadata.Source.Addr),
			OpenedAt:     time.Now(),
		},
		close: closeFn,
	}
	for {
		rev := t.authRev.Load()
		if t.resolve != nil && metadata.User == "" {
			var allowed bool
			userKey, s.peer, allowed = t.resolve(metadata.Inbound, metadata.Source.Addr)
			if !allowed {
				return false
			}
			s.info.UserKey = userKey
		}
		if outbound != "" && t.outboundExists != nil && !t.outboundExists(outbound) {
			return false
		}
		if userKey != "" && t.isUserAllowed != nil && !t.isUserAllowed(metadata.Inbound, userKey) {
			return false
		}
		t.mu.Lock()
		if t.authRev.Load() != rev {
			t.mu.Unlock()
			continue
		}
		if outbound != "" && (t.retiring[outbound] > 0 || t.draining[outbound]) {
			t.mu.Unlock()
			return false
		}
		t.sessions[id] = s
		if userKey != "" {
			u := t.byUser[userKey]
			if u == nil {
				u = make(map[uint64]*activeSession)
				t.byUser[userKey] = u
			}
			u[id] = s
		}
		t.mu.Unlock()
		return true
	}
}

// remoteFamily reports addr's family only (never the address itself),
// matching meshbox#2 item 6: callers get IPv4/IPv6 attribution without any
// path leaking or storing the raw client IP.
func remoteFamily(addr netip.Addr) string {
	switch {
	case addr.Is4() || addr.Is4In6():
		return "ipv4"
	case addr.Is6():
		return "ipv6"
	default:
		return ""
	}
}

func (t *sessionTracker) removeLocked(id uint64, s *activeSession) {
	delete(t.sessions, id)
	if s.info.UserKey != "" {
		if u := t.byUser[s.info.UserKey]; u != nil {
			delete(u, id)
			if len(u) == 0 {
				delete(t.byUser, s.info.UserKey)
			}
		}
	}
}

func (t *sessionTracker) remove(id uint64) {
	t.mu.Lock()
	if s, ok := t.sessions[id]; ok {
		t.removeLocked(id, s)
		t.cond.Broadcast()
	}
	t.mu.Unlock()
}

func (t *sessionTracker) snapshot() map[string][]SessionInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string][]SessionInfo, len(t.byUser))
	for k, m := range t.byUser {
		list := make([]SessionInfo, 0, len(m))
		for _, s := range m {
			list = append(list, s.info)
		}
		out[k] = list
	}
	return out
}

// killOutbounds closes the live sessions routed to any outbound in tags and
// returns their number. Sessions routed elsewhere are not touched.
func (t *sessionTracker) killOutbounds(tags map[string]struct{}) int {
	if len(tags) == 0 {
		return 0
	}
	t.mu.Lock()
	var toKill []*activeSession
	for id, s := range t.sessions {
		if _, hit := tags[s.outbound]; !hit {
			continue
		}
		toKill = append(toKill, s)
		t.removeLocked(id, s)
	}
	t.cond.Broadcast()
	t.mu.Unlock()
	for _, s := range toKill {
		s.close()
	}
	return len(toKill)
}

func (t *sessionTracker) killInbound(tag string) int {
	return t.killPeers(tag, nil)
}

// A nil peer filter selects the entire inbound.
func (t *sessionTracker) killPeers(tag string, peers map[string]bool) int {
	if tag == "" {
		return 0
	}
	t.mu.Lock()
	var toKill []*activeSession
	for id, s := range t.sessions {
		if s.info.Inbound != tag || (peers != nil && !peers[s.peer]) {
			continue
		}
		toKill = append(toKill, s)
		t.removeLocked(id, s)
	}
	t.cond.Broadcast()
	t.mu.Unlock()
	for _, s := range toKill {
		s.close()
	}
	return len(toKill)
}

func (t *sessionTracker) killAll() int {
	t.mu.Lock()
	toKill := make([]*activeSession, 0, len(t.sessions))
	for _, s := range t.sessions {
		toKill = append(toKill, s)
	}
	clear(t.sessions)
	clear(t.byUser)
	t.cond.Broadcast()
	t.mu.Unlock()
	for _, s := range toKill {
		s.close()
	}
	return len(toKill)
}

func outboundTag(outbound adapter.Outbound) string {
	if outbound == nil {
		return ""
	}
	return outbound.Tag()
}

func (t *sessionTracker) killUser(userKey string) int {
	return t.killUserOnInbound("", userKey)
}

func (t *sessionTracker) killUserOnInbound(tag, userKey string) int {
	t.mu.Lock()
	var toKill []*activeSession
	for id, s := range t.byUser[userKey] {
		if tag == "" || tag == s.info.Inbound {
			toKill = append(toKill, s)
			t.removeLocked(id, s)
		}
	}
	t.cond.Broadcast()
	t.mu.Unlock()
	for _, s := range toKill {
		s.close()
	}
	return len(toKill)
}

// setDraining marks (or unmarks) tag as an explicit, caller-controlled drain
// target: while draining, addIfAllowed refuses every new session routed to
// tag, but sessions already tracked for it are left untouched. Multiple calls
// with draining=true are idempotent (unlike beginRetire's refcount), so a
// single matching setDraining(tag, false) always lifts it.
func (t *sessionTracker) setDraining(tag string, draining bool) {
	t.mu.Lock()
	if draining {
		t.draining[tag] = true
	} else {
		delete(t.draining, tag)
	}
	t.authRev.Add(1)
	t.mu.Unlock()
}

// countOutbound returns the number of sessions currently attributed to tag.
// A session is tracked from the moment the router selects its outbound (the
// ConnectionTracker hook runs before the outbound dials), so this count
// covers both in-flight dials and fully established connections.
func (t *sessionTracker) countOutbound(tag string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.countOutboundLocked(tag)
}

func (t *sessionTracker) countOutboundLocked(tag string) int {
	n := 0
	for _, s := range t.sessions {
		if s.outbound == tag {
			n++
		}
	}
	return n
}

// waitOutboundDrained blocks until tag has zero tracked sessions (see
// countOutbound) or ctx is done, whichever comes first. It returns true once
// drained, false if ctx ended the wait first.
func (t *sessionTracker) waitOutboundDrained(ctx context.Context, tag string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	done := ctx.Done()
	if done == nil {
		for t.countOutboundLocked(tag) > 0 {
			t.cond.Wait()
		}
		return true
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-done:
			t.mu.Lock()
			t.cond.Broadcast()
			t.mu.Unlock()
		case <-stop:
		}
	}()
	for {
		if t.countOutboundLocked(tag) == 0 {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		t.cond.Wait()
	}
}

func (t *sessionTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) net.Conn {
	userKey := metadata.User
	outTag := outboundTag(outbound)
	if userKey == "" && outTag == "" && t.resolve == nil {
		return conn
	}
	id := t.nextID.Add(1)
	tc := &trackedServerConn{
		Conn: conn,
		onClose: func() {
			t.remove(id)
		},
	}
	if !t.addIfAllowed(id, userKey, metadata, N.NetworkTCP, outTag, func() { _ = tc.Close() }) {
		tc.denied = true
		_ = tc.Close()
		return tc
	}
	return tc
}

func (t *sessionTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	userKey := metadata.User
	outTag := outboundTag(outbound)
	if userKey == "" && outTag == "" && t.resolve == nil {
		return conn
	}
	id := t.nextID.Add(1)
	tc := &trackedServerPacketConn{
		PacketConn: conn,
		onClose: func() {
			t.remove(id)
		},
	}
	if !t.addIfAllowed(id, userKey, metadata, N.NetworkUDP, outTag, func() { _ = tc.Close() }) {
		tc.denied = true
		_ = tc.Close()
		return tc
	}
	return tc
}

func (t *sessionTracker) RoutedFlow(_ context.Context, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) tun.FlowTracker {
	userKey := metadata.User
	outTag := outboundTag(outbound)
	if userKey == "" && outTag == "" && t.resolve == nil {
		return nil
	}
	return &trackedFlow{tracker: t, userKey: userKey, outbound: outTag, metadata: metadata}
}

var _ adapter.ConnectionTracker = (*sessionTracker)(nil)

func (c *trackedServerConn) AdmissionDenied() bool { return c.denied }

type trackedServerConn struct {
	denied bool
	net.Conn
	closeOnce sync.Once
	onClose   func()

	watchMu  sync.Mutex
	closed   bool
	watchGen uint64
	onClosed func()
}

// WatchClose registers fn to run when this tracked connection is closed (such as
// by KillSessions or RemoveUser), enabling half-closed relays to tear down
// the opposite direction immediately.
func (c *trackedServerConn) WatchClose(fn func()) func() bool {
	c.watchMu.Lock()
	if c.closed {
		c.watchMu.Unlock()
		fn()
		return func() bool { return false }
	}
	c.watchGen++
	gen := c.watchGen
	c.onClosed = fn
	c.watchMu.Unlock()
	return func() bool {
		c.watchMu.Lock()
		had := c.onClosed != nil && c.watchGen == gen
		if had {
			c.onClosed = nil
		}
		c.watchMu.Unlock()
		return had
	}
}

func (c *trackedServerConn) Close() error {
	var fn func()
	c.closeOnce.Do(func() {
		c.watchMu.Lock()
		c.closed = true
		fn = c.onClosed
		c.onClosed = nil
		c.watchMu.Unlock()
		c.onClose()
	})
	err := common.Close(c.Conn)
	if fn != nil {
		fn()
	}
	return err
}

func (c *trackedServerConn) ReaderReplaceable() bool { return true }
func (c *trackedServerConn) WriterReplaceable() bool { return true }
func (c *trackedServerConn) Upstream() any           { return c.Conn }

func (c *trackedServerPacketConn) AdmissionDenied() bool { return c.denied }

type trackedServerPacketConn struct {
	denied bool
	N.PacketConn
	closeOnce sync.Once
	onClose   func()
}

func (c *trackedServerPacketConn) Close() error {
	c.closeOnce.Do(c.onClose)
	return common.Close(c.PacketConn)
}

func (c *trackedServerPacketConn) Upstream() any { return c.PacketConn }

type trackedFlow struct {
	tracker  *sessionTracker
	userKey  string
	outbound string
	metadata adapter.InboundContext
	mu       sync.Mutex
	id       uint64
	closed   bool
}

func (f *trackedFlow) AttachFlow(handle tun.FlowHandle) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		handle.CloseFlow()
		return
	}
	prevID := f.id
	id := f.tracker.nextID.Add(1)
	f.id = id
	f.mu.Unlock()
	if prevID != 0 {
		f.tracker.remove(prevID)
	}
	if !f.tracker.addIfAllowed(id, f.userKey, f.metadata, f.metadata.Network, f.outbound, func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		handle.CloseFlow()
	}) {
		f.mu.Lock()
		if f.id == id {
			f.id = 0
		}
		f.closed = true
		f.mu.Unlock()
		handle.CloseFlow()
		return
	}
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed {
		f.tracker.remove(id)
		handle.CloseFlow()
	}
}

func (f *trackedFlow) CountForward(int) {}
func (f *trackedFlow) CountReverse(int) {}
func (f *trackedFlow) FlowEstablished() {}

func (f *trackedFlow) CloseFlow(tun.FlowCloseReason) {
	f.mu.Lock()
	id := f.id
	f.closed = true
	f.mu.Unlock()
	if id != 0 {
		f.tracker.remove(id)
	}
}
