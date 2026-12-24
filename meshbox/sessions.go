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
	outbound string // tag of the outbound the connection was routed to
	close    func()
}

type sessionTracker struct {
	nextID         atomic.Uint64
	authRev        atomic.Uint64
	resolve        func(inbound string, source netip.Addr) string
	isUserAllowed  func(inbound, userKey string) bool
	outboundExists func(tag string) bool

	mu       sync.Mutex
	sessions map[uint64]*activeSession
	byUser   map[string]map[uint64]*activeSession
	retiring map[string]int
}

func newSessionTracker(resolve func(inbound string, source netip.Addr) string) *sessionTracker {
	return &sessionTracker{
		resolve:  resolve,
		sessions: make(map[uint64]*activeSession),
		byUser:   make(map[string]map[uint64]*activeSession),
		retiring: make(map[string]int),
	}
}

func (t *sessionTracker) userFor(metadata adapter.InboundContext) string {
	if metadata.User != "" {
		return metadata.User
	}
	if t.resolve != nil && metadata.Source.Addr.IsValid() {
		return t.resolve(metadata.Inbound, metadata.Source.Addr)
	}
	return ""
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
		if outbound != "" && t.retiring[outbound] > 0 {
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
	t.mu.Unlock()
	for _, s := range toKill {
		s.close()
	}
	return len(toKill)
}

func (t *sessionTracker) killInbound(tag string) int {
	if tag == "" {
		return 0
	}
	t.mu.Lock()
	var toKill []*activeSession
	for id, s := range t.sessions {
		if s.info.Inbound != tag {
			continue
		}
		toKill = append(toKill, s)
		t.removeLocked(id, s)
	}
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
	t.mu.Lock()
	u := t.byUser[userKey]
	var toKill []*activeSession
	if len(u) > 0 {
		toKill = make([]*activeSession, 0, len(u))
		for id, s := range u {
			toKill = append(toKill, s)
			delete(t.sessions, id)
		}
		delete(t.byUser, userKey)
	}
	t.mu.Unlock()
	for _, s := range toKill {
		s.close()
	}
	return len(toKill)
}

func (t *sessionTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) net.Conn {
	userKey := t.userFor(metadata)
	outTag := outboundTag(outbound)
	if userKey == "" && outTag == "" {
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
		_ = tc.Close()
		return tc
	}
	return tc
}

func (t *sessionTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	userKey := t.userFor(metadata)
	outTag := outboundTag(outbound)
	if userKey == "" && outTag == "" {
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
		_ = tc.Close()
		return tc
	}
	return tc
}

func (t *sessionTracker) RoutedFlow(_ context.Context, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) tun.FlowTracker {
	userKey := t.userFor(metadata)
	outTag := outboundTag(outbound)
	if userKey == "" && outTag == "" {
		return nil
	}
	return &trackedFlow{tracker: t, userKey: userKey, outbound: outTag, metadata: metadata}
}

var _ adapter.ConnectionTracker = (*sessionTracker)(nil)

type trackedServerConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *trackedServerConn) Close() error {
	c.closeOnce.Do(c.onClose)
	return common.Close(c.Conn)
}

func (c *trackedServerConn) Upstream() any { return c.Conn }

type trackedServerPacketConn struct {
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
