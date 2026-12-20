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
	ID          uint64
	UserKey     string
	Inbound     string
	InboundType string
	Network     string
	OpenedAt    time.Time
}

type activeSession struct {
	info     SessionInfo
	outbound string // tag of the outbound the connection was routed to
	close    func()
}

type sessionTracker struct {
	nextID  atomic.Uint64
	resolve func(inbound string, source netip.Addr) string

	mu       sync.Mutex
	sessions map[uint64]*activeSession
	byUser   map[string]map[uint64]*activeSession
}

func newSessionTracker(resolve func(inbound string, source netip.Addr) string) *sessionTracker {
	return &sessionTracker{
		resolve:  resolve,
		sessions: make(map[uint64]*activeSession),
		byUser:   make(map[string]map[uint64]*activeSession),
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

func (t *sessionTracker) addWithID(id uint64, userKey string, metadata adapter.InboundContext, network string, outbound string, closeFn func()) {
	s := &activeSession{
		outbound: outbound,
		info: SessionInfo{
			ID:          id,
			UserKey:     userKey,
			Inbound:     metadata.Inbound,
			InboundType: metadata.InboundType,
			Network:     network,
			OpenedAt:    time.Now(),
		},
		close: closeFn,
	}
	t.mu.Lock()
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
}

func (t *sessionTracker) remove(id uint64) {
	t.mu.Lock()
	s, ok := t.sessions[id]
	if ok {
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
	t.addWithID(id, userKey, metadata, N.NetworkTCP, outTag, func() { _ = tc.Close() })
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
	t.addWithID(id, userKey, metadata, N.NetworkUDP, outTag, func() { _ = tc.Close() })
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
	id := f.tracker.nextID.Add(1)
	f.id = id
	f.tracker.addWithID(id, f.userKey, f.metadata, f.metadata.Network, f.outbound, func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		handle.CloseFlow()
	})
	f.mu.Unlock()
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
