package meshbox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
)

type stubOutbound struct {
	adapter.Outbound
	tag string
}

func (o stubOutbound) Tag() string { return o.tag }

type stubFlowHandle struct {
	closed int
}

func (h *stubFlowHandle) CloseFlow() { h.closed++ }

func TestTrackedFlowDoubleAttachDoesNotLeak(t *testing.T) {
	tr := newSessionTracker(nil)
	ft := tr.RoutedFlow(context.Background(), adapter.InboundContext{
		Inbound: "tun0",
		User:    "uid_1:d1",
		Network: "tcp",
	}, nil, nil)
	if ft == nil {
		t.Fatal("expected non-nil FlowTracker")
	}
	h1 := &stubFlowHandle{}
	h2 := &stubFlowHandle{}
	ft.AttachFlow(h1)
	ft.AttachFlow(h2)
	tr.mu.Lock()
	got := len(tr.sessions)
	tr.mu.Unlock()
	if got != 1 {
		t.Fatalf("double AttachFlow leaked session entry: len(sessions) = %d, want 1", got)
	}
	ft.CloseFlow(tun.FlowCloseReason(0))
	tr.mu.Lock()
	got = len(tr.sessions)
	tr.mu.Unlock()
	if got != 0 {
		t.Fatalf("sessions left after CloseFlow: %d, want 0", got)
	}
}

func TestSessionRemoteFamily(t *testing.T) {
	cases := []struct {
		name string
		addr netip.Addr
		want string
	}{
		{"ipv4", netip.MustParseAddr("203.0.113.9"), "ipv4"},
		{"ipv4-in-ipv6", netip.MustParseAddr("::ffff:203.0.113.9"), "ipv4"},
		{"ipv6", netip.MustParseAddr("2001:db8::1"), "ipv6"},
		{"invalid", netip.Addr{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newSessionTracker(nil)
			ft := tr.RoutedFlow(context.Background(), adapter.InboundContext{
				Inbound: "tun0",
				User:    "uid_1:d1",
				Network: "tcp",
				Source:  M.Socksaddr{Addr: tc.addr},
			}, nil, nil)
			if ft == nil {
				t.Fatal("expected non-nil FlowTracker")
			}
			ft.AttachFlow(&stubFlowHandle{})

			tr.mu.Lock()
			var got string
			for _, s := range tr.sessions {
				got = s.info.RemoteFamily
			}
			n := len(tr.sessions)
			tr.mu.Unlock()
			if n != 1 {
				t.Fatalf("len(sessions) = %d, want 1", n)
			}
			if got != tc.want {
				t.Fatalf("RemoteFamily = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSessionInfoNeverExposesRawAddress confirms SessionInfo carries no field
// that could leak the client's raw IP address, per meshbox#2 item 6 ("never
// the address"): only the Is4/Is6 family classification may be derived.
func TestSessionInfoNeverExposesRawAddress(t *testing.T) {
	info := SessionInfo{}
	typ := reflect.TypeOf(info)
	for i := 0; i < typ.NumField(); i++ {
		switch f := typ.Field(i); f.Type.Kind() {
		case reflect.String:
			if f.Name != "UserKey" && f.Name != "Inbound" && f.Name != "InboundType" &&
				f.Name != "Network" && f.Name != "RemoteFamily" {
				t.Fatalf("unexpected string field %s on SessionInfo; review for IP leakage", f.Name)
			}
		default:
			if f.Type.String() == "netip.Addr" || f.Type.String() == "net.IP" || f.Type.String() == "metadata.Socksaddr" {
				t.Fatalf("SessionInfo.%s has address-carrying type %s; must never store the raw client IP", f.Name, f.Type)
			}
		}
	}
}

func TestSessionTrackerRejectsRevokedUserOnRoutedConn(t *testing.T) {
	srv, err := NewServer(ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Register a managed vless entry with empty user list so uid_revoked is disallowed.
	srv.mu.Lock()
	srv.entries["vless-in"] = managedEntry{typ: "vless"}
	srv.users["vless-in"] = nil
	srv.mu.Unlock()

	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	srv.tracker.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		Inbound:     "vless-in",
		InboundType: "vless",
		User:        "uid_revoked:d1",
	}, nil, nil)

	_ = c1.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, err = c1.Write([]byte("x"))
	if !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected revoked user's in-flight connection to be closed immediately, got err=%v", err)
	}
	if len(srv.Sessions()) != 0 {
		t.Fatalf("Sessions() = %+v, want empty", srv.Sessions())
	}
}

func TestSessionTrackerRejectsRetiringOutbound(t *testing.T) {
	tr := newSessionTracker(nil)
	retiring := map[string]struct{}{"out-1": {}}
	tr.beginRetire(retiring)
	defer tr.endRetire(retiring)

	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	tr.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		Inbound: "in",
		User:    "uid_1:d1",
	}, nil, stubOutbound{tag: "out-1"})

	_ = c1.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, err := c1.Write([]byte("x"))
	if !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected connection to retiring outbound to be closed, got err=%v", err)
	}
	if len(tr.snapshot()) != 0 {
		t.Fatalf("snapshot() = %+v, want empty", tr.snapshot())
	}
}

func TestAWGPeerJSONMapSplitsEndpointPort(t *testing.T) {
	pm, err := awgPeerJSONMap(AWGPeer{
		PublicKey:  "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.1.2/32")},
		Endpoint:   "198.51.100.1:51820",
	})
	if err != nil {
		t.Fatal(err)
	}
	if pm["address"] != "198.51.100.1" || pm["port"] != uint16(51820) {
		t.Fatalf("awgPeerJSONMap = %+v, want address=198.51.100.1 port=51820", pm)
	}
}

func TestVLESSRotationIsScopedToInbound(t *testing.T) {
	s := &Server{tracker: newSessionTracker(nil)}
	for _, tag := range []string{"a", "b"} {
		c, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		tracked := s.tracker.RoutedConnection(t.Context(), c, adapter.InboundContext{Inbound: tag, User: "alice"}, nil, nil)
		defer func() { _ = tracked.Close() }()
	}
	old := []User{{Key: "alice", UUID: "first"}}
	s.closeRemovedCredentialsLocked("a", "vless", old, old)
	if len(s.tracker.snapshot()["alice"]) != 2 {
		t.Fatal("no-op update disconnected client")
	}
	s.closeRemovedCredentialsLocked("a", "vless", old, []User{{Key: "alice", UUID: "second"}})
	if got := s.tracker.snapshot()["alice"]; len(got) != 1 || got[0].Inbound != "b" {
		t.Fatalf("remaining sessions = %+v", got)
	}
	s.closeRemovedCredentialsLocked("b", "vless", old, []User{{Key: "alice", UUID: "first", Flow: "xtls-rprx-vision"}})
	if len(s.tracker.snapshot()) != 0 {
		t.Fatal("old flow still active")
	}
}

func TestAWGPeerRevocation(t *testing.T) {
	s := &Server{entries: map[string]managedEntry{"wg": {isEndpoint: true}}, awgPeer: make(map[string][]AWGPeer), awgIPs: make(map[string][]awgPrefixOwner)}
	s.tracker = newSessionTracker(s.resolveAWGUser)
	s.tracker.isUserAllowed = s.isUserAllowed
	peer := AWGPeer{PublicKey: "test-peer", UserKey: "slot", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}
	s.setAWGPeersLocked("wg", []AWGPeer{peer})
	open := func() *stubFlowHandle {
		h := new(stubFlowHandle)
		f := s.tracker.RoutedFlow(t.Context(), adapter.InboundContext{Inbound: "wg", Source: M.Socksaddr{Addr: netip.MustParseAddr("192.0.2.1")}, Network: "udp"}, nil, stubOutbound{tag: "out"})
		f.AttachFlow(h)
		return h
	}
	h := open()
	s.setAWGPeersLocked("wg", []AWGPeer{peer})
	if h.closed != 0 {
		t.Fatal("no-op changed session")
	}
	peer.PreSharedKey = "test-psk"
	s.setAWGPeersLocked("wg", []AWGPeer{peer})
	if h.closed != 1 {
		t.Error("PSK change left session open")
	}
	h = open()
	s.setAWGPeersLocked("wg", nil)
	if h.closed != 1 || s.isUserAllowed("wg", "slot") {
		t.Error("removed peer still active")
	}
	if open().closed != 1 {
		t.Error("queued flow admitted after removal")
	}
}
