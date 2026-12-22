package meshbox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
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
