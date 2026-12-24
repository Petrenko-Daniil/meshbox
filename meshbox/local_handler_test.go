package meshbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func startLocalHandlerServer(t *testing.T, rejectCIDR string) (*meshbox.Server, string) {
	t.Helper()
	port := freeTCPPort(t)
	var rules []any
	if rejectCIDR != "" {
		rules = append(rules, map[string]any{
			"ip_cidr": []string{rejectCIDR},
			"action":  "reject",
		})
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": rules,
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
	return srv, fmt.Sprintf("127.0.0.1:%d", port)
}

func TestLocalHandlerInterceptsTCPAndRoutesRest(t *testing.T) {
	const sinkIP = "198.51.100.42"
	const sinkPort uint16 = 18490
	srv, proxy := startLocalHandlerServer(t, "198.51.100.0/24")
	echo := startEchoTCP(t)

	var seen atomic.Value
	unreg, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Name:  "probe-sink",
		Match: meshbox.MatchDestination(netip.MustParsePrefix(sinkIP+"/32"), sinkPort),
		Conn: func(_ context.Context, conn net.Conn, meta meshbox.LocalRouteMeta) error {
			seen.Store(meta)
			_, err := io.WriteString(conn, "in-process-ok")
			return err
		},
	})
	if err != nil {
		t.Fatalf("RegisterLocalHandler: %v", err)
	}
	defer unreg()

	// Matching traffic is served in-process even though the route table rejects 198.51.100.0/24.
	c, err := socks5Dial(proxy, fmt.Sprintf("%s:%d", sinkIP, sinkPort))
	if err != nil {
		t.Fatalf("dial sink: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil {
		t.Fatalf("read sink: %v", err)
	}
	if string(got) != "in-process-ok" {
		t.Fatalf("sink body = %q, want %q", string(got), "in-process-ok")
	}
	meta, ok := seen.Load().(meshbox.LocalRouteMeta)
	if !ok {
		t.Fatal("handler metadata was not recorded")
	}
	if meta.Inbound != "in" || meta.Network != N.NetworkTCP || meta.Destination != netip.MustParseAddrPort(fmt.Sprintf("%s:%d", sinkIP, sinkPort)) {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	// Non-matching destination routes normally via direct.
	normal, err := socks5Dial(proxy, echo)
	if err != nil {
		t.Fatalf("dial echo: %v", err)
	}
	if err := echoRoundTrip(normal); err != nil {
		t.Fatalf("echo round-trip: %v", err)
	}
	_ = normal.Close()

	// Same IP, different port does not match and is rejected by the route rule.
	miss, err := socks5Dial(proxy, fmt.Sprintf("%s:%d", sinkIP, sinkPort+1))
	if err == nil {
		_ = miss.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		n, rerr := miss.Read(buf)
		_ = miss.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("expected non-matching port to be rejected, got n=%d err=%v", n, rerr)
		}
	}

	// Replacing route rules live does not remove registered local handlers.
	rejectRule, err := json.Marshal(map[string]any{
		"ip_cidr": []string{"198.51.100.0/24"},
		"action":  "reject",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ApplyRouting(meshbox.RoutingUpdate{Rules: []json.RawMessage{rejectRule}}); err != nil {
		t.Fatalf("ApplyRouting: %v", err)
	}
	after, err := socks5Dial(proxy, fmt.Sprintf("%s:%d", sinkIP, sinkPort))
	if err != nil {
		t.Fatalf("dial sink after ApplyRouting: %v", err)
	}
	_ = after.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err = io.ReadAll(after)
	_ = after.Close()
	if err != nil || string(got) != "in-process-ok" {
		t.Fatalf("sink after ApplyRouting = %q, err=%v", string(got), err)
	}

	// Unregistering stops interception (idempotent on repeat calls).
	unreg()
	unreg()
	afterUnreg, err := socks5Dial(proxy, fmt.Sprintf("%s:%d", sinkIP, sinkPort))
	if err == nil {
		_ = afterUnreg.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 1)
		n, rerr := afterUnreg.Read(b)
		_ = afterUnreg.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("expected sink to be rejected after unregister, got n=%d err=%v", n, rerr)
		}
	}
}

type chanListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

type notifyCloseConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

func TestLocalHandlerHTTPProbeSinkNoHostSocket(t *testing.T) {
	// Pick a loopback port that has no listening socket bound.
	sinkPort := freeTCPPort(t)
	sinkAddr := fmt.Sprintf("127.0.0.1:%d", sinkPort)
	if c, err := net.DialTimeout("tcp", sinkAddr, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected no host socket listening on %s", sinkAddr)
	}

	srv, proxy := startLocalHandlerServer(t, "127.0.0.0/8")

	ln := newChanListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(sinkPort)})
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "pong")
	})
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = httpSrv.Close()
	})

	unreg, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Name:  "http-probe-sink",
		Match: meshbox.MatchDestination(netip.MustParsePrefix("127.0.0.1/32"), sinkPort),
		Conn: func(_ context.Context, conn net.Conn, _ meshbox.LocalRouteMeta) error {
			nc := &notifyCloseConn{Conn: conn, done: make(chan struct{})}
			select {
			case ln.conns <- nc:
			case <-ln.closed:
				return net.ErrClosed
			}
			select {
			case <-nc.done:
			case <-ln.closed:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RegisterLocalHandler: %v", err)
	}
	defer unreg()

	// Still no host socket bound directly on sinkAddr.
	if c, err := net.DialTimeout("tcp", sinkAddr, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("unexpected host socket bound on %s", sinkAddr)
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return socks5Dial(proxy, addr)
			},
		},
	}

	resp, err := client.Get("http://" + sinkAddr + "/ping")
	if err != nil {
		t.Fatalf("GET /ping: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "pong" {
		t.Fatalf("GET /ping = %d %q, want 200 %q", resp.StatusCode, string(body), "pong")
	}

	resp, err = client.Get("http://" + sinkAddr + "/generate_204")
	if err != nil {
		t.Fatalf("GET /generate_204: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("GET /generate_204 status = %d, want 204", resp.StatusCode)
	}
}

type pipePacketConn struct {
	in     chan packetMsg
	out    chan packetMsg
	closed chan struct{}
	once   sync.Once
}

type packetMsg struct {
	data []byte
	dest M.Socksaddr
}

func newPipePacketConn() (*pipePacketConn, *pipePacketConn) {
	a := make(chan packetMsg, 4)
	b := make(chan packetMsg, 4)
	return &pipePacketConn{in: a, out: b, closed: make(chan struct{})},
		&pipePacketConn{in: b, out: a, closed: make(chan struct{})}
}

func (c *pipePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case m := <-c.in:
		_, err := buffer.Write(m.data)
		return m.dest, err
	case <-c.closed:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func (c *pipePacketConn) WritePacket(buffer *buf.Buffer, dest M.Socksaddr) error {
	defer buffer.Release()
	cp := append([]byte(nil), buffer.Bytes()...)
	select {
	case c.out <- packetMsg{data: cp, dest: dest}:
		return nil
	case <-c.closed:
		return net.ErrClosed
	}
}

func (c *pipePacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *pipePacketConn) LocalAddr() net.Addr                    { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *pipePacketConn) SetDeadline(time.Time) error            { return nil }
func (c *pipePacketConn) SetReadDeadline(time.Time) error        { return nil }
func (c *pipePacketConn) SetWriteDeadline(time.Time) error       { return nil }
func (c *pipePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, errors.New("unused") }
func (c *pipePacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, errors.New("unused") }

func TestLocalHandlerUDPAndOriginDestination(t *testing.T) {
	srv, _ := startLocalHandlerServer(t, "192.0.2.0/24")
	overlayAP := netip.MustParseAddrPort("192.0.2.5:19000")

	unreg, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Name:  "udp-sink",
		Match: meshbox.MatchDestination(netip.MustParsePrefix("192.0.2.5/32"), 19000),
		Packet: func(_ context.Context, conn N.PacketConn, _ meshbox.LocalRouteMeta) error {
			b := buf.NewPacket()
			dest, err := conn.ReadPacket(b)
			if err != nil {
				b.Release()
				return err
			}
			return conn.WritePacket(b, dest)
		},
	})
	if err != nil {
		t.Fatalf("RegisterLocalHandler: %v", err)
	}
	defer unreg()

	serverPC, clientPC := newPipePacketConn()
	defer func() { _ = clientPC.Close() }()

	done := make(chan error, 1)
	md := adapter.InboundContext{
		Inbound:           "wg-overlay",
		InboundType:       "wireguard",
		Destination:       M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 19000),
		OriginDestination: M.SocksaddrFromNetIP(overlayAP),
	}
	srv.Box().Router().RoutePacketConnectionEx(context.Background(), serverPC, md, func(err error) {
		done <- err
	})

	tx := buf.NewPacket()
	_, _ = tx.Write([]byte("udp-probe"))
	if err := clientPC.WritePacket(tx, M.SocksaddrFromNetIP(overlayAP)); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	rx := buf.NewPacket()
	defer rx.Release()
	if _, err := clientPC.ReadPacket(rx); err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if got := string(rx.Bytes()); got != "udp-probe" {
		t.Fatalf("UDP echo = %q, want %q", got, "udp-probe")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("onClose err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet handler onClose")
	}
}

func TestLocalHandlerValidation(t *testing.T) {
	var nilBox *meshbox.Box
	if _, err := nilBox.RegisterLocalHandler(meshbox.LocalRouteHandler{
		Match: meshbox.MatchDestination(netip.Prefix{}, 80),
		Conn:  func(context.Context, net.Conn, meshbox.LocalRouteMeta) error { return nil },
	}); err == nil {
		t.Fatal("expected error for nil box")
	}

	srv, _ := startLocalHandlerServer(t, "")
	if _, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Conn: func(context.Context, net.Conn, meshbox.LocalRouteMeta) error { return nil },
	}); err == nil {
		t.Fatal("expected error for nil Match")
	}
	if _, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Match: meshbox.MatchDestination(netip.Prefix{}, 80),
	}); err == nil {
		t.Fatal("expected error when both Conn and Packet are nil")
	}
}

func TestLocalHandlerConcurrentRegisterAndTraffic(t *testing.T) {
	const sinkIP = "198.51.100.77"
	const sinkPort uint16 = 18495
	srv, proxy := startLocalHandlerServer(t, "198.51.100.0/24")

	var writersWG, readersWG sync.WaitGroup
	stop := make(chan struct{})

	for range 4 {
		writersWG.Add(1)
		go func() {
			defer writersWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
					unreg, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
						Name:  "race-sink",
						Match: meshbox.MatchDestination(netip.MustParsePrefix(sinkIP+"/32"), sinkPort),
						Conn: func(_ context.Context, conn net.Conn, _ meshbox.LocalRouteMeta) error {
							_, err := io.WriteString(conn, "ok")
							return err
						},
					})
					if err != nil {
						t.Errorf("RegisterLocalHandler: %v", err)
						return
					}
					time.Sleep(time.Millisecond)
					unreg()
				}
			}
		}()
	}

	var hits atomic.Int32
	for range 4 {
		readersWG.Add(1)
		go func() {
			defer readersWG.Done()
			target := fmt.Sprintf("%s:%d", sinkIP, sinkPort)
			for range 25 {
				c, err := socks5Dial(proxy, target)
				if err != nil {
					continue
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				b, err := io.ReadAll(c)
				_ = c.Close()
				if err == nil && string(b) == "ok" {
					hits.Add(1)
				}
			}
		}()
	}

	readersWG.Wait()
	close(stop)
	writersWG.Wait()
	_ = hits.Load()
}
