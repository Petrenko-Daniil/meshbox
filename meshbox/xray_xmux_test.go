//go:build linux && with_utls && with_xhttp

package meshbox_test

// Loopback interoperability and rotation conformance tests for XHTTP XMUX
// connection pooling (PARITY.md #13): verifies hMaxRequestTimes,
// hMaxReusableSecs, cMaxReuseTimes, maxConnections, and maxConcurrency across
// meshbox and Xray v26.11.9 clients and servers, counting TCP accepts and
// active connections on a loopback TCP proxy, ensuring open streams drain
// without loss, old connections close, and goroutines/FDs do not leak.

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

type countingTCPProxy struct {
	addr      string
	accepts   atomic.Int64
	active    atomic.Int64
	closeOnce sync.Once
	closeFn   func()
}

func newCountingTCPProxy(t *testing.T, target string) *countingTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &countingTCPProxy{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	track := func(c net.Conn) {
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()
	}
	untrack := func(c net.Conn) {
		mu.Lock()
		delete(conns, c)
		mu.Unlock()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			cli, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepts.Add(1)
			p.active.Add(1)
			track(cli)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer p.active.Add(-1)
				srv, err := net.DialTimeout("tcp", target, 3*time.Second)
				if err != nil {
					_ = cli.Close()
					untrack(cli)
					return
				}
				track(srv)

				var copyWG sync.WaitGroup
				copyWG.Add(2)
				relay := func(dst, src net.Conn) {
					defer copyWG.Done()
					_, _ = io.Copy(dst, src)
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}
				go relay(srv, cli)
				go relay(cli, srv)
				copyWG.Wait()

				_ = cli.Close()
				_ = srv.Close()
				untrack(cli)
				untrack(srv)
			}()
		}
	}()

	p.closeFn = func() {
		p.closeOnce.Do(func() {
			_ = ln.Close()
			mu.Lock()
			for c := range conns {
				_ = c.Close()
			}
			mu.Unlock()
			wg.Wait()
		})
	}
	t.Cleanup(p.closeFn)
	return p
}

func (p *countingTCPProxy) close() {
	if p.closeFn != nil {
		p.closeFn()
	}
}

func (p *countingTCPProxy) port(t *testing.T) uint16 {
	t.Helper()
	_, portStr, err := net.SplitHostPort(p.addr)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}

func (p *countingTCPProxy) waitActiveLE(t *testing.T, wantMax int64, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		got := p.active.Load()
		if got <= wantMax {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy active TCP connections = %d after %v, want <= %d (total accepts=%d)",
				got, limit, wantMax, p.accepts.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type xmuxTestSpec struct {
	maxConcurrency   string
	maxConnections   string
	cMaxReuseTimes   string
	hMaxRequestTimes string
	hMaxReusableSecs string
}

func (s xmuxTestSpec) toMeshbox() map[string]any {
	m := map[string]any{}
	if s.maxConcurrency != "" {
		m["max_concurrency"] = s.maxConcurrency
	}
	if s.maxConnections != "" {
		m["max_connections"] = s.maxConnections
	}
	if s.cMaxReuseTimes != "" {
		m["c_max_reuse_times"] = s.cMaxReuseTimes
	}
	if s.hMaxRequestTimes != "" {
		m["h_max_request_times"] = s.hMaxRequestTimes
	}
	if s.hMaxReusableSecs != "" {
		m["h_max_reusable_secs"] = s.hMaxReusableSecs
	}
	return m
}

func (s xmuxTestSpec) toXray() map[string]any {
	m := map[string]any{}
	if s.maxConcurrency != "" {
		m["maxConcurrency"] = s.maxConcurrency
	}
	if s.maxConnections != "" {
		m["maxConnections"] = s.maxConnections
	}
	if s.cMaxReuseTimes != "" {
		m["cMaxReuseTimes"] = s.cMaxReuseTimes
	}
	if s.hMaxRequestTimes != "" {
		m["hMaxRequestTimes"] = s.hMaxRequestTimes
	}
	if s.hMaxReusableSecs != "" {
		m["hMaxReusableSecs"] = s.hMaxReusableSecs
	}
	return m
}

func meshboxXHTTPXmuxOutbound(port uint16, uuid, sni, pub, xhttpPath, mode string, xmux xmuxTestSpec, extra map[string]any) map[string]any {
	out := xhttpClientOutbound(port, uuid, sni, pub, xhttpPath, mode)
	tr := out["transport"].(map[string]any)
	tr["xmux"] = xmux.toMeshbox()
	for k, v := range extra {
		tr[k] = v
	}
	return out
}

func xrayXHTTPXmuxOutbound(port uint16, uuid, sni, pub, xhttpPath, mode string, xmux xmuxTestSpec, extra map[string]any) map[string]any {
	out := xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, mode)
	stream := out["streamSettings"].(map[string]any)
	xs := stream["xhttpSettings"].(map[string]any)
	xs["xmux"] = xmux.toXray()
	for k, v := range extra {
		xs[k] = v
	}
	return out
}

// runParallelEchoBatch opens count concurrent SOCKS5 streams, sends/reads size
// bytes on each, and verifies exact echo.
func runParallelEchoBatch(t *testing.T, socks, echoAddr string, count, size int) {
	t.Helper()
	conns := make([]net.Conn, count)
	for i := range conns {
		c, err := socks5Dial(socks, echoAddr)
		if err != nil {
			for j := 0; j < i; j++ {
				_ = conns[j].Close()
			}
			t.Fatalf("socks5Dial[%d]: %v", i, err)
		}
		conns[i] = c
	}
	errs := make(chan error, count)
	for _, c := range conns {
		go func() {
			err := echoTransfer(c, size, 30*time.Second)
			_ = c.Close()
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

// openAndExchange opens a SOCKS5 connection to echoAddr and performs one echo
// chunk, returning the still-open connection.
func openAndExchange(t *testing.T, socks, echoAddr string, size int) net.Conn {
	t.Helper()
	c, err := socks5Dial(socks, echoAddr)
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	if err := echoTransfer(c, size, 15*time.Second); err != nil {
		_ = c.Close()
		t.Fatalf("initial echo: %v", err)
	}
	return c
}

// drainAndCloseEcho writes another chunk on an already-open stream and verifies
// it echoes cleanly without loss before closing.
func drainAndCloseEcho(t *testing.T, c net.Conn, size int) {
	t.Helper()
	defer func() { _ = c.Close() }()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	werr := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		werr <- err
	}()
	got := make([]byte, size)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("drain read: %v", err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("drain write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("drain echo mismatch")
	}
}

func waitClientResourcesSettled(t *testing.T, baseG, baseFD int, srv *meshbox.Server, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		runtime.GC()
		g := runtime.NumGoroutine()
		fd := countOpenFDs(t)
		sessions := 0
		if srv != nil {
			sessions = len(srv.Sessions())
		}
		if sessions == 0 && g <= baseG+4 && fd <= baseFD+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("resources did not settle within %v: goroutines=%d (base=%d), fds=%d (base=%d), sessions=%d",
				limit, g, baseG, fd, baseFD, sessions)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestXrayXHTTPXmuxRotation(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "reality.test"
		uuid      = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
		xhttpPath = "/xh-xmux"
	)

	type serverEndpoint struct {
		name string
		srv  *meshbox.Server
		addr string
		pub  string
	}
	startMeshboxServer := func(t *testing.T) serverEndpoint {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"type": "xhttp",
			"path": xhttpPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		srv, port, pub := startMeshboxVLESSRealityServer(t, "xmux-in", sni, uuid, "", &meshbox.V2RayTransportSpec{Raw: raw})
		return serverEndpoint{
			name: "meshbox-server",
			srv:  srv,
			addr: fmt.Sprintf("127.0.0.1:%d", port),
			pub:  pub,
		}
	}
	startXrayEndpoint := func(t *testing.T) serverEndpoint {
		t.Helper()
		camo := startRealityCamouflageServer(t, sni)
		port := freeTCPPort(t)
		pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
			{port: port, xhttpPath: xhttpPath},
		})
		return serverEndpoint{
			name: "xray-server",
			addr: fmt.Sprintf("127.0.0.1:%d", port),
			pub:  pub,
		}
	}

	type clientHandle struct {
		socks string
		close func()
	}
	startClient := func(t *testing.T, kind string, proxyPort uint16, pub, mode string, xmux xmuxTestSpec, extraMeshbox, extraXray map[string]any) clientHandle {
		t.Helper()
		if kind == "meshbox-client" {
			b, socks := startClientBox(t, meshboxXHTTPXmuxOutbound(proxyPort, uuid, sni, pub, xhttpPath, mode, xmux, extraMeshbox))
			return clientHandle{socks: socks, close: func() { _ = b.Close() }}
		}
		x := startXrayClient(t, bin, xrayXHTTPXmuxOutbound(proxyPort, uuid, sni, pub, xhttpPath, mode, xmux, extraXray))
		return clientHandle{socks: x.socks, close: x.kill}
	}

	servers := []func(*testing.T) serverEndpoint{startMeshboxServer, startXrayEndpoint}
	clients := []string{"meshbox-client", "xray-client"}

	for _, startSrv := range servers {
		srv := startSrv(t)
		t.Run(srv.name, func(t *testing.T) {
			echo := newCountingEcho(t)

			for _, cliKind := range clients {
				t.Run(cliKind, func(t *testing.T) {
					t.Run("hMaxRequestTimes-stream-one", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						proxy := newCountingTCPProxy(t, srv.addr)
						cli := startClient(t, cliKind, proxy.port(t), srv.pub, "stream-one", xmuxTestSpec{
							maxConnections:   "1",
							hMaxRequestTimes: "2",
						}, nil, nil)

						// Open 2 concurrent streams on conn #1 (2 HTTP requests total).
						s1 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						s2 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 1 {
							_ = s1.Close()
							_ = s2.Close()
							t.Fatalf("accepts after 2 streams = %d, want 1", got)
						}

						// 3rd stream exhausts hMaxRequestTimes=2 -> rotates to conn #2 while s1/s2 remain open.
						s3 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 2 {
							_ = s1.Close()
							_ = s2.Close()
							_ = s3.Close()
							t.Fatalf("accepts after rotation = %d, want 2", got)
						}

						// Existing open streams s1 and s2 must drain without loss.
						drainAndCloseEcho(t, s1, 32<<10)
						drainAndCloseEcho(t, s2, 32<<10)
						if cliKind == "meshbox-client" {
							// Once all streams on retired conn #1 close, conn #1 must close (only conn #2 remains).
							proxy.waitActiveLE(t, 1, 5*time.Second)
						}

						// Parallel batch further rotates connections.
						runParallelEchoBatch(t, cli.socks, echo.addr, 4, 32<<10)
						drainAndCloseEcho(t, s3, 16<<10)
						if cliKind == "meshbox-client" {
							proxy.waitActiveLE(t, 1, 5*time.Second)
						}
						if accepts := proxy.accepts.Load(); accepts < 3 {
							t.Fatalf("total accepts after parallel batch = %d, want >= 3", accepts)
						}
						t.Logf("hMaxRequestTimes(stream-one): accepts=%d active_before_close=%d", proxy.accepts.Load(), proxy.active.Load())

						cli.close()
						proxy.waitActiveLE(t, 0, 5*time.Second)
						echo.waitActive(t, 0, 5*time.Second)
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})

					t.Run("hMaxRequestTimes-stream-up", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						iters := 5
						if cliKind == "xray-client" {
							iters = 1
						}
						for iter := range iters {
							proxy := newCountingTCPProxy(t, srv.addr)
							cli := startClient(t, cliKind, proxy.port(t), srv.pub, "stream-up", xmuxTestSpec{
								maxConnections:   "1",
								hMaxRequestTimes: "4",
							}, nil, nil)

							// stream-up uses 2 HTTP requests per stream (1 GET + 1 POST).
							// 2 concurrent streams = 4 requests -> 3rd stream rotates.
							s1 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
							s2 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
							if got := proxy.accepts.Load(); got != 1 {
								_ = s1.Close()
								_ = s2.Close()
								t.Fatalf("iter %d: accepts after 2 stream-up streams = %d, want 1", iter, got)
							}
							s3 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
							if got := proxy.accepts.Load(); got != 2 {
								_ = s1.Close()
								_ = s2.Close()
								_ = s3.Close()
								t.Fatalf("iter %d: accepts after rotation = %d, want 2", iter, got)
							}
							drainAndCloseEcho(t, s1, 16<<10)
							drainAndCloseEcho(t, s2, 16<<10)
							if cliKind == "meshbox-client" {
								proxy.waitActiveLE(t, 1, 3*time.Second)
							}
							drainAndCloseEcho(t, s3, 16<<10)
							t.Logf("hMaxRequestTimes(stream-up) iter=%d: accepts=%d active_before_close=%d", iter, proxy.accepts.Load(), proxy.active.Load())
							cli.close()
							proxy.waitActiveLE(t, 0, 5*time.Second)
							proxy.close()
							echo.waitActive(t, 0, 5*time.Second)
						}
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})

					t.Run("hMaxRequestTimes-packet-up", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						proxy := newCountingTCPProxy(t, srv.addr)
						extraM := map[string]any{"sc_max_each_post_bytes": "1024", "sc_min_posts_interval_ms": "0"}
						extraX := map[string]any{"scMaxEachPostBytes": "1024", "scMinPostsIntervalMs": "0"}
						cli := startClient(t, cliKind, proxy.port(t), srv.pub, "packet-up", xmuxTestSpec{
							maxConnections:   "1",
							hMaxRequestTimes: "3",
						}, extraM, extraX)

						// One packet-up stream sending >3 KiB issues 1 GET + >=3 POSTs (>=4 HTTP requests),
						// exhausting hMaxRequestTimes=3. Meshbox binds one pooled conn per stream and
						// rotates on the next stream; Xray v26.11.9 rotates mid-stream across POSTs.
						s1 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if cliKind == "meshbox-client" {
							if got := proxy.accepts.Load(); got != 1 {
								_ = s1.Close()
								t.Fatalf("accepts on first packet-up stream = %d, want 1", got)
							}
						}
						s2 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got < 2 {
							_ = s1.Close()
							_ = s2.Close()
							t.Fatalf("accepts after packet-up request limit = %d, want >= 2", got)
						}
						drainAndCloseEcho(t, s1, 4<<10)
						drainAndCloseEcho(t, s2, 4<<10)
						if cliKind == "meshbox-client" {
							proxy.waitActiveLE(t, 1, 5*time.Second)
						}
						t.Logf("hMaxRequestTimes(packet-up): accepts=%d active_before_close=%d", proxy.accepts.Load(), proxy.active.Load())

						cli.close()
						proxy.waitActiveLE(t, 0, 5*time.Second)
						echo.waitActive(t, 0, 5*time.Second)
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})

					t.Run("hMaxReusableSecs", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						proxy := newCountingTCPProxy(t, srv.addr)
						cli := startClient(t, cliKind, proxy.port(t), srv.pub, "stream-one", xmuxTestSpec{
							maxConnections:   "1",
							hMaxReusableSecs: "1",
						}, nil, nil)

						s1 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 1 {
							_ = s1.Close()
							t.Fatalf("accepts initially = %d, want 1", got)
						}
						time.Sleep(1200 * time.Millisecond)

						// Connection #1 expired -> s2 must open conn #2, while s1 stays alive on conn #1.
						s2 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 2 {
							_ = s1.Close()
							_ = s2.Close()
							t.Fatalf("accepts after hMaxReusableSecs = %d, want 2", got)
						}

						drainAndCloseEcho(t, s1, 32<<10)
						if cliKind == "meshbox-client" {
							proxy.waitActiveLE(t, 1, 5*time.Second)
						}
						drainAndCloseEcho(t, s2, 16<<10)
						t.Logf("hMaxReusableSecs: accepts=%d active_before_close=%d", proxy.accepts.Load(), proxy.active.Load())

						cli.close()
						proxy.waitActiveLE(t, 0, 5*time.Second)
						echo.waitActive(t, 0, 5*time.Second)
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})

					t.Run("cMaxReuseTimes", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						proxy := newCountingTCPProxy(t, srv.addr)
						cli := startClient(t, cliKind, proxy.port(t), srv.pub, "stream-one", xmuxTestSpec{
							maxConnections: "1",
							cMaxReuseTimes: "2",
						}, nil, nil)

						s1 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						s2 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 1 {
							_ = s1.Close()
							_ = s2.Close()
							t.Fatalf("accepts after 2 reuses = %d, want 1", got)
						}

						s3 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 2 {
							_ = s1.Close()
							_ = s2.Close()
							_ = s3.Close()
							t.Fatalf("accepts on 3rd stream = %d, want 2", got)
						}

						drainAndCloseEcho(t, s1, 16<<10)
						drainAndCloseEcho(t, s2, 16<<10)
						if cliKind == "meshbox-client" {
							proxy.waitActiveLE(t, 1, 5*time.Second)
						}

						s4 := openAndExchange(t, cli.socks, echo.addr, 4<<10)
						if got := proxy.accepts.Load(); got != 2 {
							_ = s3.Close()
							_ = s4.Close()
							t.Fatalf("accepts on 4th stream = %d, want 2", got)
						}
						drainAndCloseEcho(t, s3, 16<<10)
						drainAndCloseEcho(t, s4, 16<<10)
						t.Logf("cMaxReuseTimes: accepts=%d active_before_close=%d", proxy.accepts.Load(), proxy.active.Load())

						cli.close()
						proxy.waitActiveLE(t, 0, 5*time.Second)
						echo.waitActive(t, 0, 5*time.Second)
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})

					t.Run("maxConnections", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						proxy := newCountingTCPProxy(t, srv.addr)
						cli := startClient(t, cliKind, proxy.port(t), srv.pub, "stream-one", xmuxTestSpec{
							maxConnections: "2",
						}, nil, nil)

						runParallelEchoBatch(t, cli.socks, echo.addr, 6, 32<<10)
						if got := proxy.accepts.Load(); got != 2 {
							t.Fatalf("maxConnections=2 parallel accepts = %d, want 2", got)
						}
						proxy.waitActiveLE(t, 2, 5*time.Second)
						t.Logf("maxConnections=2: accepts=%d active=%d", proxy.accepts.Load(), proxy.active.Load())

						cli.close()
						proxy.waitActiveLE(t, 0, 5*time.Second)
						echo.waitActive(t, 0, 5*time.Second)
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})

					t.Run("maxConcurrency", func(t *testing.T) {
						runtime.GC()
						baseG := runtime.NumGoroutine()
						baseFD := countOpenFDs(t)
						proxy := newCountingTCPProxy(t, srv.addr)
						cli := startClient(t, cliKind, proxy.port(t), srv.pub, "stream-one", xmuxTestSpec{
							maxConcurrency: "2",
						}, nil, nil)

						// Hold 6 streams open simultaneously; with maxConcurrency=2 at least 3 TCP conns are needed.
						held := make([]net.Conn, 6)
						for i := range held {
							held[i] = openAndExchange(t, cli.socks, echo.addr, 4<<10)
						}
						if got := proxy.accepts.Load(); got < 3 {
							for _, c := range held {
								_ = c.Close()
							}
							t.Fatalf("maxConcurrency=2 with 6 concurrent streams: accepts = %d, want >= 3", got)
						}
						var wg sync.WaitGroup
						for _, c := range held {
							wg.Add(1)
							go func() {
								defer wg.Done()
								drainAndCloseEcho(t, c, 32<<10)
							}()
						}
						wg.Wait()
						t.Logf("maxConcurrency=2: accepts=%d active_before_close=%d", proxy.accepts.Load(), proxy.active.Load())

						cli.close()
						proxy.waitActiveLE(t, 0, 5*time.Second)
						echo.waitActive(t, 0, 5*time.Second)
						if cliKind == "meshbox-client" {
							waitClientResourcesSettled(t, baseG, baseFD, srv.srv, 5*time.Second)
						}
					})
				})
			}
		})
	}
}
