//go:build linux && with_utls && with_xhttp

package meshbox_test

// Half-close conformance, bounded-lifetime, leak, and teardown tests for
// VLESS+REALITY/TCP (plain and xtls-rprx-vision) and VLESS+XHTTP.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/route"
	"meshvpn.local/engine/meshbox"
)

const (
	hcSNI       = "reality.test"
	hcUUID      = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
	hcUserKey   = "uid_1:d1"
	hcXHTTPPath = "/xh-hc"
)

type halfCloseTransport struct {
	name      string
	flow      string
	xhttpMode string
	tlsMode   string
	alpn      []string
}

func startHalfCloseMeshboxPair(t *testing.T, tr halfCloseTransport, certPEM, keyPEM string) (*meshbox.Server, string, string) {
	t.Helper()
	var port uint16
	var pub string
	if tr.xhttpMode == "" {
		var srv *meshbox.Server
		srv, port, pub = startMeshboxVLESSRealityServer(t, "hc-"+tr.name, hcSNI, hcUUID, tr.flow, nil)
		_, socks := startClientBox(t, vlessClientOutbound(port, hcUUID, tr.flow, hcSNI, pub))
		return srv, "hc-" + tr.name, socks
	}
	port, pub = startMeshboxXHTTPServer(t, tr.tlsMode, certPEM, keyPEM, hcSNI, hcUUID, hcXHTTPPath, tr.xhttpMode)
	_, socks := startClientBox(t, meshboxXHTTPClientOutbound(port, tr.tlsMode, certPEM, hcSNI, pub, hcUUID, hcXHTTPPath, tr.xhttpMode, tr.alpn))
	return nil, "", socks
}

// verifyHalfCloseDelivered sends payload, calls CloseWrite on the client
// socket, and asserts the target's EOF-triggered reply arrives intact before EOF.
func verifyHalfCloseDelivered(t *testing.T, socks, target string, payload []byte) {
	t.Helper()
	c, err := socks5Dial(socks, target)
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	defer func() { _ = c.Close() }()

	tc, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("socks conn %T does not support CloseWrite", c)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if len(payload) > 0 {
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
	}
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read after CloseWrite: %v (got=%d bytes)", err, len(got))
	}
	want := append([]byte("reply:"), payload...)
	if !bytes.Equal(got, want) {
		t.Fatalf("reply mismatch after CloseWrite: got %d bytes (%q), want %d bytes (%q)", len(got), previewBytes(got), len(want), previewBytes(want))
	}
}

func previewBytes(b []byte) []byte {
	if len(b) <= 64 {
		return b
	}
	return b[:64]
}

// verifyHalfCloseZeroByteReply verifies delivery when the target observes EOF
// and closes immediately with zero bytes of response.
func verifyHalfCloseZeroByteReply(t *testing.T, socks string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	c, err := socks5Dial(socks, ln.Addr().String())
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	tc := c.(interface{ CloseWrite() error })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read zero-byte reply after CloseWrite: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %q, want empty reply", got)
	}
}

// verifyVisionDirectHalfClose exercises Vision after switching into
// directWrite/directRead mode on an inner TLS 1.3 connection.
func verifyVisionDirectHalfClose(t *testing.T, socks, certPEM, keyPEM string) {
	t.Helper()
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		req, err := io.ReadAll(c)
		if err != nil {
			return
		}
		_, _ = c.Write(append([]byte("tls-reply:"), req...))
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	socksConn, err := socks5Dial(socks, ln.Addr().String())
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	defer func() { _ = socksConn.Close() }()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(certPEM)) {
		t.Fatal("failed to parse certPEM")
	}
	tlsConn := tls.Client(socksConn, &tls.Config{
		ServerName: hcSNI,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("inner TLS handshake: %v", err)
	}
	// First inner AppData record flips Vision to directWrite; second goes raw.
	if _, err := tlsConn.Write([]byte("part1-")); err != nil {
		t.Fatalf("inner TLS write 1: %v", err)
	}
	if _, err := tlsConn.Write([]byte("part2")); err != nil {
		t.Fatalf("inner TLS write 2: %v", err)
	}
	if err := tlsConn.CloseWrite(); err != nil {
		t.Fatalf("inner TLS CloseWrite: %v", err)
	}
	if tc, ok := socksConn.(interface{ CloseWrite() error }); ok {
		if err := tc.CloseWrite(); err != nil {
			t.Fatalf("socks CloseWrite: %v", err)
		}
	}
	got, err := io.ReadAll(tlsConn)
	if err != nil {
		t.Fatalf("inner TLS ReadAll after CloseWrite: %v", err)
	}
	const want = "tls-reply:part1-part2"
	if string(got) != want {
		t.Fatalf("inner TLS reply = %q, want %q", got, want)
	}
}

// verifyServerFirstHalfClose verifies that when the target closes its write
// half first (with an optional banner before CloseWrite), the client reads EOF
// while still able to send upload data and have the target read it before EOF.
func verifyServerFirstHalfClose(t *testing.T, socks string, banner []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targetGot := make(chan []byte, 1)
	targetErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			targetErr <- err
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if len(banner) > 0 {
			if _, err := c.Write(banner); err != nil {
				targetErr <- err
				return
			}
		}
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			targetErr <- err
			return
		}
		up, err := io.ReadAll(c)
		if err != nil {
			targetErr <- err
			return
		}
		targetGot <- up
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	c, err := socks5Dial(socks, ln.Addr().String())
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	gotBanner, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("client ReadAll server-first EOF: %v", err)
	}
	if !bytes.Equal(gotBanner, banner) {
		t.Fatalf("client banner = %q, want %q", gotBanner, banner)
	}

	upload := []byte("client-upload-after-server-eof")
	if _, err := c.Write(upload); err != nil {
		t.Fatalf("client Write after server EOF: %v", err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	select {
	case got := <-targetGot:
		if !bytes.Equal(got, upload) {
			t.Fatalf("target upload = %q, want %q", got, upload)
		}
	case err := <-targetErr:
		t.Fatalf("target error: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for target to receive upload after server-first EOF")
	}
}

func TestHalfCloseDelivery(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedCertPEM(t, hcSNI)
	hcTarget := startHalfCloseServer(t)

	t.Run("reality-plain", func(t *testing.T) {
		_, _, socks := startHalfCloseMeshboxPair(t, halfCloseTransport{name: "plain"}, certPEM, keyPEM)
		t.Run("small", func(t *testing.T) {
			verifyHalfCloseDelivered(t, socks, hcTarget, []byte("half-close-plain"))
		})
		t.Run("empty-upload", func(t *testing.T) {
			verifyHalfCloseDelivered(t, socks, hcTarget, nil)
		})
		t.Run("large-reply", func(t *testing.T) {
			verifyHalfCloseDelivered(t, socks, hcTarget, bytes.Repeat([]byte("R"), 256<<10))
		})
		t.Run("zero-byte-reply", func(t *testing.T) {
			verifyHalfCloseZeroByteReply(t, socks)
		})
		t.Run("server-first-banner", func(t *testing.T) {
			verifyServerFirstHalfClose(t, socks, []byte("server-banner-first"))
		})
		t.Run("server-first-zero-byte", func(t *testing.T) {
			verifyServerFirstHalfClose(t, socks, nil)
		})
	})

	t.Run("reality-vision", func(t *testing.T) {
		_, _, socks := startHalfCloseMeshboxPair(t, halfCloseTransport{name: "vision", flow: "xtls-rprx-vision"}, certPEM, keyPEM)
		t.Run("small", func(t *testing.T) {
			verifyHalfCloseDelivered(t, socks, hcTarget, []byte("half-close-vision"))
		})
		t.Run("empty-upload", func(t *testing.T) {
			verifyHalfCloseDelivered(t, socks, hcTarget, nil)
		})
		t.Run("large-reply", func(t *testing.T) {
			verifyHalfCloseDelivered(t, socks, hcTarget, bytes.Repeat([]byte("V"), 256<<10))
		})
		t.Run("zero-byte-reply", func(t *testing.T) {
			verifyHalfCloseZeroByteReply(t, socks)
		})
		t.Run("server-first-banner", func(t *testing.T) {
			verifyServerFirstHalfClose(t, socks, []byte("vision-server-banner"))
		})
		t.Run("server-first-zero-byte", func(t *testing.T) {
			verifyServerFirstHalfClose(t, socks, nil)
		})
		t.Run("tls-in-tls-direct", func(t *testing.T) {
			verifyVisionDirectHalfClose(t, socks, certPEM, keyPEM)
		})
	})

	for _, mode := range []string{"stream-up", "stream-one"} {
		t.Run("xhttp-"+mode, func(t *testing.T) {
			cases := []halfCloseTransport{
				{name: "h1-cleartext", xhttpMode: mode, tlsMode: "none"},
				{name: "h1-tls", xhttpMode: mode, tlsMode: "tls", alpn: []string{"http/1.1"}},
				{name: "h2-tls", xhttpMode: mode, tlsMode: "tls", alpn: []string{"h2"}},
				{name: "h2-reality", xhttpMode: mode, tlsMode: "reality"},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					_, _, socks := startHalfCloseMeshboxPair(t, tc, certPEM, keyPEM)
					verifyHalfCloseDelivered(t, socks, hcTarget, []byte("half-close-"+tc.name))
					verifyHalfCloseDelivered(t, socks, hcTarget, nil)
					verifyHalfCloseDelivered(t, socks, hcTarget, bytes.Repeat([]byte("X"), 128<<10))
					verifyHalfCloseZeroByteReply(t, socks)
				})
			}
		})
	}

	// packet-up has no framing, FIN flag, or EOF sentinel in its wire format:
	// each write is an independent POST <path>/<session>/<seq>, and empty
	// packets are ignored rather than treated as EOF. CloseWrite therefore
	// falls back to Close() and drops the session without hanging.
	t.Run("xhttp-packet-up-unsupported", func(t *testing.T) {
		for _, tc := range []halfCloseTransport{
			{name: "h1-tls", xhttpMode: "packet-up", tlsMode: "tls", alpn: []string{"http/1.1"}},
			{name: "h2-reality", xhttpMode: "packet-up", tlsMode: "reality"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, _, socks := startHalfCloseMeshboxPair(t, tc, certPEM, keyPEM)
				verifyClientHalfCloseUnsupported(t, socks, hcTarget)
			})
		}
	})
}

func TestHalfCloseXrayCompatibility(t *testing.T) {
	bin := xrayBinary(t)
	hcTarget := startHalfCloseServer(t)

	for _, tc := range []struct {
		name string
		flow string
	}{
		{name: "plain", flow: ""},
		{name: "vision", flow: "xtls-rprx-vision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("meshbox-client-to-xray-server", func(t *testing.T) {
				camo := startRealityCamouflageServer(t, hcSNI)
				port := freeTCPPort(t)
				pub := startXrayServer(t, bin, hcUUID, hcSNI, camo, []xrayInbound{
					{port: port, flow: tc.flow},
				})
				_, socks := startClientBox(t, vlessClientOutbound(port, hcUUID, tc.flow, hcSNI, pub))
				verifyClientHalfCloseOutcome(t, socks, hcTarget, false)
			})

			t.Run("xray-client-to-meshbox-server", func(t *testing.T) {
				_, port, pub := startMeshboxVLESSRealityServer(t, "xray-hc-"+tc.name, hcSNI, hcUUID, tc.flow, nil)
				x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, hcUUID, tc.flow, hcSNI, pub, "", ""))
				verifyClientHalfCloseOutcome(t, x.socks, hcTarget, false)
			})
		})
	}
}

// verifyClientHalfCloseOutcome checks half-close against Xray, asserting either
// full delivery (wantReply=true) or fast close without hanging (wantReply=false).
func verifyClientHalfCloseOutcome(t *testing.T, socks, target string, wantReply bool) {
	t.Helper()
	if wantReply {
		verifyHalfCloseDelivered(t, socks, target, []byte("half-close-payload"))
		return
	}
	verifyClientHalfCloseUnsupported(t, socks, target)
}

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func waitBaseline(t *testing.T, baseG, baseFD int, srv *meshbox.Server, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		runtime.GC()
		g := runtime.NumGoroutine()
		fd := countOpenFDs(t)
		sessions := len(srv.Sessions())
		if sessions == 0 && g <= baseG+2 && fd <= baseFD+2 {
			return
		}
		if time.Now().After(deadline) {
			var gbuf bytes.Buffer
			_ = pprof.Lookup("goroutine").WriteTo(&gbuf, 1)
			t.Fatalf("resources did not return to baseline within %v: goroutines=%d (base=%d), fds=%d (base=%d), sessions=%d\n%s",
				limit, g, baseG, fd, baseFD, sessions, gbuf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// startSilentTarget accepts connections, reads until EOF (or error), notifies
// gotEOF, and holds accepted sockets open until stop or test cleanup.
func startSilentTarget(t *testing.T) (addr string, gotEOF chan net.Conn, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gotEOF = make(chan net.Conn, 32)
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(io.Discard, c)
				select {
				case gotEOF <- c:
				default:
				}
			}()
		}
	}()
	stop = func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		mu.Unlock()
		wg.Wait()
	}
	t.Cleanup(stop)
	return ln.Addr().String(), gotEOF, stop
}

// startPartialHangTarget reads until EOF, writes a partial prefix, and holds
// the accepted socket open without sending more or closing until stop or cleanup.
func startPartialHangTarget(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(io.Discard, c)
				_, _ = c.Write([]byte("partial-"))
			}()
		}
	}()
	stop = func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		mu.Unlock()
		wg.Wait()
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

func startHalfCloseTargetAndServer(t *testing.T, flow string, xhttpMode string) (*meshbox.Server, string, string) {
	t.Helper()
	hsHost, hsPort := startRealityCamouflage(t, hcSNI)
	priv, pub := generateRealityKeys(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	spec := vlessRealitySpec("hc-srv", hsHost, hsPort, hcSNI, priv, []meshbox.User{
		{Key: hcUserKey, UUID: hcUUID, Flow: flow},
	})
	var out map[string]any
	if xhttpMode != "" {
		spec.Transport = &meshbox.V2RayTransportSpec{
			Raw: []byte(fmt.Sprintf(`{"type":"xhttp","path":%q,"mode":%q}`, hcXHTTPPath, xhttpMode)),
		}
	}
	if err := srv.UpsertInbound(spec); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("hc-srv")
	if err != nil {
		t.Fatal(err)
	}
	waitTCPPort(t, port, "")
	if xhttpMode != "" {
		out = xhttpClientOutbound(port, hcUUID, hcSNI, pub, hcXHTTPPath, xhttpMode)
	} else {
		out = vlessClientOutbound(port, hcUUID, flow, hcSNI, pub)
	}
	_, socks := startClientBox(t, out)
	return srv, "hc-srv", socks
}

func TestHalfCloseKillSessionsAndRemoveUser(t *testing.T) {
	cases := []struct {
		name      string
		flow      string
		xhttpMode string
	}{
		{name: "reality-plain"},
		{name: "reality-vision", flow: "xtls-rprx-vision"},
		{name: "xhttp-stream-up", xhttpMode: "stream-up"},
		{name: "xhttp-stream-one", xhttpMode: "stream-one"},
		{name: "xhttp-auto-reality", xhttpMode: "auto"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, op := range []string{"KillSessions", "RemoveUser"} {
				t.Run(op, func(t *testing.T) {
					srv, inboundTag, socks := startHalfCloseTargetAndServer(t, tc.flow, tc.xhttpMode)
					silentAddr, gotEOF, _ := startSilentTarget(t)

					const siblingKey = "uid_sibling:d1"
					const siblingUUID = "3a2b1c0d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
					if op == "RemoveUser" {
						if err := srv.AddUser(inboundTag, meshbox.User{Key: siblingKey, UUID: siblingUUID, Flow: tc.flow}); err != nil {
							t.Fatal(err)
						}
					}

					c, err := socks5Dial(socks, silentAddr)
					if err != nil {
						t.Fatalf("socks5Dial: %v", err)
					}
					defer func() { _ = c.Close() }()
					if _, err := c.Write([]byte("half-closed-session")); err != nil {
						t.Fatalf("write: %v", err)
					}
					if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
						t.Fatalf("CloseWrite: %v", err)
					}

					var targetConn net.Conn
					select {
					case targetConn = <-gotEOF:
					case <-time.After(5 * time.Second):
						t.Fatal("target did not observe upload EOF after CloseWrite")
					}

					sessions := srv.Sessions()
					if len(sessions[hcUserKey]) != 1 {
						t.Fatalf("Sessions = %+v, want 1 half-closed session for %s", sessions, hcUserKey)
					}

					switch op {
					case "KillSessions":
						if killed := srv.KillSessions(hcUserKey); killed != 1 {
							t.Fatalf("KillSessions = %d, want 1", killed)
						}
					case "RemoveUser":
						if err := srv.RemoveUser(inboundTag, hcUserKey); err != nil {
							t.Fatalf("RemoveUser: %v", err)
						}
					}

					tookClient := waitConnClosed(t, c, 2*time.Second)
					tookTarget := waitTargetConnReset(t, targetConn, 2*time.Second)
					t.Logf("%s %s tore down half-closed session: client=%v target=%v", tc.name, op, tookClient, tookTarget)
					if len(srv.Sessions()[hcUserKey]) != 0 {
						t.Fatalf("Sessions[%s] = %+v, want 0", hcUserKey, srv.Sessions()[hcUserKey])
					}
				})
			}
		})
	}
}

// waitTargetConnReset asserts that the server actually closed its socket to
// targetConn (not merely sent TCP FIN via CloseWrite): writes to targetConn
// must fail with RST/broken pipe within limit.
func waitTargetConnReset(t *testing.T, targetConn net.Conn, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	deadline := start.Add(limit)
	_ = targetConn.SetWriteDeadline(deadline)
	for time.Now().Before(deadline) {
		if _, err := targetConn.Write([]byte("probe")); err != nil {
			return time.Since(start)
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("server did not close target socket within %v after teardown", limit)
	return 0
}

func TestHalfCloseSilentAndHungPeerCleanup(t *testing.T) {
	const testTimeout = 250 * time.Millisecond
	prev := route.SetHalfCloseTimeout(testTimeout)
	if prev <= 0 {
		t.Fatalf("default HalfCloseTimeout = %v, want > 0", prev)
	}
	t.Cleanup(func() { route.SetHalfCloseTimeout(prev) })

	for _, tc := range []struct {
		name      string
		flow      string
		xhttpMode string
	}{
		{name: "reality-plain"},
		{name: "reality-vision", flow: "xtls-rprx-vision"},
		{name: "xhttp-stream-up", xhttpMode: "stream-up"},
		{name: "xhttp-stream-one", xhttpMode: "stream-one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, socks := startHalfCloseTargetAndServer(t, tc.flow, tc.xhttpMode)
			echoAddr := startEchoTCP(t)

			// Warm up the client/server pool (xmux defaults up to 3 connections)
			// so background/pool goroutines settle before recording the baseline.
			for range 3 {
				warm, err := socks5Dial(socks, echoAddr)
				if err != nil {
					t.Fatal(err)
				}
				if err := echoRoundTrip(warm); err != nil {
					_ = warm.Close()
					t.Fatal(err)
				}
				_ = warm.Close()
			}
			waitForHalfCloseIdle := 2 * time.Second
			waitBaseline(t, runtime.NumGoroutine(), countOpenFDs(t), srv, 2*time.Second)
			baseG := runtime.NumGoroutine()
			baseFD := countOpenFDs(t)

			t.Run("silent-target", func(t *testing.T) {
				silentAddr, gotEOF, stopTarget := startSilentTarget(t)
				const n = 3
				for range n {
					c, err := socks5Dial(socks, silentAddr)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := c.Write([]byte("silent")); err != nil {
						_ = c.Close()
						t.Fatal(err)
					}
					if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
						_ = c.Close()
						t.Fatal(err)
					}
					select {
					case <-gotEOF:
					case <-time.After(3 * time.Second):
						_ = c.Close()
						t.Fatal("target did not observe upload EOF")
					}
					// Must remain open briefly waiting for a reply (not killed immediately by CloseWrite).
					_ = c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
					buf := make([]byte, 1)
					_, err = c.Read(buf)
					var ne net.Error
					if !errors.As(err, &ne) || !ne.Timeout() {
						_ = c.Close()
						t.Fatalf("half-closed conn closed prematurely while waiting on silent peer: err=%v", err)
					}
					_ = c.SetReadDeadline(time.Time{})
					waitConnClosed(t, c, waitForHalfCloseIdle)
					_ = c.Close()
				}
				stopTarget()
				waitBaseline(t, baseG, baseFD, srv, 2*time.Second)
			})

			t.Run("hung-partial-target", func(t *testing.T) {
				partialAddr, stopTarget := startPartialHangTarget(t)
				c, err := socks5Dial(socks, partialAddr)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				if _, err := c.Write([]byte("req")); err != nil {
					t.Fatal(err)
				}
				if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				part := make([]byte, len("partial-"))
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(c, part); err != nil {
					t.Fatalf("read partial prefix: %v", err)
				}
				if string(part) != "partial-" {
					t.Fatalf("got %q, want partial-", part)
				}
				_ = c.SetReadDeadline(time.Time{})
				waitConnClosed(t, c, waitForHalfCloseIdle)
				_ = c.Close()
				stopTarget()
				waitBaseline(t, baseG, baseFD, srv, 2*time.Second)
			})

			t.Run("slow-active-reply", func(t *testing.T) {
				// Target writes chunks spaced by 120ms (total 360ms > 250ms testTimeout),
				// verifying active half-closed downloads reset the idle deadline.
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer func() { _ = c.Close() }()
					_, _ = io.Copy(io.Discard, c)
					for i := range 3 {
						time.Sleep(120 * time.Millisecond)
						if _, err := fmt.Fprintf(c, "chunk-%d;", i); err != nil {
							return
						}
					}
				}()
				t.Cleanup(func() {
					_ = ln.Close()
					wg.Wait()
				})

				c, err := socks5Dial(socks, ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write([]byte("slow")); err != nil {
					t.Fatal(err)
				}
				if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(c)
				if err != nil {
					t.Fatalf("slow active reply failed: %v (got=%q)", err, got)
				}
				const want = "chunk-0;chunk-1;chunk-2;"
				if string(got) != want {
					t.Fatalf("slow active reply = %q, want %q", got, want)
				}
				_ = c.Close()
				_ = ln.Close()
				wg.Wait()
				waitBaseline(t, baseG, baseFD, srv, 2*time.Second)
			})

			t.Run("silent-client-after-server-close", func(t *testing.T) {
				// Target replies and closes first; client never calls CloseWrite or Close.
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				var served atomic.Int32
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer func() { _ = c.Close() }()
					buf := make([]byte, 32)
					_, _ = c.Read(buf)
					_, _ = c.Write([]byte("server-done"))
					served.Add(1)
				}()
				t.Cleanup(func() {
					_ = ln.Close()
					wg.Wait()
				})

				c, err := socks5Dial(socks, ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				if _, err := c.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len("server-done"))
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(c, got); err != nil {
					t.Fatalf("read server-done: %v", err)
				}
				// Client reads EOF (from server CloseWrite / Close), never calls CloseWrite or Close.
				_, err = c.Read(make([]byte, 1))
				if !errors.Is(err, io.EOF) {
					t.Fatalf("expected EOF after server closed, got %v", err)
				}
				if tc.xhttpMode == "" {
					// With trackedServerConn replaceable, REALITY keeps the open upload
					// half alive briefly until the half-close inactivity timeout expires.
					time.Sleep(50 * time.Millisecond)
					if len(srv.Sessions()) == 0 {
						t.Fatalf("server session closed immediately on server-first CloseWrite instead of half-closing")
					}
				}
				// Even before the test closes c, the server must drop its half-closed session.
				deadline := time.Now().Add(waitForHalfCloseIdle)
				for len(srv.Sessions()) > 0 {
					if time.Now().After(deadline) {
						t.Fatalf("server session still alive after %v: %+v", waitForHalfCloseIdle, srv.Sessions())
					}
					time.Sleep(20 * time.Millisecond)
				}
				_ = c.Close()
				_ = ln.Close()
				wg.Wait()
				waitBaseline(t, baseG, baseFD, srv, 2*time.Second)
			})
		})
	}
}

func TestHalfClosePlainTCPActiveTransferAndTimeout(t *testing.T) {
	const testTimeout = 150 * time.Millisecond
	prev := route.SetHalfCloseTimeout(testTimeout)
	if prev < 5*time.Minute {
		route.SetHalfCloseTimeout(prev)
		t.Fatalf("default HalfCloseTimeout = %v, want >= 5m", prev)
	}
	t.Cleanup(func() { route.SetHalfCloseTimeout(prev) })

	_, socks := startClientBox(t, map[string]any{"type": "direct", "tag": "direct"})

	t.Run("continuous-transfer-past-timeout", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			req, err := io.ReadAll(c)
			if err != nil || string(req) != "plain-tcp-req" {
				return
			}
			// Continuously stream chunks spaced by 50ms for 450ms (3x testTimeout).
			for i := range 9 {
				time.Sleep(50 * time.Millisecond)
				if _, err := fmt.Fprintf(c, "tcp-%02d;", i); err != nil {
					return
				}
			}
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			wg.Wait()
		})

		c, err := socks5Dial(socks, ln.Addr().String())
		if err != nil {
			t.Fatalf("socks5Dial: %v", err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("plain-tcp-req")); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("ReadAll during continuous half-closed plain TCP transfer: %v (got=%q)", err, got)
		}
		const want = "tcp-00;tcp-01;tcp-02;tcp-03;tcp-04;tcp-05;tcp-06;tcp-07;tcp-08;"
		if string(got) != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("silent-plain-tcp-closes-at-timeout", func(t *testing.T) {
		silentAddr, gotEOF, stop := startSilentTarget(t)
		defer stop()

		c, err := socks5Dial(socks, silentAddr)
		if err != nil {
			t.Fatalf("socks5Dial: %v", err)
		}
		defer func() { _ = c.Close() }()
		if _, err := c.Write([]byte("silent-tcp")); err != nil {
			t.Fatal(err)
		}
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-gotEOF:
		case <-time.After(3 * time.Second):
			t.Fatal("target did not see upload EOF")
		}
		waitConnClosed(t, c, 2*time.Second)
	})
}
