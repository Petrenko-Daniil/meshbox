//go:build with_utls

package meshbox_test

// Loopback SNI failover test for VLESS+REALITY with multiple ServerNames:
// a local loopback SNI filter blocks the first allowed SNI while keeping
// previously established streams alive, allows redialing with the second
// allowed SNI, and lets an unlisted SNI reach the inbound to be rejected.

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

var errSNISniffDone = errors.New("sni captured")

type recordingConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buf.Write(p[:n])
	}
	return n, err
}

func (c *recordingConn) Write(_ []byte) (int, error) {
	return 0, errors.New("recordingConn is read-only during sniff")
}

// sniFilterProxy is a transparent TCP proxy on loopback that inspects the
// initial TLS ClientHello SNI and drops new connections matching blocked SNIs.
type sniFilterProxy struct {
	addr     string
	upstream string

	mu      sync.Mutex
	blocked map[string]bool
	seen    []string
}

func startSNIFilterProxy(t *testing.T, upstreamPort uint16) *sniFilterProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &sniFilterProxy{
		addr:     ln.Addr().String(),
		upstream: fmt.Sprintf("127.0.0.1:%d", upstreamPort),
		blocked:  make(map[string]bool),
	}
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
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			track(clientConn)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					_ = clientConn.Close()
					untrack(clientConn)
				}()
				p.handle(clientConn, track, untrack)
			}()
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return p
}

func (p *sniFilterProxy) setBlocked(sni string, block bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if block {
		p.blocked[sni] = true
	} else {
		delete(p.blocked, sni)
	}
}

func (p *sniFilterProxy) isBlocked(sni string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, sni)
	return p.blocked[sni]
}

func (p *sniFilterProxy) sawSNI(sni string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.seen {
		if s == sni {
			return true
		}
	}
	return false
}

func (p *sniFilterProxy) handle(clientConn net.Conn, track, untrack func(net.Conn)) {
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	rec := &recordingConn{Conn: clientConn}
	var sni string
	srv := tls.Server(rec, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = chi.ServerName
			return nil, errSNISniffDone
		},
	})
	_ = srv.Handshake()
	_ = clientConn.SetReadDeadline(time.Time{})

	if sni == "" || p.isBlocked(sni) {
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}

	upConn, err := net.DialTimeout("tcp", p.upstream, 3*time.Second)
	if err != nil {
		return
	}
	track(upConn)
	defer func() {
		_ = upConn.Close()
		untrack(upConn)
	}()

	if _, err := upConn.Write(rec.buf.Bytes()); err != nil {
		return
	}

	var relay sync.WaitGroup
	relay.Add(2)
	go func() {
		defer relay.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer relay.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	relay.Wait()
}

func TestRealitySNIFailover(t *testing.T) {
	const (
		sni1   = "alpha.reality.test"
		sni2   = "beta.reality.test"
		sniBad = "gamma.reality.test"
		uKey   = "uid_sni:d1"
		uuid   = "4d5e6f70-1234-4567-89ab-cdef01234567"
	)

	hsHost, hsPort := startRealityCamouflage(t, sni1, sni2, sniBad)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if err := srv.UpsertInbound(meshbox.VLESSRealityInbound{
		Tag:        "vless-multi-sni",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: uKey, UUID: uuid}},
		Reality: meshbox.RealityConfig{
			ServerNames:         []string{sni1, sni2},
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}); err != nil {
		t.Fatalf("UpsertInbound: %v", err)
	}
	inboundPort, err := srv.InboundPort("vless-multi-sni")
	if err != nil {
		t.Fatal(err)
	}
	waitTCPPort(t, inboundPort, "")

	filter := startSNIFilterProxy(t, inboundPort)
	_, filterPortStr, err := net.SplitHostPort(filter.addr)
	if err != nil {
		t.Fatal(err)
	}
	var filterPort uint16
	if _, err := fmt.Sscanf(filterPortStr, "%d", &filterPort); err != nil {
		t.Fatal(err)
	}

	_, socks1 := startClientBox(t, vlessClientOutbound(filterPort, uuid, "", sni1, pub))
	_, socks2 := startClientBox(t, vlessClientOutbound(filterPort, uuid, "", sni2, pub))
	_, socksBad := startClientBox(t, vlessClientOutbound(filterPort, uuid, "", sniBad, pub))

	// 1. Open an active stream using the first allowed SNI before filtering starts.
	existingConn, err := socks5Dial(socks1, echo)
	if err != nil {
		t.Fatalf("initial dial with %q: %v", sni1, err)
	}
	defer func() { _ = existingConn.Close() }()
	if err := echoRoundTrip(existingConn); err != nil {
		t.Fatalf("initial echo on %q: %v", sni1, err)
	}

	// 2. Block the first SNI on the loopback filter.
	filter.setBlocked(sni1, true)

	// 3. Already-open stream using sni1 must remain alive.
	if err := echoRoundTrip(existingConn); err != nil {
		t.Fatalf("existing stream broke after %q was blocked: %v", sni1, err)
	}

	// 4. New dial with sni1 must be blocked by the filter.
	blockedConn, err := socks5Dial(socks1, echo)
	if err == nil {
		err = echoRoundTrip(blockedConn)
		_ = blockedConn.Close()
	}
	if err == nil {
		t.Fatalf("expected new dial with blocked SNI %q to fail", sni1)
	}

	// 5. Redial with the second allowed SNI must succeed.
	failoverConn, err := socks5Dial(socks2, echo)
	if err != nil {
		t.Fatalf("redial with %q failed: %v", sni2, err)
	}
	defer func() { _ = failoverConn.Close() }()
	if err := echoTransfer(failoverConn, 64<<10, 10*time.Second); err != nil {
		t.Fatalf("echo transfer on failover SNI %q: %v", sni2, err)
	}

	// 6. Unlisted SNI passes the filter but must be rejected by REALITY inbound.
	badConn, err := socks5Dial(socksBad, echo)
	if err == nil {
		err = echoRoundTrip(badConn)
		_ = badConn.Close()
	}
	if err == nil {
		t.Fatalf("expected unlisted SNI %q to be rejected by REALITY inbound", sniBad)
	}
	if !filter.sawSNI(sniBad) {
		t.Fatalf("expected SNI filter to observe %q before REALITY rejection", sniBad)
	}

	// 7. Original stream is still alive after failover and unlisted-SNI rejection.
	if err := echoTransfer(existingConn, 64<<10, 10*time.Second); err != nil {
		t.Fatalf("existing stream failed after failover checks: %v", err)
	}
}
