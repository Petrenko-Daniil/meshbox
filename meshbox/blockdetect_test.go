//go:build with_utls && with_quic

package meshbox_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/engine/meshbox"
)

type blockClass string

const (
	obsHealthy            blockClass = "healthy"
	obsSNIBlocked         blockClass = "sni_blocked"
	obsPostHandshakeStall blockClass = "post_handshake_stall"
	obsUDPLoss            blockClass = "udp_loss"
	obsInconclusive       blockClass = "inconclusive"
)

type probeOutcome struct {
	transport string // "tcp" or "udp"
	dialOK    bool
	writeOK   bool
	readOK    bool
	timedOut  bool
	dialErr   error
	ioErr     error
	elapsed   time.Duration
}

func (o probeOutcome) signature() string {
	return fmt.Sprintf("%s:dial=%t:write=%t:read=%t:timeout=%t", o.transport, o.dialOK, o.writeOK, o.readOK, o.timedOut)
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func classifyBlock(candidate, tcpControl, udpControl probeOutcome) blockClass {
	if !tcpControl.readOK && !udpControl.readOK {
		return obsInconclusive
	}
	if candidate.readOK {
		return obsHealthy
	}
	switch candidate.transport {
	case "tcp":
		if !candidate.dialOK && !candidate.timedOut {
			return obsSNIBlocked
		}
		if candidate.dialOK && candidate.writeOK && candidate.timedOut {
			return obsPostHandshakeStall
		}
	case "udp":
		if candidate.timedOut {
			return obsUDPLoss
		}
	}
	return obsInconclusive
}

// sniGateProxy is a loopback TCP proxy that inspects the TLS ClientHello SNI.
// Connections matching blockedSNIs or tripped when rejectAll is true are reset
// immediately before reaching the upstream REALITY inbound.
type sniGateProxy struct {
	addr      string
	port      uint16
	upstream  string
	rejectAll atomic.Bool

	mu          sync.Mutex
	blockedSNIs map[string]bool
}

func startSNIGateProxy(t *testing.T, upstreamPort uint16, blockedSNIs ...string) *sniGateProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blocked := make(map[string]bool, len(blockedSNIs))
	for _, s := range blockedSNIs {
		blocked[s] = true
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	p := &sniGateProxy{
		addr:        ln.Addr().String(),
		port:        uint16(tcpAddr.Port), //nolint:gosec // port from net.TCPAddr
		upstream:    fmt.Sprintf("127.0.0.1:%d", upstreamPort),
		blockedSNIs: blocked,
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
			c, err := ln.Accept()
			if err != nil {
				return
			}
			track(c)
			wg.Add(1)
			go func(clientConn net.Conn) {
				defer wg.Done()
				defer func() {
					_ = clientConn.Close()
					untrack(clientConn)
				}()
				p.handle(clientConn, track, untrack)
			}(c)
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

func (p *sniGateProxy) isBlocked(sni string) bool {
	if p.rejectAll.Load() {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blockedSNIs[sni]
}

var errGateSniffDone = errors.New("gate sniff done")

type gateSniffConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *gateSniffConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.buf.Write(b[:n])
	}
	return n, err
}

func (c *gateSniffConn) Write(_ []byte) (int, error) {
	return 0, errors.New("read-only during SNI sniff")
}

func (p *sniGateProxy) handle(clientConn net.Conn, track, untrack func(net.Conn)) {
	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	rec := &gateSniffConn{Conn: clientConn}
	var sni string
	srv := tls.Server(rec, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = chi.ServerName
			return nil, errGateSniffDone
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

// udpLossRelay is a loopback UDP forwarder that drops all packets in both
// directions while drop is true.
type udpLossRelay struct {
	port uint16
	drop atomic.Bool
}

func startUDPLossRelay(t *testing.T, upstreamPort uint16, initialDrop bool) *udpLossRelay {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	r := &udpLossRelay{
		port: uint16(udpAddr.Port), //nolint:gosec // port from net.UDPAddr
	}
	r.drop.Store(initialDrop)
	upstreamAddr := fmt.Sprintf("127.0.0.1:%d", upstreamPort)

	var wg sync.WaitGroup
	var mu sync.Mutex
	sessions := map[string]net.Conn{}

	wg.Add(1)
	go func() {
		defer wg.Done()
		pkt := make([]byte, 64*1024)
		for {
			n, clientAddr, err := pc.ReadFrom(pkt)
			if err != nil {
				return
			}
			if r.drop.Load() {
				continue
			}
			key := clientAddr.String()
			mu.Lock()
			up, ok := sessions[key]
			if !ok {
				up, err = net.Dial("udp", upstreamAddr)
				if err != nil {
					mu.Unlock()
					continue
				}
				sessions[key] = up
				wg.Add(1)
				go func(c net.Conn, dst net.Addr) {
					defer wg.Done()
					reply := make([]byte, 64*1024)
					for {
						rn, rerr := c.Read(reply)
						if rerr != nil {
							return
						}
						if r.drop.Load() {
							continue
						}
						_, _ = pc.WriteTo(reply[:rn], dst)
					}
				}(up, clientAddr)
			}
			mu.Unlock()
			_, _ = up.Write(pkt[:n])
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		mu.Lock()
		for _, up := range sessions {
			_ = up.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return r
}

func runTCPProbe(box *meshbox.Box, outboundTag, target string, timeout time.Duration) probeOutcome {
	start := time.Now()
	out, ok := box.Outbound().Outbound(outboundTag)
	if !ok {
		return probeOutcome{transport: "tcp", dialErr: fmt.Errorf("missing outbound %q", outboundTag)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(target))
	if err != nil {
		return probeOutcome{
			transport: "tcp",
			dialOK:    false,
			timedOut:  isTimeoutError(err),
			dialErr:   err,
			elapsed:   time.Since(start),
		}
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	payload := []byte("probe-ping")
	if _, err := conn.Write(payload); err != nil {
		return probeOutcome{
			transport: "tcp",
			dialOK:    true,
			writeOK:   false,
			timedOut:  isTimeoutError(err),
			ioErr:     err,
			elapsed:   time.Since(start),
		}
	}

	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return probeOutcome{
			transport: "tcp",
			dialOK:    true,
			writeOK:   true,
			readOK:    false,
			timedOut:  isTimeoutError(err),
			ioErr:     err,
			elapsed:   time.Since(start),
		}
	}
	if !bytes.Equal(reply, payload) {
		return probeOutcome{
			transport: "tcp",
			dialOK:    true,
			writeOK:   true,
			readOK:    false,
			ioErr:     fmt.Errorf("unexpected echo %q", reply),
			elapsed:   time.Since(start),
		}
	}
	return probeOutcome{
		transport: "tcp",
		dialOK:    true,
		writeOK:   true,
		readOK:    true,
		elapsed:   time.Since(start),
	}
}

func runUDPProbe(box *meshbox.Box, outboundTag, target string, timeout time.Duration) probeOutcome {
	start := time.Now()
	out, ok := box.Outbound().Outbound(outboundTag)
	if !ok {
		return probeOutcome{transport: "udp", dialErr: fmt.Errorf("missing outbound %q", outboundTag)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dst := M.ParseSocksaddr(target)
	pc, err := out.ListenPacket(ctx, dst)
	if err != nil {
		return probeOutcome{
			transport: "udp",
			dialOK:    false,
			timedOut:  isTimeoutError(err),
			dialErr:   err,
			elapsed:   time.Since(start),
		}
	}
	defer func() { _ = pc.Close() }()

	if err := pc.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return probeOutcome{
			transport: "udp",
			dialOK:    true,
			ioErr:     err,
			elapsed:   time.Since(start),
		}
	}
	payload := []byte("probe-udp")
	if _, err := pc.WriteTo(payload, dst.UDPAddr()); err != nil {
		return probeOutcome{
			transport: "udp",
			dialOK:    true,
			writeOK:   false,
			timedOut:  isTimeoutError(err),
			ioErr:     err,
			elapsed:   time.Since(start),
		}
	}

	reply := make([]byte, 64)
	n, _, err := pc.ReadFrom(reply)
	if err != nil {
		return probeOutcome{
			transport: "udp",
			dialOK:    true,
			writeOK:   true,
			readOK:    false,
			timedOut:  isTimeoutError(err),
			ioErr:     err,
			elapsed:   time.Since(start),
		}
	}
	if !bytes.Equal(reply[:n], payload) {
		return probeOutcome{
			transport: "udp",
			dialOK:    true,
			writeOK:   true,
			readOK:    false,
			ioErr:     fmt.Errorf("unexpected UDP echo %q", reply[:n]),
			elapsed:   time.Since(start),
		}
	}
	return probeOutcome{
		transport: "udp",
		dialOK:    true,
		writeOK:   true,
		readOK:    true,
		elapsed:   time.Since(start),
	}
}

func TestBlockDetectionLoopbackFixture(t *testing.T) {
	const (
		sniAllowed = "control.reality.test"
		sniBlocked = "blocked.reality.test"
		hy2SNI     = "hy2.blockdetect.test"
		vlessUUID  = "5c6d7e8f-1111-4222-8333-abcdefabcdef"
		hy2Pass    = "hy2-probe-secret" //nolint:gosec // test fixture value

		echoTarget  = "198.51.100.1:18500"
		stallTarget = "198.51.100.2:18500"
	)

	hsHost, hsPort := startRealityCamouflage(t, sniAllowed, sniBlocked)
	priv, pub := generateRealityKeys(t)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, hy2SNI)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// In-process healthy echo sink (TCP + UDP) via RegisterLocalHandler (patch 0500).
	unregEcho, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Name:  "healthy-echo-sink",
		Match: meshbox.MatchDestination(netip.MustParsePrefix("198.51.100.1/32"), 18500),
		Conn: func(_ context.Context, conn net.Conn, _ meshbox.LocalRouteMeta) error {
			_, copyErr := io.Copy(conn, conn)
			return copyErr
		},
		Packet: func(_ context.Context, conn N.PacketConn, _ meshbox.LocalRouteMeta) error {
			for {
				b := buf.NewPacket()
				dest, rerr := conn.ReadPacket(b)
				if rerr != nil {
					b.Release()
					return rerr
				}
				if werr := conn.WritePacket(b, dest); werr != nil {
					return werr
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("RegisterLocalHandler(echo): %v", err)
	}
	defer unregEcho()

	// In-process post-first-byte stall sink: accepts the tunnel stream after
	// TLS+REALITY handshake, reads the client's first byte(s), and blocks until
	// the connection/context ends without sending any reply.
	var stalledFirstByteCount atomic.Int64
	stalledSeenCh := make(chan struct{}, 8)
	unregStall, err := srv.Box().RegisterLocalHandler(meshbox.LocalRouteHandler{
		Name:  "post-first-byte-stall-sink",
		Match: meshbox.MatchDestination(netip.MustParsePrefix("198.51.100.2/32"), 18500),
		Conn: func(ctx context.Context, conn net.Conn, _ meshbox.LocalRouteMeta) error {
			one := make([]byte, 1)
			if _, rerr := io.ReadFull(conn, one); rerr != nil {
				return rerr
			}
			stalledFirstByteCount.Add(1)
			select {
			case stalledSeenCh <- struct{}{}:
			default:
			}
			// Drain any further client bytes silently while never writing back.
			go func() {
				_, _ = io.Copy(io.Discard, conn)
			}()
			<-ctx.Done()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RegisterLocalHandler(stall): %v", err)
	}
	defer unregStall()

	if err := srv.UpsertInbound(meshbox.VLESSRealityInbound{
		Tag:        "vless-bd",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: "uid_bd:d1", UUID: vlessUUID}},
		Reality: meshbox.RealityConfig{
			ServerNames:         []string{sniAllowed, sniBlocked},
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}); err != nil {
		t.Fatalf("UpsertInbound(vless): %v", err)
	}
	vlessPort, err := srv.InboundPort("vless-bd")
	if err != nil {
		t.Fatal(err)
	}

	if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
		Tag:        "hy2-bd",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: "uid_bd:d1", Password: hy2Pass}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  hy2SNI,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}); err != nil {
		t.Fatalf("UpsertInbound(hysteria2): %v", err)
	}
	hy2Port, err := srv.InboundPort("hy2-bd")
	if err != nil {
		t.Fatal(err)
	}

	// Separate control and candidate relays so control outage simulation never
	// interferes with baseline observations.
	tcpControlProxy := startSNIGateProxy(t, vlessPort)
	tcpCandidateProxy := startSNIGateProxy(t, vlessPort, sniBlocked)
	udpControlRelay := startUDPLossRelay(t, hy2Port, false)
	udpCandidateRelay := startUDPLossRelay(t, hy2Port, false)
	udpBlackholeRelay := startUDPLossRelay(t, hy2Port, true)

	tcpControlBox, _ := startClientBox(t, vlessClientOutbound(tcpControlProxy.port, vlessUUID, "", sniAllowed, pub))
	tcpHealthyCandidateBox, _ := startClientBox(t, vlessClientOutbound(tcpCandidateProxy.port, vlessUUID, "", sniAllowed, pub))
	tcpBlockedSNIBox, _ := startClientBox(t, vlessClientOutbound(tcpCandidateProxy.port, vlessUUID, "", sniBlocked, pub))

	udpControlBox, _ := startClientBox(t, hysteria2ClientOutbound(udpControlRelay.port, hy2Pass, hy2SNI))
	udpCandidateBox, _ := startClientBox(t, hysteria2ClientOutbound(udpCandidateRelay.port, hy2Pass, hy2SNI))
	udpBlackholeBox, _ := startClientBox(t, hysteria2ClientOutbound(udpBlackholeRelay.port, hy2Pass, hy2SNI))

	const probeTimeout = 400 * time.Millisecond

	// Establish healthy control and candidate baselines before injecting faults.
	tcpCtrl := runTCPProbe(tcpControlBox, "proxy", echoTarget, 3*time.Second)
	udpCtrl := runUDPProbe(udpControlBox, "proxy", echoTarget, 3*time.Second)
	if !tcpCtrl.readOK || !udpCtrl.readOK {
		t.Fatalf("healthy controls failed: tcp=%+v (dialErr=%v ioErr=%v) udp=%+v (dialErr=%v ioErr=%v)",
			tcpCtrl, tcpCtrl.dialErr, tcpCtrl.ioErr, udpCtrl, udpCtrl.dialErr, udpCtrl.ioErr)
	}

	tcpHealthy := runTCPProbe(tcpHealthyCandidateBox, "proxy", echoTarget, 3*time.Second)
	udpHealthy := runUDPProbe(udpCandidateBox, "proxy", echoTarget, 3*time.Second)
	if got := classifyBlock(tcpHealthy, tcpCtrl, udpCtrl); got != obsHealthy {
		t.Fatalf("healthy TCP candidate classified as %q (probe=%+v)", got, tcpHealthy)
	}
	if got := classifyBlock(udpHealthy, tcpCtrl, udpCtrl); got != obsHealthy {
		t.Fatalf("healthy UDP candidate classified as %q (probe=%+v)", got, udpHealthy)
	}

	// (a) SNI rejection: blocked SNI fails during TLS/REALITY handshake before
	// any payload byte can be written.
	sniProbe := runTCPProbe(tcpBlockedSNIBox, "proxy", echoTarget, probeTimeout)
	sniClass := classifyBlock(sniProbe, tcpCtrl, udpCtrl)
	if sniClass != obsSNIBlocked {
		t.Fatalf("(a) SNI rejection class = %q, want %q (probe=%+v dialErr=%v ioErr=%v)",
			sniClass, obsSNIBlocked, sniProbe, sniProbe.dialErr, sniProbe.ioErr)
	}
	if sniProbe.dialOK || sniProbe.timedOut || sniProbe.dialErr == nil {
		t.Fatalf("(a) SNI rejection expected fast non-timeout dial error, got %+v err=%v", sniProbe, sniProbe.dialErr)
	}

	// (b) Post-first-byte / post-handshake stall: TLS/REALITY handshake succeeds
	// and the first byte crosses the tunnel, then reads time out.
	stallProbe := runTCPProbe(tcpHealthyCandidateBox, "proxy", stallTarget, probeTimeout)
	stallClass := classifyBlock(stallProbe, tcpCtrl, udpCtrl)
	if stallClass != obsPostHandshakeStall {
		t.Fatalf("(b) stall class = %q, want %q (probe=%+v dialErr=%v ioErr=%v)",
			stallClass, obsPostHandshakeStall, stallProbe, stallProbe.dialErr, stallProbe.ioErr)
	}
	if !stallProbe.dialOK || !stallProbe.writeOK || stallProbe.readOK || !stallProbe.timedOut {
		t.Fatalf("(b) stall expected dialOK=true writeOK=true readOK=false timedOut=true, got %+v", stallProbe)
	}
	select {
	case <-stalledSeenCh:
	case <-time.After(time.Second):
		t.Fatal("(b) stall sink never observed the client's first byte after handshake")
	}

	// (c) UDP loss (Hysteria2): test both post-handshake UDP datagram drop on
	// an established QUIC session and blackholed QUIC UDP handshake.
	udpCandidateRelay.drop.Store(true)
	udpDropProbe := runUDPProbe(udpCandidateBox, "proxy", echoTarget, probeTimeout)
	udpDropClass := classifyBlock(udpDropProbe, tcpCtrl, udpCtrl)
	if udpDropClass != obsUDPLoss {
		t.Fatalf("(c1) UDP datagram loss class = %q, want %q (probe=%+v dialErr=%v ioErr=%v)",
			udpDropClass, obsUDPLoss, udpDropProbe, udpDropProbe.dialErr, udpDropProbe.ioErr)
	}
	if !udpDropProbe.dialOK || !udpDropProbe.writeOK || udpDropProbe.readOK || !udpDropProbe.timedOut {
		t.Fatalf("(c1) UDP datagram loss expected dialOK=true writeOK=true timedOut=true, got %+v", udpDropProbe)
	}

	udpBlackholeProbe := runUDPProbe(udpBlackholeBox, "proxy", echoTarget, probeTimeout)
	udpBlackholeClass := classifyBlock(udpBlackholeProbe, tcpCtrl, udpCtrl)
	if udpBlackholeClass != obsUDPLoss {
		t.Fatalf("(c2) UDP blackhole class = %q, want %q (probe=%+v dialErr=%v ioErr=%v)",
			udpBlackholeClass, obsUDPLoss, udpBlackholeProbe, udpBlackholeProbe.dialErr, udpBlackholeProbe.ioErr)
	}
	if udpBlackholeProbe.dialOK || udpBlackholeProbe.readOK || !udpBlackholeProbe.timedOut {
		t.Fatalf("(c2) UDP blackhole expected dialOK=false timedOut=true, got %+v", udpBlackholeProbe)
	}

	// Verify all failure modes produce pairwise distinct observable signatures.
	signatures := map[string]blockClass{
		sniProbe.signature():          sniClass,
		stallProbe.signature():        stallClass,
		udpDropProbe.signature():      udpDropClass,
		udpBlackholeProbe.signature(): udpBlackholeClass,
	}
	if len(signatures) != 4 {
		t.Fatalf("expected 4 distinct observable error signatures across failure modes, got %v", signatures)
	}
	if sniClass == stallClass || sniClass == udpDropClass || stallClass == udpDropClass {
		t.Fatalf("classifications not distinct: sni=%q stall=%q udp=%q", sniClass, stallClass, udpDropClass)
	}

	// When both controls fail, every probe outcome must resolve to inconclusive
	// rather than misclassifying a general outage as path-specific filtering.
	tcpControlProxy.rejectAll.Store(true)
	udpControlRelay.drop.Store(true)

	failedTCPCtrl := runTCPProbe(tcpControlBox, "proxy", echoTarget, probeTimeout)
	failedUDPCtrl := runUDPProbe(udpControlBox, "proxy", echoTarget, probeTimeout)
	if failedTCPCtrl.readOK || failedUDPCtrl.readOK {
		t.Fatalf("expected both controls to fail, got tcp=%+v udp=%+v", failedTCPCtrl, failedUDPCtrl)
	}

	for _, tc := range []struct {
		name  string
		probe probeOutcome
	}{
		{name: "sni_rejected_candidate", probe: runTCPProbe(tcpBlockedSNIBox, "proxy", echoTarget, probeTimeout)},
		{name: "stalled_candidate", probe: runTCPProbe(tcpHealthyCandidateBox, "proxy", stallTarget, probeTimeout)},
		{name: "udp_loss_candidate", probe: runUDPProbe(udpCandidateBox, "proxy", echoTarget, probeTimeout)},
	} {
		if got := classifyBlock(tc.probe, failedTCPCtrl, failedUDPCtrl); got != obsInconclusive {
			t.Fatalf("when both controls fail (%s), class = %q, want %q", tc.name, got, obsInconclusive)
		}
	}

	t.Logf("signatures: healthy=%s sni=%s stall=%s udp_drop=%s udp_blackhole=%s",
		tcpHealthy.signature(), sniProbe.signature(), stallProbe.signature(),
		udpDropProbe.signature(), udpBlackholeProbe.signature())
}
