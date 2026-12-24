package meshbox_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func startEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, c)
				_ = c.Close()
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
	return ln.Addr().String()
}

func startEchoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

const (
	// Disjoint from the 24000..29999 range used by server/ and client/ tests,
	// and below Linux's default ephemeral outbound range (32768..60999).
	testPortMin = 30000
	testPortMax = 32001 // exclusive; covers 30000..32000 inclusive
)

var (
	usedTestPortsMu sync.Mutex
	nextTestPort    uint16 = testPortMin
	usedTestPorts          = map[uint16]bool{}
)

// reserveTestPort reserves a free port from a single pool shared across TCP and
// UDP callers outside the kernel's ephemeral outbound range. Dual-protocol
// inbounds (such as mixed) bind both TCP and UDP on the same port, so probing
// both protocols prevents concurrent tests or outbound dials from colliding on
// it before the listener binds. The reservation is released on test cleanup.
func reserveTestPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestPort
		nextTestPort++
		if nextTestPort >= testPortMax {
			nextTestPort = testPortMin
		}
		if usedTestPorts[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = pc.Close()
		usedTestPorts[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestPorts, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free test port in reserved range")
	return 0
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func startClientBox(t *testing.T, outbound map[string]any, endpoints ...map[string]any) (*meshbox.Box, string) {
	t.Helper()
	socksPort := freeTCPPort(t)
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "in",
				"listen":      "127.0.0.1",
				"listen_port": socksPort,
			},
		},
	}
	routeCfg := map[string]any{}
	if ifi, ifErr := net.InterfaceByName("lo"); ifErr == nil && ifi.Flags&net.FlagUp != 0 {
		routeCfg["default_interface"] = "lo"
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
		cfg["outbounds"] = []any{map[string]any{"type": "direct", "tag": "direct"}}
		epTag, _ := endpoints[0]["tag"].(string)
		routeCfg["final"] = epTag
	} else {
		outTag, _ := outbound["tag"].(string)
		if outTag == "" {
			outTag = "proxy"
			outbound["tag"] = outTag
		}
		cfg["outbounds"] = []any{outbound}
		routeCfg["final"] = outTag
	}
	cfg["route"] = routeCfg
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		t.Fatalf("client meshbox.New: %v", err)
	}
	if err := b.Start(); err != nil {
		_ = b.Close()
		t.Fatalf("client meshbox.Start: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, fmt.Sprintf("127.0.0.1:%d", socksPort)
}

func socks5Dial(proxy, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, 3*time.Second)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0, 5, 1, 0, 1}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port)) //nolint:gosec // port from listener
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks reply: %w", err)
	}
	if resp[3] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks connect failed: %d", resp[3])
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func echoRoundTrip(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	msg := []byte("meshbox-ping")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

func waitConnClosed(t *testing.T, c net.Conn, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(limit))
	buf := make([]byte, 1)
	for {
		_, err := c.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("connection still open after %v (err=%v)", limit, err)
			}
			return time.Since(start)
		}
	}
}

func generateSelfSignedCertPEM(t *testing.T, cn string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(cPEM), string(kPEM)
}

type realityCamouflage struct {
	host   string
	port   uint16
	closed atomic.Int64
	ch     chan struct{}
}

func (c *realityCamouflage) addr() string {
	return fmt.Sprintf("%s:%d", c.host, c.port)
}

func (c *realityCamouflage) waitClosed(want int64, limit time.Duration) error {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		if got := c.closed.Load(); got >= want {
			return nil
		}
		select {
		case <-c.ch:
		case <-timer.C:
			return fmt.Errorf("camouflage server saw %d closed connection(s) after %v, want %d", c.closed.Load(), limit, want)
		}
	}
}

func startRealityCamouflage(t *testing.T, snis ...string) (host string, port uint16) {
	t.Helper()
	camo := startRealityCamouflageServer(t, snis...)
	return camo.host, camo.port
}

func startRealityCamouflageServer(t *testing.T, snis ...string) *realityCamouflage {
	t.Helper()
	if len(snis) == 0 {
		t.Fatal("startRealityCamouflageServer requires at least one SNI")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: snis[0]},
		DNSNames:     snis,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	camo := &realityCamouflage{
		host: addr.IP.String(),
		port: uint16(addr.Port), //nolint:gosec // port from net.TCPAddr
		ch:   make(chan struct{}, 1),
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "camouflage\n")
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				camo.closed.Add(1)
				select {
				case camo.ch <- struct{}{}:
				default:
				}
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return camo
}
