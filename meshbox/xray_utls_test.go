//go:build linux && with_utls

package meshbox_test

// Loopback interoperability tests for supported uTLS fingerprint presets,
// legacy Chrome aliases, ClientHello/negotiated ALPN, and invalid-name
// rejection with REALITY against a pinned Xray (v26.11.9) server.

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

var errUTLSClientHelloCaptured = errors.New("client hello captured")

type utlsTapConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *utlsTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buf.Write(p[:n])
	}
	return n, err
}

func (c *utlsTapConn) Write(_ []byte) (int, error) {
	return 0, errors.New("utlsTapConn is read-only during sniff")
}

// startClientHelloALPNTap proxies loopback TCP connections to targetAddr while
// recording the SupportedProtos from each ClientHello's ALPN extension.
func startClientHelloALPNTap(t *testing.T, targetAddr string) (tapAddr string, lastProtos func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var protos []string
	var wg sync.WaitGroup
	var connMu sync.Mutex
	conns := map[net.Conn]struct{}{}
	track := func(c net.Conn) {
		connMu.Lock()
		conns[c] = struct{}{}
		connMu.Unlock()
	}
	untrack := func(c net.Conn) {
		connMu.Lock()
		delete(conns, c)
		connMu.Unlock()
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
				_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
				rec := &utlsTapConn{Conn: clientConn}
				var offered []string
				srv := stdtls.Server(rec, &stdtls.Config{
					MinVersion: stdtls.VersionTLS12,
					GetConfigForClient: func(chi *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
						offered = slices.Clone(chi.SupportedProtos)
						return nil, errUTLSClientHelloCaptured
					},
				})
				_ = srv.Handshake()
				_ = clientConn.SetReadDeadline(time.Time{})

				mu.Lock()
				protos = offered
				mu.Unlock()

				upConn, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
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
			}()
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		connMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connMu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(protos)
	}
}

func checkUTLSRealityHandshake(t *testing.T, tapAddr, sni, pub, fingerprint string, alpn []string, lastProtos func() []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg, err := tls.NewRealityClient(ctx, log.NewNOPFactory().Logger(), tapAddr, option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: sni,
		ALPN:       alpn,
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fingerprint,
		},
		Reality: &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: pub,
			ShortID:   "",
		},
	})
	if err != nil {
		t.Fatalf("NewRealityClient(%q): %v", fingerprint, err)
	}
	rawConn, err := net.DialTimeout("tcp", tapAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", tapAddr, err)
	}
	defer func() { _ = rawConn.Close() }()

	tlsConn, err := tls.ClientHandshake(ctx, rawConn, cfg)
	if err != nil {
		t.Fatalf("REALITY handshake for fingerprint %q failed (offered ALPN=%v): %v", fingerprint, lastProtos(), err)
	}
	defer func() { _ = tlsConn.Close() }()

	state := tlsConn.ConnectionState()
	if !state.HandshakeComplete {
		t.Fatalf("REALITY handshake for %q did not complete", fingerprint)
	}
	offered := lastProtos()
	if len(alpn) > 0 && !slices.Equal(offered, alpn) {
		t.Fatalf("ClientHello ALPN for %q = %v, want %v", fingerprint, offered, alpn)
	}
	// Xray REALITY omits ALPN in EncryptedExtensions, so NegotiatedProtocol is "".
	t.Logf("fingerprint %q: offered ALPN=%v, REALITY NegotiatedProtocol=%q", fingerprint, offered, state.NegotiatedProtocol)
}

func checkUTLSRealityRejectedFast(t *testing.T, tapAddr, sni, pub, fingerprint string, alpn []string, wantErrSubstr string) {
	t.Helper()
	const maxDuration = 3 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg, err := tls.NewRealityClient(ctx, log.NewNOPFactory().Logger(), tapAddr, option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: sni,
		ALPN:       alpn,
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fingerprint,
		},
		Reality: &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: pub,
			ShortID:   "",
		},
	})
	if err != nil {
		t.Fatalf("NewRealityClient(%q): %v", fingerprint, err)
	}
	rawConn, err := net.DialTimeout("tcp", tapAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", tapAddr, err)
	}
	defer func() { _ = rawConn.Close() }()

	start := time.Now()
	tlsConn, err := tls.ClientHandshake(ctx, rawConn, cfg)
	elapsed := time.Since(start)
	if err == nil {
		_ = tlsConn.Close()
		t.Fatalf("expected REALITY handshake for %q to fail, but it succeeded", fingerprint)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("REALITY handshake for %q timed out (%v): %v", fingerprint, elapsed, err)
	}
	if elapsed > maxDuration {
		t.Fatalf("REALITY handshake rejection for %q took %v (> %v): %v", fingerprint, elapsed, maxDuration, err)
	}
	if wantErrSubstr != "" && !strings.Contains(err.Error(), wantErrSubstr) {
		t.Fatalf("REALITY handshake error for %q = %q, want substring %q", fingerprint, err.Error(), wantErrSubstr)
	}
	t.Logf("fingerprint %q rejected cleanly in %v: %v", fingerprint, elapsed, err)
}

func checkUTLSRealityTransferRejectedFast(t *testing.T, socks, echo, label string, maxDuration time.Duration) {
	t.Helper()
	start := time.Now()
	c, err := socks5Dial(socks, echo)
	if err == nil {
		err = echoRoundTrip(c)
		_ = c.Close()
	}
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("%s: expected REALITY connection to be rejected, but round-trip succeeded", label)
	}
	var ne net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("%s: rejection timed out after %v: %v", label, elapsed, err)
	}
	if elapsed > maxDuration {
		t.Fatalf("%s: rejection took %v (> %v), expected fast failure without hanging: %v", label, elapsed, maxDuration, err)
	}
	t.Logf("%s: rejected cleanly in %v: %v", label, elapsed, err)
}

func checkUTLSTLSNegotiatedALPN(t *testing.T, addr, sni, certPEM, fingerprint string, alpn []string, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg, err := tls.NewUTLSClient(ctx, log.NewNOPFactory().Logger(), addr, option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  sni,
		ALPN:        alpn,
		Certificate: []string{certPEM},
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fingerprint,
		},
	})
	if err != nil {
		t.Fatalf("NewUTLSClient(%q): %v", fingerprint, err)
	}
	rawConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = rawConn.Close() }()

	tlsConn, err := tls.ClientHandshake(ctx, rawConn, cfg)
	if err != nil {
		t.Fatalf("TLS handshake for fingerprint %q failed: %v", fingerprint, err)
	}
	defer func() { _ = tlsConn.Close() }()

	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != want {
		t.Fatalf("NegotiatedProtocol for %q = %q, want %q", fingerprint, got, want)
	}
}

func vlessClientOutboundWithFingerprint(port uint16, uuid, sni, pub, fingerprint string, alpn []string) map[string]any {
	tlsCfg := map[string]any{
		"enabled":     true,
		"server_name": sni,
		"utls":        map[string]any{"enabled": true, "fingerprint": fingerprint},
		"reality":     map[string]any{"enabled": true, "public_key": pub, "short_id": ""},
	}
	if len(alpn) > 0 {
		tlsCfg["alpn"] = alpn
	}
	return map[string]any{
		"type":        "vless",
		"tag":         "proxy",
		"server":      "127.0.0.1",
		"server_port": port,
		"uuid":        uuid,
		"tls":         tlsCfg,
	}
}

func TestXrayUTLSFingerprints(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni  = "reality.test"
		uuid = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	)

	camo := startRealityCamouflageServer(t, sni)
	port := freeTCPPort(t)
	pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
		{port: port},
	})
	echo := startEchoTCP(t)
	serverAddr := fmt.Sprintf("127.0.0.1:%d", port)
	tapAddr, lastProtos := startClientHelloALPNTap(t, serverAddr)

	// Separate Xray TLS server to verify negotiated ALPN ("h2") per preset.
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	tlsPort := freeTCPPort(t)
	startXrayProcess(t, bin, map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     tlsPort,
			"protocol": "vless",
			"settings": map[string]any{
				"decryption": "none",
				"clients":    []any{map[string]any{"id": uuid}},
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "tls",
				"tlsSettings": map[string]any{
					"alpn": []string{"h2", "http/1.1"},
					"certificates": []any{map[string]any{
						"certificate": []string{certPEM},
						"key":         []string{keyPEM},
					}},
				},
			},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			},
		}},
	}, tlsPort)
	tlsAddr := fmt.Sprintf("127.0.0.1:%d", tlsPort)

	presets := []struct {
		name string
		// wantALPN is the ALPN negotiated against the Xray TLS server.
		// HelloAndroid_11_OkHttp carries no ALPN extension in uTLS, so both Xray
		// and meshbox offer ALPN=[] and negotiate "".
		wantALPN string
		// realityRejectSubstr is non-empty when the preset is incompatible with
		// Xray v26.11.9 REALITY (matching Xray <-> Xray behavior):
		//   - edge, qq, ios lack the hybrid X25519MLKEM768 key share that Xray
		//     REALITY requires, so the server proxies to camouflage (unknown CA).
		//   - 360, android are TLS 1.2-only presets with no TLS 1.3 key share
		//     (nil ecdheKey).
		realityRejectSubstr string
	}{
		{name: "chrome", wantALPN: "h2"},
		{name: "chrome_155", wantALPN: "h2"},
		{name: "firefox", wantALPN: "h2"},
		{name: "edge", wantALPN: "h2", realityRejectSubstr: "certificate signed by unknown authority"},
		{name: "safari", wantALPN: "h2"},
		{name: "360", wantALPN: "h2", realityRejectSubstr: "nil ecdheKey"},
		{name: "qq", wantALPN: "h2", realityRejectSubstr: "certificate signed by unknown authority"},
		{name: "ios", wantALPN: "h2", realityRejectSubstr: "certificate signed by unknown authority"},
		{name: "android", wantALPN: "", realityRejectSubstr: "nil ecdheKey"},
		{name: "random", wantALPN: "h2"},
		{name: "randomized", wantALPN: "h2"},
	}

	t.Run("presets", func(t *testing.T) {
		for _, tc := range presets {
			t.Run(tc.name, func(t *testing.T) {
				t.Run("tls-alpn", func(t *testing.T) {
					checkUTLSTLSNegotiatedALPN(t, tlsAddr, sni, certPEM, tc.name, []string{"h2", "http/1.1"}, tc.wantALPN)
				})
				t.Run("reality-handshake", func(t *testing.T) {
					if tc.realityRejectSubstr != "" {
						checkUTLSRealityRejectedFast(t, tapAddr, sni, pub, tc.name, []string{"h2", "http/1.1"}, tc.realityRejectSubstr)
						return
					}
					checkUTLSRealityHandshake(t, tapAddr, sni, pub, tc.name, []string{"h2", "http/1.1"}, lastProtos)
				})
				t.Run("reality-vless-transfer", func(t *testing.T) {
					_, socks := startClientBox(t, vlessClientOutboundWithFingerprint(port, uuid, sni, pub, tc.name, []string{"h2", "http/1.1"}))
					if tc.realityRejectSubstr != "" {
						checkUTLSRealityTransferRejectedFast(t, socks, echo, "meshbox ("+tc.name+")", 3*time.Second)
						return
					}
					c, err := socks5Dial(socks, echo)
					if err != nil {
						t.Fatalf("socks dial (%s): %v", tc.name, err)
					}
					defer func() { _ = c.Close() }()
					if err := echoTransfer(c, 64<<10, 10*time.Second); err != nil {
						t.Fatalf("transfer (%s): %v", tc.name, err)
					}
				})
			})
		}
	})

	aliases := []string{
		"",
		"chrome_psk",
		"chrome_psk_shuffle",
		"chrome_padding_psk_shuffle",
		"chrome_pq",
		"chrome_pq_psk",
	}

	t.Run("aliases", func(t *testing.T) {
		for _, fp := range aliases {
			name := fp
			if name == "" {
				name = "empty-default"
			}
			t.Run(name, func(t *testing.T) {
				checkUTLSTLSNegotiatedALPN(t, tlsAddr, sni, certPEM, fp, []string{"h2", "http/1.1"}, "h2")
				checkUTLSRealityHandshake(t, tapAddr, sni, pub, fp, []string{"h2", "http/1.1"}, lastProtos)
				_, socks := startClientBox(t, vlessClientOutboundWithFingerprint(port, uuid, sni, pub, fp, []string{"h2", "http/1.1"}))
				c, err := socks5Dial(socks, echo)
				if err != nil {
					t.Fatalf("socks dial (alias %q): %v", fp, err)
				}
				defer func() { _ = c.Close() }()
				if err := echoRoundTrip(c); err != nil {
					t.Fatalf("round trip (alias %q): %v", fp, err)
				}
			})
		}
	})

	t.Run("invalid-name-rejected", func(t *testing.T) {
		for _, bad := range []string{"nonexistent-fp", "chrome_999", "mozilla"} {
			t.Run(bad, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, err := tls.NewRealityClient(ctx, log.NewNOPFactory().Logger(), serverAddr, option.OutboundTLSOptions{
					Enabled:    true,
					ServerName: sni,
					UTLS: &option.OutboundUTLSOptions{
						Enabled:     true,
						Fingerprint: bad,
					},
					Reality: &option.OutboundRealityOptions{
						Enabled:   true,
						PublicKey: pub,
					},
				})
				if err == nil {
					t.Fatalf("expected NewRealityClient to reject unknown fingerprint %q", bad)
				}
			})
		}
	})

	t.Run("xray-to-xray-reality", func(t *testing.T) {
		// Control pair against Xray v26.11.9: chrome succeeds, while edge, qq,
		// ios (no X25519MLKEM768 hybrid share) and 360, android (TLS 1.2-only,
		// no TLS 1.3 key share) are rejected quickly (~2s connection reset)
		// without hanging, matching meshbox's rejection behavior.
		for _, tc := range []struct {
			fp         string
			wantReject bool
		}{
			{fp: "chrome", wantReject: false},
			{fp: "edge", wantReject: true},
			{fp: "qq", wantReject: true},
			{fp: "ios", wantReject: true},
			{fp: "360", wantReject: true},
			{fp: "android", wantReject: true},
		} {
			t.Run(tc.fp, func(t *testing.T) {
				out := xrayVLESSRealityOutbound(port, uuid, "", sni, pub, "", "")
				out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["fingerprint"] = tc.fp
				x := startXrayClient(t, bin, out)
				if tc.wantReject {
					checkUTLSRealityTransferRejectedFast(t, x.socks, echo, "xray-to-xray ("+tc.fp+")", 4*time.Second)
					return
				}
				c, err := socks5Dial(x.socks, echo)
				if err != nil {
					t.Fatalf("xray-to-xray socks dial (%s): %v", tc.fp, err)
				}
				defer func() { _ = c.Close() }()
				if err := echoRoundTrip(c); err != nil {
					t.Fatalf("xray-to-xray round trip (%s): %v", tc.fp, err)
				}
			})
		}
	})
}
