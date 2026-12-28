//go:build with_xhttp

package meshbox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"meshvpn.local/engine/meshbox"
)

func startXHTTPMuxTestServer(t *testing.T, certPEM, keyPEM, sni, uuid, path, mode string, sessionTimeout time.Duration, multiplex bool) uint16 {
	t.Helper()
	port := freeTCPPort(t)
	inbound := map[string]any{
		"type":        "vless",
		"tag":         "xhttp-mux-in",
		"listen":      "127.0.0.1",
		"listen_port": port,
		"users":       []any{map[string]any{"uuid": uuid}},
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"certificate": certPEM,
			"key":         keyPEM,
		},
		"transport": map[string]any{
			"type":                   "xhttp",
			"path":                   path,
			"mode":                   mode,
			"server_session_timeout": sessionTimeout.String(),
		},
	}
	if multiplex {
		inbound["multiplex"] = map[string]any{"enabled": true}
	}
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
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
	return port
}

func startXHTTPMuxClient(t *testing.T, port uint16, certPEM, sni, uuid, path, mode string, multiplex bool) string {
	t.Helper()
	out := map[string]any{
		"type":            "vless",
		"tag":             "proxy",
		"server":          "127.0.0.1",
		"server_port":     port,
		"uuid":            uuid,
		"packet_encoding": "xudp",
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"certificate": certPEM,
			"alpn":        []string{"h2"},
		},
		"transport": map[string]any{
			"type":            "xhttp",
			"path":            path,
			"mode":            mode,
			"x_padding_bytes": "100-1000",
		},
	}
	if multiplex {
		out["multiplex"] = map[string]any{
			"enabled":         true,
			"protocol":        "smux",
			"max_connections": 1,
		}
	}
	_, socksAddr := startClientBox(t, out)
	return socksAddr
}

func openSocksUDP(t *testing.T, proxy string, target M.Socksaddr) net.PacketConn {
	t.Helper()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddr(proxy), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.ListenPacket(ctx, target)
	if err != nil {
		t.Fatalf("SOCKS UDP associate: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func roundTripUDP(t *testing.T, conn net.PacketConn, target M.Socksaddr, payload string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo([]byte(payload), target.UDPAddr()); err != nil {
		t.Fatalf("UDP write %q: %v", payload, err)
	}
	var buf [512]byte
	n, _, err := conn.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("UDP read %q: %v", payload, err)
	}
	if string(buf[:n]) != payload {
		t.Fatalf("UDP echo = %q, want %q", buf[:n], payload)
	}
}

func TestXHTTPXUDPSessionOutlivesPreHandshakeTimeout(t *testing.T) {
	const (
		sni            = "xhttp-mux.test"
		uuid           = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
		xhttpPath      = "/xh-mux"
		sessionTimeout = 250 * time.Millisecond
	)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	echoAddr := M.ParseSocksaddr(startEchoUDP(t))

	for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
		t.Run(mode, func(t *testing.T) {
			port := startXHTTPMuxTestServer(t, certPEM, keyPEM, sni, uuid, xhttpPath, mode, sessionTimeout, false)
			proxy := startXHTTPMuxClient(t, port, certPEM, sni, uuid, xhttpPath, mode, false)

			// 1. Active XUDP carrier must survive past pre-handshake timeout.
			udpConn := openSocksUDP(t, proxy, echoAddr)
			roundTripUDP(t, udpConn, echoAddr, "before-timeout")
			time.Sleep(4 * sessionTimeout)
			roundTripUDP(t, udpConn, echoAddr, "after-timeout")

			// 2. Authenticated XUDP carrier whose first reply arrives after
			// pre-handshake timeout (no downstream bytes yet) must also survive.
			delayedPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			delayedDone := make(chan struct{})
			go func() {
				defer close(delayedDone)
				var b [256]byte
				n, from, rerr := delayedPC.ReadFrom(b[:])
				if rerr != nil {
					return
				}
				time.Sleep(2 * sessionTimeout)
				_, _ = delayedPC.WriteTo(b[:n], from)
			}()
			t.Cleanup(func() {
				_ = delayedPC.Close()
				<-delayedDone
			})
			delayedTarget := M.SocksaddrFromNet(delayedPC.LocalAddr())
			delayedConn := openSocksUDP(t, proxy, delayedTarget)
			roundTripUDP(t, delayedConn, delayedTarget, "delayed-first-reply")
		})
	}
}

func TestXHTTPSingMuxSessionOutlivesPreHandshakeTimeout(t *testing.T) {
	const (
		sni            = "xhttp-singmux.test"
		uuid           = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
		xhttpPath      = "/xh-smux"
		sessionTimeout = 250 * time.Millisecond
	)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	echoAddr := startEchoTCP(t)

	for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
		t.Run(mode, func(t *testing.T) {
			port := startXHTTPMuxTestServer(t, certPEM, keyPEM, sni, uuid, xhttpPath, mode, sessionTimeout, true)
			proxy := startXHTTPMuxClient(t, port, certPEM, sni, uuid, xhttpPath, mode, true)

			c1, err := socks5Dial(proxy, echoAddr)
			if err != nil {
				t.Fatalf("first mux stream dial: %v", err)
			}
			defer func() { _ = c1.Close() }()
			if err := echoRoundTrip(c1); err != nil {
				t.Fatalf("first mux stream echo: %v", err)
			}

			// Keep the mux carrier alive well past pre-handshake timeout.
			time.Sleep(4 * sessionTimeout)
			if err := echoRoundTrip(c1); err != nil {
				t.Fatalf("first mux stream after pre-handshake timeout: %v", err)
			}

			// Open a second stream on the same mux carrier after the timeout.
			c2, err := socks5Dial(proxy, echoAddr)
			if err != nil {
				t.Fatalf("second mux stream dial: %v", err)
			}
			defer func() { _ = c2.Close() }()
			msg := []byte(fmt.Sprintf("second-stream-%s", mode))
			_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c2.Write(msg); err != nil {
				t.Fatalf("second mux stream write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c2, got); err != nil {
				t.Fatalf("second mux stream read: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("second mux stream echo = %q, want %q", got, msg)
			}
		})
	}
}
