//go:build linux && with_utls

package meshbox_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"meshvpn.local/engine/meshbox"
)

const (
	xudpUUID   = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	xudpSNI    = "xudp.test"
	xudpVision = "xtls-rprx-vision"
)

type xudpTLS struct {
	certPEM string
	keyPEM  string
	cert    tls.Certificate
}

func newXUDPTLS(t *testing.T) xudpTLS {
	t.Helper()
	certPEM, keyPEM := generateSelfSignedCertPEM(t, xudpSNI)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return xudpTLS{certPEM: certPEM, keyPEM: keyPEM, cert: cert}
}

func startXUDPServer(t *testing.T, bin, flow string, cert xudpTLS, xray bool, redirect string) uint16 {
	t.Helper()
	port := freeTCPPort(t)
	if xray {
		freedom := map[string]any{
			"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
		}
		if redirect != "" {
			freedom["redirect"] = redirect
		}
		startXrayProcess(t, bin, map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{
				"listen": "127.0.0.1", "port": port, "protocol": "vless",
				"settings": map[string]any{
					"decryption": "none", "clients": []any{map[string]any{"id": xudpUUID, "flow": flow}},
				},
				"streamSettings": map[string]any{
					"network": "tcp", "security": "tls",
					"tlsSettings": map[string]any{"certificates": []any{map[string]any{
						"certificate": []string{cert.certPEM}, "key": []string{cert.keyPEM},
					}}},
				},
			}},
			"outbounds": []any{map[string]any{"protocol": "freedom", "settings": freedom}},
		}, port)
		return port
	}

	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "vless", "tag": "xudp-in", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"uuid": xudpUUID, "flow": flow}},
			"tls":   map[string]any{"enabled": true, "certificate": cert.certPEM, "key": cert.keyPEM},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	box, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	if err := box.Start(); err != nil {
		t.Fatal(err)
	}
	return port
}

func startXUDPClient(t *testing.T, bin, flow string, cert xudpTLS, port uint16, xray bool, udp443 string) string {
	t.Helper()
	if !xray {
		_, proxy := startClientBox(t, map[string]any{
			"type": "vless", "server": "127.0.0.1", "server_port": port, "uuid": xudpUUID,
			"flow": flow, "packet_encoding": "xudp",
			"tls": map[string]any{"enabled": true, "server_name": xudpSNI, "certificate": cert.certPEM},
		})
		return proxy
	}
	out := xrayVLESSRealityOutbound(port, xudpUUID, flow, "", "", "", "")
	out["streamSettings"] = map[string]any{
		"network": "tcp", "security": "tls",
		"tlsSettings": map[string]any{
			"serverName": xudpSNI, "pinnedPeerCertSha256": fmt.Sprintf("%x", sha256.Sum256(cert.cert.Certificate[0])),
		},
	}
	if flow == "" {
		out["mux"] = map[string]any{
			"enabled": true, "concurrency": -1, "xudpConcurrency": 8, "xudpProxyUDP443": udp443,
		}
	} else {
		// Vision converts UDP to XUDP itself. Mux.Cool would select its own
		// carrier and bypass the Vision UDP path.
		out["mux"] = map[string]any{"enabled": false}
	}
	socksPort := freeTCPPort(t)
	startXrayProcess(t, bin, map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
		}},
		"outbounds": []any{out},
	}, socksPort)
	return fmt.Sprintf("127.0.0.1:%d", socksPort)
}

// Inspect the first VLESS request between two ordinary loopback TLS sessions.
// A successful UDP echo over command 3 (Mux) requires XUDP framing, while native
// VLESS UDP uses command 2. Check the Vision add-on on the same connection.
func observeXUDP(t *testing.T, upstream uint16, flow string, cert xudpTLS) (uint16, *atomic.Int64) {
	t.Helper()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert.cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(cert.certPEM)) {
		t.Fatal("could not trust loopback TLS certificate")
	}
	upstreamTLS := &tls.Config{RootCAs: roots, ServerName: xudpSNI, MinVersion: tls.VersionTLS13}
	ctx, cancel := context.WithCancel(context.Background())
	var observed atomic.Int64
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer func() { _ = conn.Close() }()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				reader := bufio.NewReader(conn)
				prefix, err := reader.Peek(18) // version, UUID, add-on length
				if err != nil {
					return
				}
				header, err := reader.Peek(19 + int(prefix[17]))
				if err != nil {
					t.Errorf("incomplete VLESS request header: %v", err)
					return
				}
				if cmd := header[len(header)-1]; cmd != 3 {
					t.Errorf("VLESS command = %d, want Mux (3) for XUDP", cmd)
					return
				}
				var wantAddons []byte
				if flow != "" {
					wantAddons = append([]byte{0x0a, byte(len(flow))}, flow...) //nolint:gosec // test fixture value
				}
				if !bytes.Equal(header[18:len(header)-1], wantAddons) {
					t.Errorf("VLESS add-ons do not advertise configured flow %q", flow)
					return
				}
				observed.Add(1)
				_ = conn.SetReadDeadline(time.Time{})
				backend, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4",
					fmt.Sprintf("127.0.0.1:%d", upstream), upstreamTLS)
				if err != nil {
					t.Errorf("dial upstream VLESS listener: %v", err)
					return
				}
				defer func() { _ = backend.Close() }()
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(backend, reader)
					_ = backend.NetConn().Close()
				}()
				_, _ = io.Copy(conn, backend)
				_ = conn.Close()
				<-done
			})
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		workers.Wait()
	})
	return uint16(listener.Addr().(*net.TCPAddr).Port), &observed //nolint:gosec // test fixture value
}

type xudpEcho struct {
	address M.Socksaddr
	marker  byte
}

func startXUDPEcho(t *testing.T, marker byte) xudpEcho {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		buf[0] = marker
		for {
			n, addr, err := conn.ReadFrom(buf[1:])
			if err != nil {
				return
			}
			_, _ = conn.WriteTo(buf[:n+1], addr)
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return xudpEcho{address: M.SocksaddrFromNet(conn.LocalAddr()), marker: marker}
}

func openXUDPAssociation(t *testing.T, proxy string, target M.Socksaddr) net.PacketConn {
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

func sendXUDP(t *testing.T, conn net.PacketConn, target M.Socksaddr, payload string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo([]byte(payload), target.UDPAddr()); err != nil {
		t.Fatalf("send %q to %s: %v", payload, target, err)
	}
}

func expectXUDP(t *testing.T, conn net.PacketConn, target M.Socksaddr, marker byte, payload string) {
	t.Helper()
	var response [512]byte
	n, from, err := conn.ReadFrom(response[:])
	if err != nil {
		t.Fatalf("receive %q from %s: %v", payload, target, err)
	}
	want := append([]byte{marker}, payload...)
	if from.String() != target.String() || !bytes.Equal(response[:n], want) {
		t.Fatalf("echo = %q from %s, want %q from %s", response[:n], from, want, target)
	}
}

func checkXUDPFlows(t *testing.T, proxy string, first, second xudpEcho) {
	t.Helper()
	a := openXUDPAssociation(t, proxy, first.address)
	b := openXUDPAssociation(t, proxy, second.address)

	sendXUDP(t, a, first.address, "first association")
	sendXUDP(t, b, second.address, "second association")
	expectXUDP(t, b, second.address, second.marker, "second association")
	expectXUDP(t, a, first.address, first.marker, "first association")
	_ = a.Close()

	// Reopen the first association while the second is live. Distinct payloads
	// at the same destination check demultiplexing by flow as well as by address.
	reopened := openXUDPAssociation(t, proxy, first.address)
	sibling := openXUDPAssociation(t, proxy, first.address)
	sendXUDP(t, reopened, first.address, "reopened association")
	sendXUDP(t, sibling, first.address, "same destination, different association")
	sendXUDP(t, b, second.address, "second association still live")
	expectXUDP(t, sibling, first.address, first.marker, "same destination, different association")
	expectXUDP(t, b, second.address, second.marker, "second association still live")
	expectXUDP(t, reopened, first.address, first.marker, "reopened association")
}

func TestXrayVLESSXUDP(t *testing.T) {
	bin := xrayBinary(t)
	for _, pairing := range []struct {
		name       string
		xrayClient bool
		xrayServer bool
	}{
		{name: "meshbox-client-to-xray-server", xrayServer: true},
		{name: "xray-client-to-meshbox-server", xrayClient: true},
		{name: "meshbox-client-to-meshbox-server"},
	} {
		for _, mode := range []struct{ name, flow string }{{"plain", ""}, {"vision", xudpVision}} {
			t.Run(pairing.name+"/"+mode.name, func(t *testing.T) {
				cert := newXUDPTLS(t)
				port := startXUDPServer(t, bin, mode.flow, cert, pairing.xrayServer, "")
				tapPort, observed := observeXUDP(t, port, mode.flow, cert)
				first, second := startXUDPEcho(t, 'A'), startXUDPEcho(t, 'B')
				for _, phase := range []string{"initial", "reconnect"} {
					t.Run(phase, func(t *testing.T) {
						before := observed.Load()
						proxy := startXUDPClient(t, bin, mode.flow, cert, tapPort, pairing.xrayClient, "allow")
						checkXUDPFlows(t, proxy, first, second)
						if observed.Load() <= before {
							t.Error("relay observed no new VLESS XUDP carrier")
						}
					})
				}
			})
		}
	}
}
