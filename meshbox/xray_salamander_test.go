//go:build linux && with_utls && with_quic

package meshbox_test

// Loopback interoperability tests for Hysteria2 with and without Salamander
// UDP obfuscation across meshbox <-> meshbox and meshbox <-> Xray (v26.11.9)
// in both directions, covering TCP/UDP echo, password/obfs mismatch rejection,
// and user session termination within 2 seconds.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"meshvpn.local/engine/meshbox"
)

func certSHA256Hex(t *testing.T, certPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("failed to decode certificate PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

func waitUDPPortBound(t *testing.T, port uint16, logPath string) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(10 * time.Second)
	for {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				return
			}
			t.Fatalf("probe udp port %d: %v", port, err)
		}
		_ = pc.Close()
		if time.Now().After(deadline) {
			if logPath != "" {
				out, _ := os.ReadFile(logPath) //nolint:gosec // temp dir
				t.Fatalf("udp port %d not bound: xray log:\n%s", port, out)
			}
			t.Fatalf("udp port %d not bound", port)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func hy2MeshboxClientOutbound(port uint16, password, sni, obfsPassword string) map[string]any {
	out := hysteria2ClientOutbound(port, password, sni)
	if obfsPassword != "" {
		out["obfs"] = map[string]any{
			"type":     "salamander",
			"password": obfsPassword,
		}
	}
	return out
}

func startMeshboxHy2Server(t *testing.T, tag, sni, certPEM, keyPEM, userKey, password, obfsPassword string) (*meshbox.Server, uint16) {
	t.Helper()
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	spec := meshbox.Hysteria2Inbound{
		Tag:        tag,
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: userKey, Password: password}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			ALPN:        []string{"h3"},
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}
	if obfsPassword != "" {
		spec.ObfsType = "salamander"
		spec.ObfsPassword = obfsPassword
	}
	if err := srv.UpsertInbound(spec); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort(tag)
	if err != nil {
		t.Fatal(err)
	}
	return srv, port
}

func startXrayHy2Server(t *testing.T, bin, certPEM, keyPEM, password, obfsPassword string) uint16 {
	t.Helper()
	port := freeTCPPort(t)
	stream := map[string]any{
		"network": "hysteria",
		"hysteriaSettings": map[string]any{
			"version": 2,
		},
		"security": "tls",
		"tlsSettings": map[string]any{
			"alpn": []string{"h3"},
			"certificates": []any{map[string]any{
				"certificate": []string{certPEM},
				"key":         []string{keyPEM},
			}},
		},
	}
	if obfsPassword != "" {
		stream["finalmask"] = map[string]any{
			"udp": []any{map[string]any{
				"type":     "salamander",
				"settings": map[string]any{"password": obfsPassword},
			}},
		}
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"clients": []any{map[string]any{"auth": password, "email": "uid_1:d1"}},
			},
			"streamSettings": stream,
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			},
		}},
	}
	_, logPath := startXrayProcess(t, bin, cfg)
	waitUDPPortBound(t, port, logPath)
	return port
}

func xrayHy2Outbound(port uint16, password, sni, certSHA256, obfsPassword string) map[string]any {
	stream := map[string]any{
		"network": "hysteria",
		"hysteriaSettings": map[string]any{
			"version": 2,
			"auth":    password,
		},
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName":           sni,
			"alpn":                 []string{"h3"},
			"pinnedPeerCertSha256": certSHA256,
		},
	}
	if obfsPassword != "" {
		stream["finalmask"] = map[string]any{
			"udp": []any{map[string]any{
				"type":     "salamander",
				"settings": map[string]any{"password": obfsPassword},
			}},
		}
	}
	return map[string]any{
		"protocol": "hysteria",
		"settings": map[string]any{
			"version": 2,
			"address": "127.0.0.1",
			"port":    port,
		},
		"streamSettings": stream,
	}
}

func startXrayHy2Client(t *testing.T, bin string, outbound map[string]any) *xrayProc {
	t.Helper()
	socksPort := freeTCPPort(t)
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
		}},
		"outbounds": []any{outbound},
	}
	proc, _ := startXrayProcess(t, bin, cfg, socksPort)
	proc.socks = fmt.Sprintf("127.0.0.1:%d", socksPort)
	return proc
}

type socks5UDPAssoc struct {
	ctrl  net.Conn
	udp   *net.UDPConn
	relay *net.UDPAddr
}

func openSOCKS5UDP(t *testing.T, socksAddr string) *socks5UDPAssoc {
	t.Helper()
	ctrl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("socks5 udp ctrl dial: %v", err)
	}
	_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := ctrl.Write([]byte{5, 1, 0}); err != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 greeting write: %v", err)
	}
	choice := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, choice); err != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 greeting read: %v", err)
	}
	if choice[0] != 5 || choice[1] != 0 {
		_ = ctrl.Close()
		t.Fatalf("socks5 greeting choice = %v, want [5 0]", choice)
	}
	if _, err := ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 udp associate write: %v", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(ctrl, hdr); err != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 udp associate reply: %v", err)
	}
	if hdr[0] != 5 || hdr[1] != 0 {
		_ = ctrl.Close()
		t.Fatalf("socks5 udp associate status = %d", hdr[1])
	}
	var host string
	switch hdr[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(ctrl, ip); err != nil {
			_ = ctrl.Close()
			t.Fatal(err)
		}
		host = net.IP(ip).String()
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(ctrl, ip); err != nil {
			_ = ctrl.Close()
			t.Fatal(err)
		}
		host = net.IP(ip).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(ctrl, l); err != nil {
			_ = ctrl.Close()
			t.Fatal(err)
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(ctrl, dom); err != nil {
			_ = ctrl.Close()
			t.Fatal(err)
		}
		host = string(dom)
	default:
		_ = ctrl.Close()
		t.Fatalf("unexpected socks5 ATYP %d", hdr[3])
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, portBuf); err != nil {
		_ = ctrl.Close()
		t.Fatal(err)
	}
	_ = ctrl.SetDeadline(time.Time{})

	relayPort := int(binary.BigEndian.Uint16(portBuf))
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		proxyHost, _, _ := net.SplitHostPort(socksAddr)
		host = proxyHost
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(relayPort)))
	if err != nil {
		_ = ctrl.Close()
		t.Fatal(err)
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = ctrl.Close()
		t.Fatal(err)
	}
	a := &socks5UDPAssoc{ctrl: ctrl, udp: udpConn, relay: relay}
	t.Cleanup(a.close)
	return a
}

func (a *socks5UDPAssoc) close() {
	_ = a.udp.Close()
	_ = a.ctrl.Close()
}

func (a *socks5UDPAssoc) echo(target string, payload []byte, timeout time.Duration) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return fmt.Errorf("expected ipv4 target %q", target)
	}
	pkt := make([]byte, 0, 10+len(payload))
	pkt = append(pkt, 0, 0, 0, 1)
	pkt = append(pkt, ip...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(port)) //nolint:gosec // port from listener
	pkt = append(pkt, payload...)

	_ = a.udp.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = a.udp.SetDeadline(time.Time{}) }()
	if _, err := a.udp.WriteToUDP(pkt, a.relay); err != nil {
		return fmt.Errorf("socks5 udp write: %w", err)
	}
	buf := make([]byte, 4096)
	n, _, err := a.udp.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("socks5 udp read: %w", err)
	}
	got, err := unwrapSOCKS5UDP(buf[:n])
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("udp echo mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
	return nil
}

func unwrapSOCKS5UDP(pkt []byte) ([]byte, error) {
	if len(pkt) < 4 {
		return nil, fmt.Errorf("short socks5 udp packet: %d", len(pkt))
	}
	if pkt[2] != 0 {
		return nil, fmt.Errorf("unexpected socks5 udp frag=%d", pkt[2])
	}
	var hdrLen int
	switch pkt[3] {
	case 1:
		hdrLen = 4 + 4 + 2
	case 4:
		hdrLen = 4 + 16 + 2
	case 3:
		if len(pkt) < 5 {
			return nil, errors.New("short socks5 domain packet")
		}
		hdrLen = 4 + 1 + int(pkt[4]) + 2
	default:
		return nil, fmt.Errorf("unsupported socks5 ATYP %d", pkt[3])
	}
	if len(pkt) < hdrLen {
		return nil, fmt.Errorf("truncated socks5 udp header: %d < %d", len(pkt), hdrLen)
	}
	return pkt[hdrLen:], nil
}

func checkUDPEcho(t *testing.T, socks string, udpTarget string) {
	t.Helper()
	assoc := openSOCKS5UDP(t, socks)
	for _, size := range []int{16, 1100} {
		payload := make([]byte, size)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		if err := assoc.echo(udpTarget, payload, 5*time.Second); err != nil {
			t.Fatalf("udp echo (%dB): %v", size, err)
		}
	}
}

func assertSOCKSRejected(t *testing.T, socks, tcpTarget, udpTarget string) {
	t.Helper()
	if c, err := socks5Dial(socks, tcpTarget); err == nil {
		err = echoRoundTrip(c)
		_ = c.Close()
		if err == nil {
			t.Fatal("expected TCP roundtrip to fail on mismatched credentials/obfs")
		}
	}
	assoc := openSOCKS5UDP(t, socks)
	if err := assoc.echo(udpTarget, []byte("reject-probe"), 2*time.Second); err == nil {
		t.Fatal("expected UDP echo to fail on mismatched credentials/obfs")
	}
}

func checkMeshboxTCPSessionKill(t *testing.T, srv *meshbox.Server, userKey, socks, tcpTarget string) {
	t.Helper()
	c, err := socks5Dial(socks, tcpTarget)
	if err != nil {
		t.Fatalf("dial before kill: %v", err)
	}
	defer func() { _ = c.Close() }()
	if err := echoRoundTrip(c); err != nil {
		t.Fatalf("echo before kill: %v", err)
	}
	if got := srv.Sessions()[userKey]; len(got) == 0 {
		t.Fatalf("expected active session for %s before KillSessions, got %+v", userKey, srv.Sessions())
	}
	if killed := srv.KillSessions(userKey); killed < 1 {
		t.Fatalf("KillSessions(%s) = %d, want >= 1", userKey, killed)
	}
	took := waitConnClosed(t, c, 2*time.Second)
	t.Logf("TCP session for %s killed in %v", userKey, took)
	if rem := srv.Sessions()[userKey]; len(rem) != 0 {
		t.Fatalf("expected 0 sessions after KillSessions, got %+v", rem)
	}
}

func checkMeshboxUDPSessionKill(t *testing.T, srv *meshbox.Server, userKey string, cli *meshbox.Box, udpTarget string) {
	t.Helper()
	out, ok := cli.Outbound().Outbound("proxy")
	if !ok {
		t.Fatal("missing proxy outbound")
	}
	dst := M.ParseSocksaddr(udpTarget)
	pc, err := out.ListenPacket(context.Background(), dst)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	if _, err := pc.WriteTo([]byte("udp-kill-ping"), dst.UDPAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp-kill-ping" {
		t.Fatalf("UDP echo = %q, err=%v", buf[:n], err)
	}
	_ = pc.SetReadDeadline(time.Time{})

	if got := srv.Sessions()[userKey]; len(got) == 0 {
		t.Fatalf("expected active UDP session for %s, got %+v", userKey, srv.Sessions())
	}
	if killed := srv.KillSessions(userKey); killed < 1 {
		t.Fatalf("KillSessions(%s) = %d, want >= 1", userKey, killed)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("expected UDP packet conn read to fail after KillSessions")
	} else {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("UDP session stayed open > 2s after KillSessions: %v", err)
		}
	}
}

func checkSalamanderMismatches(t *testing.T, tcObfs, authPass, badAuth, obfsPass, badObfs, tcpTarget, udpTarget string, startSOCKS func(auth, obfs string) string) {
	t.Helper()
	t.Run("mismatch-auth", func(t *testing.T) {
		assertSOCKSRejected(t, startSOCKS(badAuth, tcObfs), tcpTarget, udpTarget)
	})
	if tcObfs != "" {
		t.Run("mismatch-salamander", func(t *testing.T) {
			assertSOCKSRejected(t, startSOCKS(authPass, badObfs), tcpTarget, udpTarget)
		})
		t.Run("missing-salamander", func(t *testing.T) {
			assertSOCKSRejected(t, startSOCKS(authPass, ""), tcpTarget, udpTarget)
		})
	} else {
		t.Run("unexpected-salamander", func(t *testing.T) {
			assertSOCKSRejected(t, startSOCKS(authPass, obfsPass), tcpTarget, udpTarget)
		})
	}
}

func TestXrayHysteria2Salamander(t *testing.T) {
	const (
		sni      = "hy2-salamander.test"
		userKey  = "uid_1:d1"
		authPass = "hy2-auth-secret-1" //nolint:gosec // test fixture value
		badAuth  = "hy2-auth-wrong"
		obfsPass = "salamander-psk-secret-1" //nolint:gosec // test fixture value
		badObfs  = "salamander-psk-wrong"
	)

	modes := []struct {
		name string
		obfs string
	}{
		{name: "plain", obfs: ""},
		{name: "salamander", obfs: obfsPass},
	}

	t.Run("meshbox-to-meshbox", func(t *testing.T) {
		for _, tc := range modes {
			t.Run(tc.name, func(t *testing.T) {
				certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
				echo := newCountingEcho(t)
				udpEcho := startEchoUDP(t)
				srv, port := startMeshboxHy2Server(t, "hy2-mb-"+tc.name, sni, certPEM, keyPEM, userKey, authPass, tc.obfs)

				cli, socks := startClientBox(t, hy2MeshboxClientOutbound(port, authPass, sni, tc.obfs))
				t.Run("tcp", func(t *testing.T) {
					checkEchoTransfers(t, socks, echo)
				})
				t.Run("udp", func(t *testing.T) {
					checkUDPEcho(t, socks, udpEcho)
				})
				checkSalamanderMismatches(t, tc.obfs, authPass, badAuth, obfsPass, badObfs, echo.addr, udpEcho, func(auth, obfs string) string {
					_, s := startClientBox(t, hy2MeshboxClientOutbound(port, auth, sni, obfs))
					return s
				})
				t.Run("kill-tcp", func(t *testing.T) {
					echo.waitActive(t, 0, 15*time.Second)
					checkMeshboxTCPSessionKill(t, srv, userKey, socks, echo.addr)
				})
				t.Run("kill-udp", func(t *testing.T) {
					checkMeshboxUDPSessionKill(t, srv, userKey, cli, udpEcho)
				})
			})
		}
	})

	t.Run("meshbox-client-to-xray-server", func(t *testing.T) {
		bin := xrayBinary(t)
		for _, tc := range modes {
			t.Run(tc.name, func(t *testing.T) {
				certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
				echo := newCountingEcho(t)
				udpEcho := startEchoUDP(t)
				port := startXrayHy2Server(t, bin, certPEM, keyPEM, authPass, tc.obfs)

				_, socks := startClientBox(t, hy2MeshboxClientOutbound(port, authPass, sni, tc.obfs))
				t.Run("tcp", func(t *testing.T) {
					checkEchoTransfers(t, socks, echo)
				})
				t.Run("udp", func(t *testing.T) {
					checkUDPEcho(t, socks, udpEcho)
				})
				checkSalamanderMismatches(t, tc.obfs, authPass, badAuth, obfsPass, badObfs, echo.addr, udpEcho, func(auth, obfs string) string {
					_, s := startClientBox(t, hy2MeshboxClientOutbound(port, auth, sni, obfs))
					return s
				})
			})
		}
	})

	t.Run("xray-client-to-meshbox-server", func(t *testing.T) {
		bin := xrayBinary(t)
		for _, tc := range modes {
			t.Run(tc.name, func(t *testing.T) {
				certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
				certPin := certSHA256Hex(t, certPEM)
				echo := newCountingEcho(t)
				udpEcho := startEchoUDP(t)
				srv, port := startMeshboxHy2Server(t, "hy2-xray-"+tc.name, sni, certPEM, keyPEM, userKey, authPass, tc.obfs)

				x := startXrayHy2Client(t, bin, xrayHy2Outbound(port, authPass, sni, certPin, tc.obfs))
				t.Run("tcp", func(t *testing.T) {
					checkEchoTransfers(t, x.socks, echo)
				})
				t.Run("udp", func(t *testing.T) {
					checkUDPEcho(t, x.socks, udpEcho)
				})
				checkSalamanderMismatches(t, tc.obfs, authPass, badAuth, obfsPass, badObfs, echo.addr, udpEcho, func(auth, obfs string) string {
					return startXrayHy2Client(t, bin, xrayHy2Outbound(port, auth, sni, certPin, obfs)).socks
				})
				t.Run("kill-tcp", func(t *testing.T) {
					echo.waitActive(t, 0, 15*time.Second)
					checkMeshboxTCPSessionKill(t, srv, userKey, x.socks, echo.addr)
				})
				t.Run("kill-udp", func(t *testing.T) {
					assoc := openSOCKS5UDP(t, x.socks)
					if err := assoc.echo(udpEcho, []byte("xray-udp-before-kill"), 5*time.Second); err != nil {
						t.Fatalf("udp echo before kill: %v", err)
					}
					if got := srv.Sessions()[userKey]; len(got) == 0 {
						t.Fatalf("expected active UDP session for %s, got %+v", userKey, srv.Sessions())
					}
					if killed := srv.KillSessions(userKey); killed < 1 {
						t.Fatalf("KillSessions(%s) = %d, want >= 1", userKey, killed)
					}
					deadline := time.Now().Add(2 * time.Second)
					for len(srv.Sessions()[userKey]) != 0 {
						if time.Now().After(deadline) {
							t.Fatalf("UDP session for %s still tracked after 2s: %+v", userKey, srv.Sessions())
						}
						time.Sleep(20 * time.Millisecond)
					}
				})
			})
		}
	})
}
