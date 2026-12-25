//go:build linux && with_utls

package meshbox_test

// Loopback interoperability tests against a real Xray binary for VLESS+Reality
// (and shared helpers for xray_xhttp_test.go).
//
// Xray is taken from $MESHVPN_XRAY or from the cache that tools/fetch-xray.sh
// fills (pinned version and checksum); tests skip cleanly when absent.
//
// With -race add -gcflags=all=-d=checkptr=0 (handled by `make test-xray`):
// sing-vmess's Vision code uses unsafe pointer arithmetic that checkptr rejects.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

const xrayVersion = "v26.11.9" // keep in sync with tools/fetch-xray.sh

func xrayBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("MESHVPN_XRAY"); p != "" {
		return p
	}
	cache := os.Getenv("MESHVPN_CACHE")
	if cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			t.Skipf("Xray %s unavailable: no cache dir (%v); set MESHVPN_XRAY", xrayVersion, err)
		}
		cache = filepath.Join(dir, "meshvpn")
	}
	bin := filepath.Join(cache, "xray-"+xrayVersion, "xray")
	if _, err := os.Stat(bin); err != nil { //nolint:gosec // test-only cache path
		t.Skipf("Xray %s unavailable (%v): run tools/fetch-xray.sh or set MESHVPN_XRAY", xrayVersion, err)
	}
	return bin
}

type xrayInbound struct {
	port      uint16
	flow      string
	xhttpPath string
	xhttpMode string
}

type xrayProc struct {
	socks string
	kill  func()
}

func waitTCPPort(t *testing.T, port uint16, logPath string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			if logPath != "" {
				out, _ := os.ReadFile(logPath) //nolint:gosec // temp dir
				t.Fatalf("port %d not up: %v\nxray log:\n%s", port, err, out)
			}
			t.Fatalf("port %d not up: %v", port, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func startXrayProcess(t *testing.T, bin string, cfg map[string]any, ports ...uint16) (*xrayProc, string) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "xray.log")
	logf, err := os.Create(logPath) //nolint:gosec // temp dir
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "run", "-c", cfgPath) //nolint:gosec // test binary
	cmd.Stdout, cmd.Stderr = logf, logf
	// Xray must never outlive the test, even if the test binary is killed:
	// Pdeathsig sends SIGKILL when this process dies, and Cancel kills the group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logf.Close()
		t.Skipf("cannot start xray: %v", err)
	}
	var once sync.Once
	kill := func() {
		once.Do(func() {
			cancel()
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
			_ = logf.Close()
		})
	}
	t.Cleanup(func() {
		kill()
		if t.Failed() {
			out, _ := os.ReadFile(logPath) //nolint:gosec // temp dir
			if len(out) > 0 {
				t.Logf("xray log:\n%s", out)
			}
		}
	})
	for _, p := range ports {
		waitTCPPort(t, p, logPath)
	}
	return &xrayProc{kill: kill}, logPath
}

func startXrayServer(t *testing.T, bin, uuid, sni string, camo *realityCamouflage, ins []xrayInbound) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	target := camo.addr()
	inbounds := make([]any, 0, len(ins))
	ports := make([]uint16, 0, len(ins))
	for _, in := range ins {
		client := map[string]any{"id": uuid}
		if in.flow != "" {
			client["flow"] = in.flow
		}
		stream := map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"target":      target,
				"serverNames": []string{sni},
				"privateKey":  enc.EncodeToString(k.Bytes()),
				"shortIds":    []string{""},
			},
		}
		if in.xhttpPath != "" {
			xhttpMode := in.xhttpMode
			if xhttpMode == "" {
				xhttpMode = "auto"
			}
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": in.xhttpPath, "mode": xhttpMode}
		}
		inbounds = append(inbounds, map[string]any{
			"listen":         "127.0.0.1",
			"port":           in.port,
			"protocol":       "vless",
			"settings":       map[string]any{"decryption": "none", "clients": []any{client}},
			"streamSettings": stream,
		})
		ports = append(ports, in.port)
	}
	cfg := map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": inbounds,
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			},
		}},
	}
	_, logPath := startXrayProcess(t, bin, cfg)
	// Xray's REALITY server probes the target asynchronously on startup
	// (DetectPostHandshakeRecordsLens: ALPN 0, 1, 2). Until each key is stored,
	// authenticated handshakes sleep 5s before marking handshake complete, which
	// collides with the camouflage server's 5s ReadHeaderTimeout and closes the
	// client conn with EOF. Wait for the 3 probe connections to close before
	// waitTCPPort triggers its own connection to the target.
	if err := camo.waitClosed(3, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		waitTCPPort(t, p, logPath)
	}
	return enc.EncodeToString(k.PublicKey().Bytes())
}

func startXrayClient(t *testing.T, bin string, outbound map[string]any) *xrayProc {
	t.Helper()
	socksPort := freeTCPPort(t)
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": false},
		}},
		"outbounds": []any{outbound},
	}
	proc, _ := startXrayProcess(t, bin, cfg, socksPort)
	proc.socks = fmt.Sprintf("127.0.0.1:%d", socksPort)
	return proc
}

func xrayVLESSRealityOutbound(port uint16, uuid, flow, sni, pub string, xhttpPath, xhttpMode string) map[string]any {
	user := map[string]any{"id": uuid, "encryption": "none"}
	if flow != "" {
		user["flow"] = flow
	}
	stream := map[string]any{
		"network":  "tcp",
		"security": "reality",
		"realitySettings": map[string]any{
			"serverName":  sni,
			"publicKey":   pub,
			"shortId":     "",
			"fingerprint": "chrome",
		},
	}
	if xhttpPath != "" {
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{"path": xhttpPath, "mode": xhttpMode}
	}
	return map[string]any{
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{map[string]any{
				"address": "127.0.0.1",
				"port":    port,
				"users":   []any{user},
			}},
		},
		"streamSettings": stream,
	}
}

func startMeshboxVLESSRealityServer(t *testing.T, tag, sni, uuid, flow string, transport *meshbox.V2RayTransportSpec) (srv *meshbox.Server, port uint16, pub string) {
	t.Helper()
	hsHost, hsPort := startRealityCamouflage(t, sni)
	priv, pub := generateRealityKeys(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "warn"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	spec := vlessRealitySpec(tag, hsHost, hsPort, sni, priv, []meshbox.User{
		{Key: "uid_1:d1", UUID: uuid, Flow: flow},
	})
	spec.Transport = transport
	if err := srv.UpsertInbound(spec); err != nil {
		t.Fatal(err)
	}
	port, err = srv.InboundPort(tag)
	if err != nil {
		t.Fatal(err)
	}
	waitTCPPort(t, port, "")
	return srv, port, pub
}

type countingEcho struct {
	addr   string
	active atomic.Int64
}

func newCountingEcho(t *testing.T) *countingEcho {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &countingEcho{addr: ln.Addr().String()}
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
			e.active.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, c)
				_ = c.Close()
				e.active.Add(-1)
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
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
	return e
}

func (e *countingEcho) waitActive(t *testing.T, want int64, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for e.active.Load() > want {
		if time.Since(start) > limit {
			t.Fatalf("upstream connections still open after %v: %d, want <= %d", limit, e.active.Load(), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(start)
}

func echoTransfer(c net.Conn, n int, limit time.Duration) error {
	data := make([]byte, n)
	if _, err := rand.Read(data); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Now().Add(limit))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	werr := make(chan error, 1)
	go func() {
		_, err := c.Write(data)
		werr <- err
	}()
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read %d bytes: %w", n, err)
	}
	if err := <-werr; err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("echo of %d bytes differs", n)
	}
	return nil
}

func checkEchoTransfers(t *testing.T, socks string, echo *countingEcho) {
	t.Helper()
	dial := func(t *testing.T) net.Conn {
		t.Helper()
		c, err := socks5Dial(socks, echo.addr)
		if err != nil {
			t.Fatalf("socks dial: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	for _, size := range []int{1 << 10, 4 << 20} {
		t.Run(fmt.Sprintf("echo-%dKiB", size>>10), func(t *testing.T) {
			if err := echoTransfer(dial(t), size, 60*time.Second); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("concurrent", func(t *testing.T) {
		const sessions, size = 8, 256 << 10
		conns := make([]net.Conn, sessions)
		for i := range conns {
			conns[i] = dial(t)
		}
		errs := make(chan error, sessions)
		for _, c := range conns {
			go func() { errs <- echoTransfer(c, size, 60*time.Second) }()
		}
		for range conns {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
}

func TestXrayVLESSReality(t *testing.T) {
	bin := xrayBinary(t)
	const sni, uuid = "reality.test", "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	flows := []struct {
		name string
		flow string
	}{
		{name: "plain", flow: ""},
		{name: "vision", flow: "xtls-rprx-vision"},
	}

	t.Run("meshbox-client-to-xray-server", func(t *testing.T) {
		for _, tc := range flows {
			t.Run(tc.name, func(t *testing.T) {
				camo := startRealityCamouflageServer(t, sni)
				port := freeTCPPort(t)
				pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
					{port: port, flow: tc.flow},
				})
				_, socks := startClientBox(t, vlessClientOutbound(port, uuid, tc.flow, sni, pub))
				echo := newCountingEcho(t)
				checkEchoTransfers(t, socks, echo)
			})
		}
	})

	t.Run("xray-client-to-meshbox-server", func(t *testing.T) {
		for _, tc := range flows {
			t.Run(tc.name, func(t *testing.T) {
				srv, port, pub := startMeshboxVLESSRealityServer(t, "vless-"+tc.name, sni, uuid, tc.flow, nil)
				x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, tc.flow, sni, pub, "", ""))
				echo := newCountingEcho(t)
				checkEchoTransfers(t, x.socks, echo)

				t.Run("session-kill", func(t *testing.T) {
					echo.waitActive(t, 0, 15*time.Second)
					c, err := socks5Dial(x.socks, echo.addr)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = c.Close() }()
					if err := echoRoundTrip(c); err != nil {
						t.Fatalf("round trip before kill: %v", err)
					}
					sessions := srv.Sessions()
					if len(sessions["uid_1:d1"]) != 1 {
						t.Fatalf("Sessions = %+v, want 1 session for uid_1:d1", sessions)
					}
					if killed := srv.KillSessions("uid_1:d1"); killed != 1 {
						t.Fatalf("KillSessions = %d, want 1", killed)
					}
					took := waitConnClosed(t, c, 2*time.Second)
					t.Logf("Xray client session killed in %v", took)
				})
			})
		}
	})
}

func TestXrayVLESSRealityMultipleServerNames(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni1   = "alpha.reality.test"
		sni2   = "beta.reality.test"
		sniBad = "gamma.reality.test"
		uuid   = "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	)

	hsHost, hsPort := startRealityCamouflage(t, sni1, sni2, sniBad)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "warn"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if err := srv.UpsertInbound(meshbox.VLESSRealityInbound{
		Tag:        "vless-xray-multi-sni",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: "uid_1:d1", UUID: uuid}},
		Reality: meshbox.RealityConfig{
			ServerNames:         []string{sni1, sni2},
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{""},
		},
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("vless-xray-multi-sni")
	if err != nil {
		t.Fatal(err)
	}
	waitTCPPort(t, port, "")

	for _, sni := range []string{sni1, sni2} {
		t.Run("accept_"+sni, func(t *testing.T) {
			x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, "", ""))
			c, err := socks5Dial(x.socks, echo)
			if err != nil {
				t.Fatalf("xray dial with accepted SNI %q: %v", sni, err)
			}
			defer func() { _ = c.Close() }()
			if err := echoRoundTrip(c); err != nil {
				t.Fatalf("xray echo with accepted SNI %q: %v", sni, err)
			}
		})
	}

	t.Run("reject_"+sniBad, func(t *testing.T) {
		x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sniBad, pub, "", ""))
		c, err := socks5Dial(x.socks, echo)
		if err == nil {
			err = echoRoundTrip(c)
			_ = c.Close()
		}
		if err == nil {
			t.Fatalf("expected xray handshake with unlisted SNI %q to be rejected", sniBad)
		}
	})
}
