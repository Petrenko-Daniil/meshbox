//go:build linux && with_utls && with_xhttp

package meshbox_test

// Loopback interoperability and conformance tests for XHTTP transport modes
// (stream-up, packet-up, stream-one, and auto) across meshbox <-> meshbox and
// meshbox <-> Xray (v26.11.9) in both directions, including Xray-conformant
// mode acceptance/rejection matrices and TCP half-close behavior.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func startMeshboxXHTTPServer(t *testing.T, tlsMode, certPEM, keyPEM, sni, uuid, xhttpPath, serverMode string) (uint16, string) {
	t.Helper()
	if tlsMode == "reality" {
		tMap := map[string]any{
			"type": "xhttp",
			"path": xhttpPath,
		}
		if serverMode != "" {
			tMap["mode"] = serverMode
		}
		raw, err := json.Marshal(tMap)
		if err != nil {
			t.Fatal(err)
		}
		_, port, pub := startMeshboxVLESSRealityServer(t, "xhttp-"+tlsMode, sni, uuid, "", &meshbox.V2RayTransportSpec{Raw: raw})
		return port, pub
	}

	port := freeTCPPort(t)
	transport := map[string]any{
		"type": "xhttp",
		"path": xhttpPath,
	}
	if serverMode != "" {
		transport["mode"] = serverMode
	}
	inbound := map[string]any{
		"type":        "vless",
		"tag":         "xhttp-" + tlsMode,
		"listen":      "127.0.0.1",
		"listen_port": port,
		"users":       []any{map[string]any{"uuid": uuid}},
		"transport":   transport,
	}
	if tlsMode == "tls" {
		inbound["tls"] = map[string]any{
			"enabled":     true,
			"server_name": sni,
			"certificate": certPEM,
			"key":         keyPEM,
		}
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
	waitTCPPort(t, port, "")
	return port, ""
}

func meshboxXHTTPClientOutbound(port uint16, tlsMode, certPEM, sni, pub, uuid, xhttpPath, mode string, alpn []string) map[string]any {
	out := map[string]any{
		"type":        "vless",
		"tag":         "proxy",
		"server":      "127.0.0.1",
		"server_port": port,
		"uuid":        uuid,
		"transport": map[string]any{
			"type":            "xhttp",
			"path":            xhttpPath,
			"mode":            mode,
			"x_padding_bytes": "100-1000",
		},
	}
	switch tlsMode {
	case "reality":
		out["tls"] = map[string]any{
			"enabled":     true,
			"server_name": sni,
			"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality":     map[string]any{"enabled": true, "public_key": pub, "short_id": ""},
		}
	case "tls":
		tlsCfg := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"certificate": certPEM,
		}
		if len(alpn) > 0 {
			tlsCfg["alpn"] = alpn
		}
		out["tls"] = tlsCfg
	}
	return out
}

// startHalfCloseServer listens on loopback, reads all bytes from the client
// until EOF, echoes them back prefixed with "reply:", and closes.
func startHalfCloseServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				req, err := io.ReadAll(c)
				if err != nil {
					return
				}
				resp := append([]byte("reply:"), req...)
				_, _ = c.Write(resp)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func runClientHalfClose(t *testing.T, socks, target string, payload []byte) (got []byte, elapsed time.Duration, err error) {
	t.Helper()
	const deadlineBudget = 5 * time.Second
	c, err := socks5Dial(socks, target)
	if err != nil {
		t.Fatalf("socks dial for half-close: %v", err)
	}
	defer func() { _ = c.Close() }()

	tc, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("socks conn %T does not support CloseWrite", c)
	}
	_ = c.SetDeadline(time.Now().Add(deadlineBudget))
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	start := time.Now()
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err = io.ReadAll(c)
	return got, time.Since(start), err
}

// verifyClientHalfCloseDelivered asserts that client CloseWrite propagates
// upload EOF to the target and delivers its EOF-triggered reply before EOF.
func verifyClientHalfCloseDelivered(t *testing.T, socks, target string) {
	t.Helper()
	payload := []byte("half-close-payload")
	got, elapsed, err := runClientHalfClose(t, socks, target, payload)
	if err != nil {
		t.Fatalf("read after CloseWrite failed in %v: %v (got=%q)", elapsed, err, got)
	}
	want := append([]byte("reply:"), payload...)
	if !bytes.Equal(got, want) {
		t.Fatalf("half-close reply = %q, want %q", got, want)
	}
	t.Logf("half-close delivered reply in %v", elapsed)
}

// verifyClientHalfCloseUnsupported asserts that client-initiated TCP half-close
// (CloseWrite) closes the session quickly without returning an EOF-triggered
// reply and without hanging until the deadline (expected for packet-up, where
// upload EOF is inexpressible on the wire, and for Xray v26.11.9).
func verifyClientHalfCloseUnsupported(t *testing.T, socks, target string) {
	t.Helper()
	const maxDuration = 3 * time.Second
	got, elapsed, err := runClientHalfClose(t, socks, target, []byte("half-close-payload"))
	var ne net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("half-close hung until deadline (%v): %v", elapsed, err)
	}
	if elapsed > maxDuration {
		t.Fatalf("half-close teardown took %v (> %v), expected fast close without hanging (got=%q, err=%v)", elapsed, maxDuration, got, err)
	}
	if len(got) > 0 {
		t.Fatalf("half-close unexpectedly received reply %q (err=%v); expected no reply", got, err)
	}
	t.Logf("half-close closed cleanly without reply in %v (err=%v)", elapsed, err)
}

func verifyAcceptedEcho(t *testing.T, socks, target string) {
	t.Helper()
	c, err := socks5Dial(socks, target)
	if err != nil {
		t.Fatalf("expected connection to succeed, dial failed: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := echoRoundTrip(c); err != nil {
		t.Fatalf("expected connection to succeed, echo failed: %v", err)
	}
}

func verifyRejectedDialFast(t *testing.T, socks, target string, maxDuration time.Duration) {
	t.Helper()
	const dialBudget = 2 * time.Second
	start := time.Now()
	c, err := socks5Dial(socks, target)
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(dialBudget))
		msg := []byte("meshbox-ping")
		if _, err = c.Write(msg); err == nil {
			got := make([]byte, len(msg))
			_, err = io.ReadFull(c, got)
		}
		_ = c.Close()
	}
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected connection to be rejected, but round-trip succeeded")
	}
	if elapsed > maxDuration {
		t.Fatalf("rejection took %v (> %v), expected fast failure without hanging: %v", elapsed, maxDuration, err)
	}
	t.Logf("rejected cleanly in %v: %v", elapsed, err)
}

func modeMatrixExpectation(serverMode, clientMode string) bool {
	switch serverMode {
	case "", "auto":
		return true
	case "stream-one":
		return clientMode == "stream-one" || clientMode == "auto"
	case "stream-up":
		return clientMode == "stream-up" || clientMode == "stream-one" || clientMode == "auto"
	case "packet-up":
		return clientMode == "packet-up"
	default:
		return false
	}
}

func TestXrayXHTTPModes(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "reality.test"
		uuid      = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
		xhttpPath = "/xh-modes"
	)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)

	t.Run("meshbox-to-meshbox", func(t *testing.T) {
		cases := []struct {
			name    string
			tlsMode string
			alpn    []string
			modes   []string
		}{
			{name: "h1-cleartext", tlsMode: "none", modes: []string{"stream-up", "packet-up", "stream-one"}},
			{name: "h1-tls", tlsMode: "tls", alpn: []string{"http/1.1"}, modes: []string{"stream-up", "packet-up", "stream-one"}},
			{name: "h2-tls", tlsMode: "tls", alpn: []string{"h2"}, modes: []string{"stream-up", "packet-up", "stream-one"}},
			{name: "h2-reality", tlsMode: "reality", modes: []string{"stream-up", "packet-up", "stream-one", "auto"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				for _, mode := range tc.modes {
					t.Run(mode, func(t *testing.T) {
						port, pub := startMeshboxXHTTPServer(t, tc.tlsMode, certPEM, keyPEM, sni, uuid, xhttpPath, mode)
						_, socks := startClientBox(t, meshboxXHTTPClientOutbound(port, tc.tlsMode, certPEM, sni, pub, uuid, xhttpPath, mode, tc.alpn))
						echo := newCountingEcho(t)
						checkEchoTransfers(t, socks, echo)
					})
				}
			})
		}
	})

	t.Run("meshbox-client-to-xray-server", func(t *testing.T) {
		camo := startRealityCamouflageServer(t, sni)
		for _, srvMode := range []string{"auto", "stream-one"} {
			t.Run("server-"+srvMode, func(t *testing.T) {
				port := freeTCPPort(t)
				pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
					{port: port, xhttpPath: xhttpPath, xhttpMode: srvMode},
				})
				cliModes := []string{"stream-up", "packet-up", "stream-one", "auto"}
				if srvMode == "stream-one" {
					cliModes = []string{"stream-one", "auto"}
				}
				for _, mode := range cliModes {
					t.Run(mode, func(t *testing.T) {
						_, socks := startClientBox(t, xhttpClientOutbound(port, uuid, sni, pub, xhttpPath, mode))
						echo := newCountingEcho(t)
						checkEchoTransfers(t, socks, echo)
					})
				}
			})
		}
	})

	t.Run("xray-client-to-meshbox-server", func(t *testing.T) {
		for _, srvMode := range []string{"auto", "stream-one"} {
			t.Run("server-"+srvMode, func(t *testing.T) {
				port, pub := startMeshboxXHTTPServer(t, "reality", certPEM, keyPEM, sni, uuid, xhttpPath, srvMode)
				echo := newCountingEcho(t)
				cliModes := []string{"stream-up", "packet-up", "stream-one", "auto"}
				if srvMode == "stream-one" {
					cliModes = []string{"stream-one", "auto"}
				}
				for _, mode := range cliModes {
					t.Run(mode, func(t *testing.T) {
						x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, mode))
						checkEchoTransfers(t, x.socks, echo)
					})
				}
			})
		}
	})

	t.Run("mode-matrix", func(t *testing.T) {
		t.Run("config", func(t *testing.T) {
			hsHost, hsPort := startRealityCamouflage(t, sni)
			priv, _ := generateRealityKeys(t)
			srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })

			validRaw, err := json.Marshal(map[string]any{
				"type": "xhttp",
				"path": xhttpPath,
				"mode": "stream-one",
			})
			if err != nil {
				t.Fatal(err)
			}
			spec := vlessRealitySpec("xhttp-stream-one-valid", hsHost, hsPort, sni, priv, []meshbox.User{
				{Key: "uid_1:d1", UUID: uuid},
			})
			spec.Transport = &meshbox.V2RayTransportSpec{Raw: validRaw}
			if err := srv.UpsertInbound(spec); err != nil {
				t.Fatalf("expected UpsertInbound with server mode stream-one to succeed: %v", err)
			}

			badRaw, err := json.Marshal(map[string]any{
				"type": "xhttp",
				"path": xhttpPath,
				"mode": "invalid-mode",
			})
			if err != nil {
				t.Fatal(err)
			}
			badSpec := vlessRealitySpec("xhttp-invalid-mode", hsHost, hsPort, sni, priv, []meshbox.User{
				{Key: "uid_1:d1", UUID: uuid},
			})
			badSpec.Transport = &meshbox.V2RayTransportSpec{Raw: badRaw}
			err = srv.UpsertInbound(badSpec)
			if err == nil {
				t.Fatal("expected UpsertInbound with unknown mode to fail")
			}
			if !strings.Contains(err.Error(), "unknown mode") {
				t.Fatalf("unexpected error for unknown mode: %v", err)
			}
		})

		echo := startEchoTCP(t)
		const rejectBudget = 3 * time.Second
		serverModes := []string{"auto", "stream-one", "stream-up", "packet-up"}
		clientModes := []string{"auto", "stream-one", "stream-up", "packet-up"}

		t.Run("xray-to-xray", func(t *testing.T) {
			camo := startRealityCamouflageServer(t, sni)
			for _, srvMode := range serverModes {
				t.Run("server-"+srvMode, func(t *testing.T) {
					port := freeTCPPort(t)
					pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
						{port: port, xhttpPath: xhttpPath, xhttpMode: srvMode},
					})
					for _, cliMode := range clientModes {
						t.Run("client-"+cliMode, func(t *testing.T) {
							x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, cliMode))
							if modeMatrixExpectation(srvMode, cliMode) {
								verifyAcceptedEcho(t, x.socks, echo)
							} else {
								verifyRejectedDialFast(t, x.socks, echo, rejectBudget)
							}
						})
					}
				})
			}
		})

		t.Run("meshbox-server", func(t *testing.T) {
			for _, srvMode := range serverModes {
				t.Run("server-"+srvMode, func(t *testing.T) {
					port, pub := startMeshboxXHTTPServer(t, "reality", certPEM, keyPEM, sni, uuid, xhttpPath, srvMode)
					for _, cliMode := range clientModes {
						wantOK := modeMatrixExpectation(srvMode, cliMode)
						t.Run("meshbox-client-"+cliMode, func(t *testing.T) {
							_, socks := startClientBox(t, xhttpClientOutbound(port, uuid, sni, pub, xhttpPath, cliMode))
							if wantOK {
								verifyAcceptedEcho(t, socks, echo)
							} else {
								verifyRejectedDialFast(t, socks, echo, rejectBudget)
							}
						})
						t.Run("xray-client-"+cliMode, func(t *testing.T) {
							x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, cliMode))
							if wantOK {
								verifyAcceptedEcho(t, x.socks, echo)
							} else {
								verifyRejectedDialFast(t, x.socks, echo, rejectBudget)
							}
						})
					}
					// Server must remain healthy for a matching mode after rejecting mismatches.
					verifyMode := srvMode
					if verifyMode == "auto" {
						verifyMode = "stream-one"
					}
					t.Run("healthy-after-rejections", func(t *testing.T) {
						_, socks := startClientBox(t, xhttpClientOutbound(port, uuid, sni, pub, xhttpPath, verifyMode))
						verifyAcceptedEcho(t, socks, echo)
					})
				})
			}
		})
	})

	t.Run("half-close", func(t *testing.T) {
		hcTarget := startHalfCloseServer(t)

		t.Run("meshbox-to-meshbox", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				tlsMode string
				alpn    []string
				modes   []string
			}{
				{name: "h1-tls", tlsMode: "tls", alpn: []string{"http/1.1"}, modes: []string{"stream-up", "packet-up", "stream-one"}},
				{name: "h2-reality", tlsMode: "reality", modes: []string{"stream-up", "packet-up", "stream-one", "auto"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, mode := range tc.modes {
						t.Run(mode, func(t *testing.T) {
							port, pub := startMeshboxXHTTPServer(t, tc.tlsMode, certPEM, keyPEM, sni, uuid, xhttpPath, mode)
							_, socks := startClientBox(t, meshboxXHTTPClientOutbound(port, tc.tlsMode, certPEM, sni, pub, uuid, xhttpPath, mode, tc.alpn))
							if mode == "packet-up" {
								verifyClientHalfCloseUnsupported(t, socks, hcTarget)
							} else {
								verifyClientHalfCloseDelivered(t, socks, hcTarget)
							}
						})
					}
				})
			}
		})

		t.Run("meshbox-client-to-xray-server", func(t *testing.T) {
			camo := startRealityCamouflageServer(t, sni)
			port := freeTCPPort(t)
			pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
				{port: port, xhttpPath: xhttpPath},
			})
			for _, mode := range []string{"stream-up", "packet-up", "stream-one"} {
				t.Run(mode, func(t *testing.T) {
					_, socks := startClientBox(t, xhttpClientOutbound(port, uuid, sni, pub, xhttpPath, mode))
					verifyClientHalfCloseUnsupported(t, socks, hcTarget)
				})
			}
		})

		t.Run("xray-client-to-meshbox-server", func(t *testing.T) {
			port, pub := startMeshboxXHTTPServer(t, "reality", certPEM, keyPEM, sni, uuid, xhttpPath, "")
			for _, mode := range []string{"stream-up", "packet-up", "stream-one", "auto"} {
				t.Run(mode, func(t *testing.T) {
					x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, mode))
					verifyClientHalfCloseUnsupported(t, x.socks, hcTarget)
				})
			}
		})

		t.Run("xray-to-xray", func(t *testing.T) {
			camo := startRealityCamouflageServer(t, sni)
			port := freeTCPPort(t)
			pub := startXrayServer(t, bin, uuid, sni, camo, []xrayInbound{
				{port: port, xhttpPath: xhttpPath},
			})
			for _, mode := range []string{"stream-up", "packet-up", "stream-one", "auto"} {
				t.Run(mode, func(t *testing.T) {
					x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, mode))
					verifyClientHalfCloseUnsupported(t, x.socks, hcTarget)
				})
			}
		})
	})
}
