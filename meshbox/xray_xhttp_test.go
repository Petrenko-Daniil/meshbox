//go:build linux && with_utls && with_xhttp

package meshbox_test

// Loopback interoperability tests against a real Xray binary for VLESS+XHTTP
// over Reality in both directions, covering stream-up and packet-up (the two
// modes supported by meshbox's XHTTP server patch).

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func xhttpClientOutbound(port uint16, uuid, sni, pub, xhttpPath, mode string) map[string]any {
	out := vlessClientOutbound(port, uuid, "", sni, pub)
	out["transport"] = map[string]any{
		"type":            "xhttp",
		"path":            xhttpPath,
		"mode":            mode,
		"x_padding_bytes": "100-1000",
	}
	return out
}

func TestXrayXHTTP(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "reality.test"
		uuid      = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
		xhttpPath = "/xh"
	)
	modes := []string{"stream-up", "packet-up"}

	t.Run("meshbox-client-to-xray-server", func(t *testing.T) {
		hsHost, hsPort := startRealityCamouflage(t, sni)
		port := freeTCPPort(t)
		pub := startXrayServer(t, bin, uuid, sni, fmt.Sprintf("%s:%d", hsHost, hsPort), []xrayInbound{
			{port: port, xhttpPath: xhttpPath},
		})
		for _, mode := range modes {
			t.Run(mode, func(t *testing.T) {
				_, socks := startClientBox(t, xhttpClientOutbound(port, uuid, sni, pub, xhttpPath, mode))
				echo := newCountingEcho(t)
				checkEchoTransfers(t, socks, echo)
			})
		}
	})

	t.Run("xray-client-to-meshbox-server", func(t *testing.T) {
		transportRaw, err := json.Marshal(map[string]any{
			"type": "xhttp",
			"path": xhttpPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		srv, port, pub := startMeshboxVLESSRealityServer(t, "xhttp-in", sni, uuid, "", &meshbox.V2RayTransportSpec{
			Raw: transportRaw,
		})
		echo := newCountingEcho(t)
		for _, mode := range modes {
			t.Run(mode, func(t *testing.T) {
				x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, mode))
				checkEchoTransfers(t, x.socks, echo)

				t.Run("abrupt-close", func(t *testing.T) {
					echo.waitActive(t, 0, 15*time.Second)
					victim := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, uuid, "", sni, pub, xhttpPath, mode))
					c, err := socks5Dial(victim.socks, echo.addr)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = c.Close() }()
					go func() {
						chunk := make([]byte, 64<<10)
						for {
							if _, err := c.Write(chunk); err != nil {
								return
							}
						}
					}()
					got := 0
					_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
					buf := make([]byte, 64<<10)
					for got < 256<<10 {
						n, err := c.Read(buf)
						if err != nil {
							t.Fatalf("read before cut: %v", err)
						}
						got += n
					}
					if n := echo.active.Load(); n != 1 {
						t.Fatalf("upstream connections before cut: %d, want 1", n)
					}
					victim.kill()
					took := echo.waitActive(t, 0, 15*time.Second)
					t.Logf("upstream closed %v after Xray client vanished", took)

					c2, err := socks5Dial(x.socks, echo.addr)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = c2.Close() }()
					if err := echoTransfer(c2, 1<<10, 20*time.Second); err != nil {
						t.Fatalf("after abrupt close: %v", err)
					}
				})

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
					t.Logf("Xray XHTTP (%s) session killed in %v", mode, took)
				})
			})
		}
	})
}
