//go:build linux && with_utls && with_quic

package meshbox_test

// Bidirectional loopback conformance and negative tests against the pinned
// Xray binary (v26.11.9) and meshbox <-> meshbox pairs for protocols and
// transports beyond VLESS+REALITY+XHTTP: VMess AEAD, Trojan (with fallback),
// Shadowsocks (classic AEAD and 2022), VLESS over WebSocket and HTTPUpgrade,
// and VLESS+REALITY authentication failure cases.

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func startRawMeshboxServer(t *testing.T, inbound map[string]any) *meshbox.Server {
	t.Helper()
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
	return srv
}

func startXraySingleInboundServer(t *testing.T, bin string, inbound map[string]any) {
	t.Helper()
	port, _ := inbound["port"].(uint16)
	startXrayProcess(t, bin, map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": []any{inbound},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			},
		}},
	}, port)
}

func tlsClientInsecure(t *testing.T, conn net.Conn, sni string) *tls.Conn {
	t.Helper()
	// #nosec G402 -- loopback test fixture talking to self-signed Trojan fallback server
	tc := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // loopback test fixture
	})
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake for Trojan fallback probe: %v", err)
	}
	return tc
}

func verifyEchoRejectedFast(t *testing.T, socks, target string, maxDuration time.Duration) {
	t.Helper()
	const dialBudget = 2 * time.Second
	start := time.Now()
	c, err := socks5Dial(socks, target)
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(dialBudget))
		msg := []byte("meshbox-reject-probe")
		if _, err = c.Write(msg); err == nil {
			got := make([]byte, len(msg))
			_, err = io.ReadFull(c, got)
		}
		_ = c.Close()
	}
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected connection to be rejected, but echo succeeded")
	}
	if elapsed > maxDuration {
		t.Fatalf("rejection took %v (> %v): %v", elapsed, maxDuration, err)
	}
}

func verifyEchoAccepted(t *testing.T, socks, target string) {
	t.Helper()
	c, err := socks5Dial(socks, target)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = c.Close() }()
	if err := echoTransfer(c, 16<<10, 10*time.Second); err != nil {
		t.Fatalf("echo transfer failed: %v", err)
	}
}

func TestXrayVMessAEADConformance(t *testing.T) {
	bin := xrayBinary(t)
	const (
		goodUUID  = "6d3e9a4c-0f5b-4c8d-9e70-3b4c5d6e7f80"
		wrongUUID = "00000000-0000-4000-8000-000000000002"
	)
	echo := startEchoTCP(t)
	udpEcho := startEchoUDP(t)

	for _, pair := range []struct {
		name       string
		xrayServer bool
		xrayClient bool
	}{
		{name: "meshbox-to-meshbox"},
		{name: "meshbox-client-to-xray-server", xrayServer: true},
		{name: "xray-client-to-meshbox-server", xrayClient: true},
	} {
		t.Run(pair.name, func(t *testing.T) {
			port := freeTCPPort(t)
			if pair.xrayServer {
				startXraySingleInboundServer(t, bin, map[string]any{
					"listen":   "127.0.0.1",
					"port":     port,
					"protocol": "vmess",
					"settings": map[string]any{
						"clients": []any{map[string]any{"id": goodUUID}},
					},
				})
			} else {
				startRawMeshboxServer(t, map[string]any{
					"type":        "vmess",
					"tag":         "vmess-in",
					"listen":      "127.0.0.1",
					"listen_port": port,
					"users":       []any{map[string]any{"uuid": goodUUID, "alterId": 0}},
				})
				waitTCPPort(t, port, "")
			}

			startClient := func(uuid string) string {
				if pair.xrayClient {
					socksPort := freeTCPPort(t)
					startXrayProcess(t, bin, map[string]any{
						"log": map[string]any{"loglevel": "warning"},
						"inbounds": []any{map[string]any{
							"listen":   "127.0.0.1",
							"port":     socksPort,
							"protocol": "socks",
							"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
						}},
						"outbounds": []any{map[string]any{
							"protocol": "vmess",
							"settings": map[string]any{
								"vnext": []any{map[string]any{
									"address": "127.0.0.1",
									"port":    port,
									"users":   []any{map[string]any{"id": uuid, "security": "auto"}},
								}},
							},
						}},
					}, socksPort)
					return fmt.Sprintf("127.0.0.1:%d", socksPort)
				}
				_, socks := startClientBox(t, map[string]any{
					"type":        "vmess",
					"server":      "127.0.0.1",
					"server_port": port,
					"uuid":        uuid,
					"security":    "auto",
					"alter_id":    0,
				})
				return socks
			}

			goodSocks := startClient(goodUUID)
			t.Run("tcp-echo", func(t *testing.T) {
				verifyEchoAccepted(t, goodSocks, echo)
			})
			t.Run("udp-echo", func(t *testing.T) {
				checkUDPEcho(t, goodSocks, udpEcho)
			})
			t.Run("wrong-uuid-rejected", func(t *testing.T) {
				verifyEchoRejectedFast(t, startClient(wrongUUID), echo, 4*time.Second)
			})
		})
	}
}

func TestXrayTrojanConformanceAndFallback(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "trojan-conf.test"
		goodPass  = "trojan-test-fixture-pass" //nolint:gosec // test fixture
		wrongPass = "trojan-wrong-fixture-pass"
	)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	certPin := certSHA256Hex(t, certPEM)
	echo := startEchoTCP(t)
	udpEcho := startEchoUDP(t)

	for _, pair := range []struct {
		name       string
		xrayServer bool
		xrayClient bool
	}{
		{name: "meshbox-to-meshbox"},
		{name: "meshbox-client-to-xray-server", xrayServer: true},
		{name: "xray-client-to-meshbox-server", xrayClient: true},
	} {
		t.Run(pair.name, func(t *testing.T) {
			port := freeTCPPort(t)
			if pair.xrayServer {
				startXraySingleInboundServer(t, bin, map[string]any{
					"listen":   "127.0.0.1",
					"port":     port,
					"protocol": "trojan",
					"settings": map[string]any{
						"clients": []any{map[string]any{"password": goodPass}},
					},
					"streamSettings": map[string]any{
						"network":  "tcp",
						"security": "tls",
						"tlsSettings": map[string]any{
							"certificates": []any{map[string]any{
								"certificate": []string{certPEM},
								"key":         []string{keyPEM},
							}},
						},
					},
				})
			} else {
				startRawMeshboxServer(t, map[string]any{
					"type":        "trojan",
					"tag":         "trojan-in",
					"listen":      "127.0.0.1",
					"listen_port": port,
					"users":       []any{map[string]any{"password": goodPass}},
					"tls": map[string]any{
						"enabled":     true,
						"server_name": sni,
						"certificate": certPEM,
						"key":         keyPEM,
					},
				})
				waitTCPPort(t, port, "")
			}

			startClient := func(pass string) string {
				if pair.xrayClient {
					socksPort := freeTCPPort(t)
					startXrayProcess(t, bin, map[string]any{
						"log": map[string]any{"loglevel": "warning"},
						"inbounds": []any{map[string]any{
							"listen":   "127.0.0.1",
							"port":     socksPort,
							"protocol": "socks",
							"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
						}},
						"outbounds": []any{map[string]any{
							"protocol": "trojan",
							"settings": map[string]any{
								"servers": []any{map[string]any{
									"address":  "127.0.0.1",
									"port":     port,
									"password": pass,
								}},
							},
							"streamSettings": map[string]any{
								"network":  "tcp",
								"security": "tls",
								"tlsSettings": map[string]any{
									"serverName":           sni,
									"pinnedPeerCertSha256": certPin,
								},
							},
						}},
					}, socksPort)
					return fmt.Sprintf("127.0.0.1:%d", socksPort)
				}
				_, socks := startClientBox(t, map[string]any{
					"type":        "trojan",
					"server":      "127.0.0.1",
					"server_port": port,
					"password":    pass,
					"tls": map[string]any{
						"enabled":     true,
						"server_name": sni,
						"certificate": certPEM,
					},
				})
				return socks
			}

			goodSocks := startClient(goodPass)
			t.Run("tcp-echo", func(t *testing.T) {
				verifyEchoAccepted(t, goodSocks, echo)
			})
			t.Run("udp-echo", func(t *testing.T) {
				checkUDPEcho(t, goodSocks, udpEcho)
			})
			t.Run("wrong-password-rejected", func(t *testing.T) {
				verifyEchoRejectedFast(t, startClient(wrongPass), echo, 4*time.Second)
			})
		})
	}

	t.Run("meshbox-fallback-isolates-unauthenticated", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = c.Close() }()
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nfallback-sink")
				}()
			}
		}()
		fbHost, fbPortStr, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		var fbPort uint16
		if _, err := fmt.Sscanf(fbPortStr, "%d", &fbPort); err != nil {
			t.Fatal(err)
		}

		port := freeTCPPort(t)
		startRawMeshboxServer(t, map[string]any{
			"type":        "trojan",
			"tag":         "trojan-fb",
			"listen":      "127.0.0.1",
			"listen_port": port,
			"users":       []any{map[string]any{"password": goodPass}},
			"fallback":    map[string]any{"server": fbHost, "server_port": fbPort},
			"tls": map[string]any{
				"enabled":     true,
				"server_name": sni,
				"certificate": certPEM,
				"key":         keyPEM,
			},
		})
		waitTCPPort(t, port, "")

		// Unauthenticated HTTP probe reaches fallback sink.
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		tconn := tlsClientInsecure(t, conn, sni)
		_ = tconn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(tconn, "GET / HTTP/1.1\r\nHost: "+sni+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tconn)
		if err != nil || !strings.Contains(string(body), "fallback-sink") {
			t.Fatalf("fallback probe got %q (err=%v), want fallback-sink", body, err)
		}

		// Authenticated Trojan client reaches echo, never fallback.
		_, socks := startClientBox(t, map[string]any{
			"type":        "trojan",
			"server":      "127.0.0.1",
			"server_port": port,
			"password":    goodPass,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": sni,
				"certificate": certPEM,
			},
		})
		verifyEchoAccepted(t, socks, echo)
	})
}

func TestXrayShadowsocksConformance(t *testing.T) {
	bin := xrayBinary(t)
	echo := startEchoTCP(t)
	udpEcho := startEchoUDP(t)

	ss2022Good := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	ss2022Wrong := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))

	methods := []struct {
		name      string
		method    string
		goodPass  string
		wrongPass string
	}{
		{name: "aes-256-gcm", method: "aes-256-gcm", goodPass: "ss-aead-fixture-pass", wrongPass: "ss-aead-wrong-pass"}, //nolint:gosec // test fixture value
		{name: "2022-blake3-aes-128-gcm", method: "2022-blake3-aes-128-gcm", goodPass: ss2022Good, wrongPass: ss2022Wrong},
	}

	for _, m := range methods {
		t.Run(m.name, func(t *testing.T) {
			for _, pair := range []struct {
				name       string
				xrayServer bool
				xrayClient bool
			}{
				{name: "meshbox-to-meshbox"},
				{name: "meshbox-client-to-xray-server", xrayServer: true},
				{name: "xray-client-to-meshbox-server", xrayClient: true},
			} {
				t.Run(pair.name, func(t *testing.T) {
					port := freeTCPPort(t)
					if pair.xrayServer {
						startXraySingleInboundServer(t, bin, map[string]any{
							"listen":   "127.0.0.1",
							"port":     port,
							"protocol": "shadowsocks",
							"settings": map[string]any{
								"method":   m.method,
								"password": m.goodPass,
								"network":  "tcp,udp",
							},
						})
					} else {
						startRawMeshboxServer(t, map[string]any{
							"type":        "shadowsocks",
							"tag":         "ss-in",
							"listen":      "127.0.0.1",
							"listen_port": port,
							"method":      m.method,
							"password":    m.goodPass,
						})
						waitTCPPort(t, port, "")
					}

					startClient := func(pass string) string {
						if pair.xrayClient {
							socksPort := freeTCPPort(t)
							startXrayProcess(t, bin, map[string]any{
								"log": map[string]any{"loglevel": "warning"},
								"inbounds": []any{map[string]any{
									"listen":   "127.0.0.1",
									"port":     socksPort,
									"protocol": "socks",
									"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
								}},
								"outbounds": []any{map[string]any{
									"protocol": "shadowsocks",
									"settings": map[string]any{
										"servers": []any{map[string]any{
											"address":  "127.0.0.1",
											"port":     port,
											"method":   m.method,
											"password": pass,
										}},
									},
								}},
							}, socksPort)
							return fmt.Sprintf("127.0.0.1:%d", socksPort)
						}
						_, socks := startClientBox(t, map[string]any{
							"type":        "shadowsocks",
							"server":      "127.0.0.1",
							"server_port": port,
							"method":      m.method,
							"password":    pass,
						})
						return socks
					}

					goodSocks := startClient(m.goodPass)
					t.Run("tcp-echo", func(t *testing.T) {
						verifyEchoAccepted(t, goodSocks, echo)
					})
					t.Run("udp-echo", func(t *testing.T) {
						checkUDPEcho(t, goodSocks, udpEcho)
					})
					t.Run("wrong-password-rejected", func(t *testing.T) {
						verifyEchoRejectedFast(t, startClient(m.wrongPass), echo, 4*time.Second)
					})
				})
			}
		})
	}
}

func TestXrayVLESSTransportsWSAndHTTPUpgrade(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "vless-tr.test"
		goodUUID  = "7e4f0b5d-1a6c-4d9e-8f81-4c5d6e7f8091"
		wrongUUID = "00000000-0000-4000-8000-000000000003"
		goodPath  = "/tr-ok"
		wrongPath = "/tr-wrong"
	)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	certPin := certSHA256Hex(t, certPEM)
	echo := startEchoTCP(t)

	for _, trType := range []string{"ws", "httpupgrade"} {
		t.Run(trType, func(t *testing.T) {
			for _, pair := range []struct {
				name       string
				xrayServer bool
				xrayClient bool
			}{
				{name: "meshbox-to-meshbox"},
				{name: "meshbox-client-to-xray-server", xrayServer: true},
				{name: "xray-client-to-meshbox-server", xrayClient: true},
			} {
				t.Run(pair.name, func(t *testing.T) {
					port := freeTCPPort(t)
					if pair.xrayServer {
						stream := map[string]any{
							"network":  trType,
							"security": "tls",
							"tlsSettings": map[string]any{
								"certificates": []any{map[string]any{
									"certificate": []string{certPEM},
									"key":         []string{keyPEM},
								}},
							},
						}
						if trType == "ws" {
							stream["wsSettings"] = map[string]any{"path": goodPath}
						} else {
							stream["httpupgradeSettings"] = map[string]any{"path": goodPath}
						}
						startXraySingleInboundServer(t, bin, map[string]any{
							"listen":         "127.0.0.1",
							"port":           port,
							"protocol":       "vless",
							"settings":       map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": goodUUID}}},
							"streamSettings": stream,
						})
					} else {
						startRawMeshboxServer(t, map[string]any{
							"type":        "vless",
							"tag":         "vless-" + trType,
							"listen":      "127.0.0.1",
							"listen_port": port,
							"users":       []any{map[string]any{"uuid": goodUUID}},
							"transport":   map[string]any{"type": trType, "path": goodPath},
							"tls": map[string]any{
								"enabled":     true,
								"server_name": sni,
								"certificate": certPEM,
								"key":         keyPEM,
							},
						})
						waitTCPPort(t, port, "")
					}

					startClient := func(uuid, path string) string {
						if pair.xrayClient {
							stream := map[string]any{
								"network":  trType,
								"security": "tls",
								"tlsSettings": map[string]any{
									"serverName":           sni,
									"pinnedPeerCertSha256": certPin,
								},
							}
							if trType == "ws" {
								stream["wsSettings"] = map[string]any{"path": path}
							} else {
								stream["httpupgradeSettings"] = map[string]any{"path": path}
							}
							socksPort := freeTCPPort(t)
							startXrayProcess(t, bin, map[string]any{
								"log": map[string]any{"loglevel": "warning"},
								"inbounds": []any{map[string]any{
									"listen":   "127.0.0.1",
									"port":     socksPort,
									"protocol": "socks",
									"settings": map[string]any{"auth": "noauth", "udp": false},
								}},
								"outbounds": []any{map[string]any{
									"protocol": "vless",
									"settings": map[string]any{
										"vnext": []any{map[string]any{
											"address": "127.0.0.1",
											"port":    port,
											"users":   []any{map[string]any{"id": uuid, "encryption": "none"}},
										}},
									},
									"streamSettings": stream,
								}},
							}, socksPort)
							return fmt.Sprintf("127.0.0.1:%d", socksPort)
						}
						_, socks := startClientBox(t, map[string]any{
							"type":        "vless",
							"server":      "127.0.0.1",
							"server_port": port,
							"uuid":        uuid,
							"transport":   map[string]any{"type": trType, "path": path},
							"tls": map[string]any{
								"enabled":     true,
								"server_name": sni,
								"certificate": certPEM,
							},
						})
						return socks
					}

					if trType == "httpupgrade" && pair.xrayClient {
						t.Skip("known incompatibility: Xray v26.11.9 httpupgrade client sends Sec-WebSocket-Key, which sing-box-lx v2rayhttpupgrade server rejects as a real websocket request (HTTPUpgrade is deprecated in Xray v26.11.9)")
					}
					t.Run("tcp-echo", func(t *testing.T) {
						verifyEchoAccepted(t, startClient(goodUUID, goodPath), echo)
					})
					t.Run("wrong-path-rejected", func(t *testing.T) {
						verifyEchoRejectedFast(t, startClient(goodUUID, wrongPath), echo, 4*time.Second)
					})
					t.Run("wrong-uuid-rejected", func(t *testing.T) {
						verifyEchoRejectedFast(t, startClient(wrongUUID, goodPath), echo, 4*time.Second)
					})
				})
			}
		})
	}
}

func TestXrayVLESSRealityNegativeMatrix(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "reality-neg.test"
		goodUUID  = "8f501c6e-2b7d-4eaf-9092-5d6e7f8091a2"
		wrongUUID = "00000000-0000-4000-8000-000000000004"
		goodSID   = "01020304"
		wrongSID  = "deadbeef"
	)
	hsHost, hsPort := startRealityCamouflage(t, sni)
	priv, pub := generateRealityKeys(t)
	_, wrongPub := generateRealityKeys(t)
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
		Tag:        "vless-neg",
		ListenAddr: "127.0.0.1",
		Users:      []meshbox.User{{Key: "uid_1:d1", UUID: goodUUID}},
		Reality: meshbox.RealityConfig{
			ServerName:          sni,
			HandshakeServer:     hsHost,
			HandshakeServerPort: hsPort,
			PrivateKey:          priv,
			ShortIDs:            []string{goodSID},
		},
	}); err != nil {
		t.Fatal(err)
	}
	port, err := srv.InboundPort("vless-neg")
	if err != nil {
		t.Fatal(err)
	}
	waitTCPPort(t, port, "")

	cases := []struct {
		name    string
		uuid    string
		sni     string
		pub     string
		shortID string
		wantOK  bool
	}{
		{name: "valid", uuid: goodUUID, sni: sni, pub: pub, shortID: goodSID, wantOK: true},
		{name: "wrong-uuid", uuid: wrongUUID, sni: sni, pub: pub, shortID: goodSID},
		{name: "wrong-short-id", uuid: goodUUID, sni: sni, pub: pub, shortID: wrongSID},
		{name: "wrong-public-key", uuid: goodUUID, sni: sni, pub: wrongPub, shortID: goodSID},
		{name: "wrong-sni", uuid: goodUUID, sni: "other.reality.test", pub: pub, shortID: goodSID},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("meshbox-client", func(t *testing.T) {
				out := vlessClientOutbound(port, tc.uuid, "", tc.sni, tc.pub)
				out["tls"].(map[string]any)["reality"].(map[string]any)["short_id"] = tc.shortID
				_, socks := startClientBox(t, out)
				if tc.wantOK {
					verifyEchoAccepted(t, socks, echo)
				} else {
					verifyEchoRejectedFast(t, socks, echo, 4*time.Second)
				}
			})
			t.Run("xray-client", func(t *testing.T) {
				out := xrayVLESSRealityOutbound(port, tc.uuid, "", tc.sni, tc.pub, "", "")
				out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["shortId"] = tc.shortID
				x := startXrayClient(t, bin, out)
				if tc.wantOK {
					verifyEchoAccepted(t, x.socks, echo)
				} else {
					verifyEchoRejectedFast(t, x.socks, echo, 4*time.Second)
				}
			})
		})
	}
}
