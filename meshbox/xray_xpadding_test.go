//go:build linux && with_utls && with_xhttp

package meshbox_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"

	"meshvpn.local/engine/meshbox"
)

const (
	xpaddingUUID   = "4b1c7e2a-8d3f-4a6b-9c5e-1f2a3b4c5d6e"
	xpaddingPath   = "/xpadding/"
	xpaddingKey    = "test_pad"
	xpaddingHeader = "X-Test-Padding"
	xpaddingMin    = 64
	xpaddingMax    = 80
)

type xpaddingCase struct {
	method    string
	placement string
}

func (c xpaddingCase) meshboxTransport() map[string]any {
	return map[string]any{
		"type": "xhttp", "path": xpaddingPath, "mode": "packet-up",
		"x_padding_bytes":     fmt.Sprintf("%d-%d", xpaddingMin, xpaddingMax),
		"x_padding_obfs_mode": true, "x_padding_key": xpaddingKey, "x_padding_header": xpaddingHeader,
		"x_padding_placement": c.placement, "x_padding_method": c.method,
	}
}

func (c xpaddingCase) xrayTransport() map[string]any {
	return map[string]any{
		"network": "xhttp",
		"xhttpSettings": map[string]any{
			"path": xpaddingPath, "mode": "packet-up",
			"xPaddingBytes":    fmt.Sprintf("%d-%d", xpaddingMin, xpaddingMax),
			"xPaddingObfsMode": true, "xPaddingKey": xpaddingKey, "xPaddingHeader": xpaddingHeader,
			"xPaddingPlacement": c.placement, "xPaddingMethod": c.method,
		},
	}
}

func startXPaddingServer(t *testing.T, bin string, c xpaddingCase, xray bool) uint16 {
	t.Helper()
	port := freeTCPPort(t)
	if xray {
		startXrayProcess(t, bin, map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{
				"listen": "127.0.0.1", "port": port, "protocol": "vless",
				"settings":       map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": xpaddingUUID}}},
				"streamSettings": c.xrayTransport(),
			}},
			"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			}}},
		}, port)
		return port
	}

	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "vless", "tag": "xpadding-in", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"uuid": xpaddingUUID}}, "transport": c.meshboxTransport(),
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

func startXPaddingClient(t *testing.T, bin string, c xpaddingCase, port uint16, xray bool) string {
	t.Helper()
	if xray {
		out := xrayVLESSRealityOutbound(port, xpaddingUUID, "", "", "", "", "")
		out["streamSettings"] = c.xrayTransport()
		return startXrayClient(t, bin, out).socks
	}
	_, proxy := startClientBox(t, map[string]any{
		"type": "vless", "server": "127.0.0.1", "server_port": port,
		"uuid": xpaddingUUID, "transport": c.meshboxTransport(),
	})
	return proxy
}

// Cleartext XHTTP uses HTTP/1.1. Observe the first request before the relay
// rewrites it, while sending the full exchange to the actual peer.
func observeXPaddingRequest(t *testing.T, upstream *url.URL) (uint16, <-chan *http.Request) {
	t.Helper()
	first := make(chan *http.Request, 1)
	var once sync.Once
	transport := &http.Transport{}
	relay := httputil.NewSingleHostReverseProxy(upstream)
	relay.Transport = transport
	relay.FlushInterval = -1
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { first <- r.Clone(r.Context()) })
		relay.ServeHTTP(w, r)
	}))
	t.Cleanup(transport.CloseIdleConnections)
	t.Cleanup(server.Close)
	return uint16(server.Listener.Addr().(*net.TCPAddr).Port), first //nolint:gosec // test fixture value
}

func (c xpaddingCase) requestPadding(req *http.Request) string {
	switch c.placement {
	case "cookie":
		if cookie, err := req.Cookie(xpaddingKey); err == nil {
			return cookie.Value
		}
	case "header":
		return req.Header.Get(xpaddingHeader)
	case "query":
		return req.URL.Query().Get(xpaddingKey)
	case "queryInHeader":
		if u, err := url.Parse(req.Header.Get(xpaddingHeader)); err == nil {
			return u.Query().Get(xpaddingKey)
		}
	}
	return ""
}

func (c xpaddingCase) setRequestPadding(req *http.Request, pad string) {
	switch c.placement {
	case "cookie":
		req.Header.Del("Cookie")
		if pad != "" {
			req.AddCookie(&http.Cookie{Name: xpaddingKey, Value: pad}) //nolint:gosec // test fixture value
		}
	case "header":
		req.Header.Del(xpaddingHeader)
		if pad != "" {
			req.Header.Set(xpaddingHeader, pad)
		}
	case "query":
		q := req.URL.Query()
		q.Del(xpaddingKey)
		if pad != "" {
			q.Set(xpaddingKey, pad)
		}
		req.URL.RawQuery = q.Encode()
	case "queryInHeader":
		req.Header.Del(xpaddingHeader)
		if pad != "" {
			u := url.URL{Scheme: "http", Host: req.Host, Path: req.URL.Path}
			u.RawQuery = url.Values{xpaddingKey: {pad}}.Encode()
			req.Header.Set(xpaddingHeader, u.String())
		}
	}
}

func (c xpaddingCase) checkRequest(t *testing.T, req *http.Request) {
	t.Helper()
	value := c.requestPadding(req)
	if value == "" {
		t.Fatalf("first %s request has no padding in %s", req.Method, c.placement)
	}
	n, tolerance := len(value), 0
	if c.method == "repeat-x" {
		if strings.Trim(value, "X") != "" {
			t.Error("repeat-x request contains bytes other than X")
		}
	} else {
		if strings.Trim(value, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") != "" {
			t.Error("tokenish request contains non-base62 bytes")
		}
		n, tolerance = int(hpack.HuffmanEncodeLength(value)), 2 //nolint:gosec // test fixture value
	}
	if n < xpaddingMin-tolerance || n > xpaddingMax+tolerance {
		t.Errorf("first request padding length = %d, want %d-%d", n, xpaddingMin-tolerance, xpaddingMax+tolerance)
	}

	padded, err := httputil.DumpRequest(req, false)
	if err != nil {
		t.Fatal(err)
	}
	withoutPadding := req.Clone(req.Context())
	// The dumped request line uses RequestURI, so rebuild it after editing the query.
	c.setRequestPadding(withoutPadding, "")
	withoutPadding.RequestURI = withoutPadding.URL.RequestURI()
	unpadded, err := httputil.DumpRequest(withoutPadding, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first %s request head = %d bytes, %d without padding", req.Method, len(padded), len(unpadded))
	if overhead := len(padded) - len(unpadded); overhead < len(value) {
		t.Errorf("HTTP/1.1 padding added %d bytes, smaller than the %d-byte value", overhead, len(value))
	}
}

func (c xpaddingCase) checkServerLengths(t *testing.T, upstream *url.URL) {
	t.Helper()
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	tolerance := 0
	if c.method == "tokenish" {
		tolerance = 2
	}
	for _, tc := range []struct {
		name   string
		length int
		want   int
	}{
		{"lower-bound", xpaddingMin - tolerance, http.StatusOK},
		{"upper-bound", xpaddingMax + tolerance, http.StatusOK},
		{"too-short", xpaddingMin - tolerance - 1, http.StatusBadRequest},
		{"too-long", xpaddingMax + tolerance + 1, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A packet-up upload can be validated before the matching downlink
			// arrives. Use a fresh session to avoid duplicate sequence numbers.
			req, err := http.NewRequest(http.MethodPost, upstream.String()+xpaddingPath+tc.name+"/0", strings.NewReader("test packet"))
			if err != nil {
				t.Fatal(err)
			}
			// 'X' costs one byte both literally and under HPACK Huffman coding.
			c.setRequestPadding(req, strings.Repeat("X", tc.length))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("padding length %d returned HTTP %d, want %d", tc.length, resp.StatusCode, tc.want)
			}
		})
	}
}

// checkMeshboxServerLengths verifies that the hardened meshbox server rejects
// both out-of-range padding and unauthenticated in-range padding with plain
// 404 Not Found and zero transport headers (never answering 200 before VLESS
// authentication).
func (c xpaddingCase) checkMeshboxServerLengths(t *testing.T, upstream *url.URL) {
	t.Helper()
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	tolerance := 0
	if c.method == "tokenish" {
		tolerance = 2
	}
	checkNoLeak := func(t *testing.T, resp *http.Response) {
		t.Helper()
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assertPlainXHTTPNotFound(t, resp, body, nil)
		if got := resp.Header.Get(xpaddingHeader); got != "" {
			t.Fatalf("404 leaked configured padding header %s: %q", xpaddingHeader, got)
		}
		if got := resp.Header.Get("Set-Cookie"); got != "" {
			t.Fatalf("404 leaked Set-Cookie: %q", got)
		}
	}
	for _, tc := range []struct {
		name   string
		length int
		valid  bool
	}{
		{"too-short", xpaddingMin - tolerance - 1, false},
		{"too-long", xpaddingMax + tolerance + 1, false},
		{"lower-bound-unauth", xpaddingMin - tolerance, true},
		{"upper-bound-unauth", xpaddingMax + tolerance, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pad := strings.Repeat("X", tc.length)
			if !tc.valid {
				req, err := http.NewRequest(http.MethodPost, upstream.String()+xpaddingPath+tc.name+"/0", strings.NewReader("test packet"))
				if err != nil {
					t.Fatal(err)
				}
				c.setRequestPadding(req, pad)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				checkNoLeak(t, resp)
				return
			}
			// Pair an unauthenticated GET + POST with bogus VLESS bytes so VLESS
			// auth runs and fails immediately; neither request may return 200.
			dlReq, err := http.NewRequest(http.MethodGet, upstream.String()+xpaddingPath+tc.name, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.setRequestPadding(dlReq, pad)
			dlCh := make(chan *http.Response, 1)
			dlErr := make(chan error, 1)
			go func() {
				r, err := client.Do(dlReq)
				if err != nil {
					dlErr <- err
					return
				}
				dlCh <- r
			}()
			postReq, err := http.NewRequest(http.MethodPost, upstream.String()+xpaddingPath+tc.name+"/0", strings.NewReader("not-valid-vless-header-0123456789"))
			if err != nil {
				t.Fatal(err)
			}
			c.setRequestPadding(postReq, pad)
			postResp, err := client.Do(postReq)
			if err != nil {
				t.Fatal(err)
			}
			checkNoLeak(t, postResp)
			select {
			case dlResp := <-dlCh:
				checkNoLeak(t, dlResp)
			case err := <-dlErr:
				t.Fatal(err)
			case <-time.After(5 * time.Second):
				t.Fatal("unauthenticated download did not return 404")
			}
		})
	}
}

func TestXrayXPadding(t *testing.T) {
	bin := xrayBinary(t)
	for _, method := range []string{"repeat-x", "tokenish"} {
		for _, placement := range []string{"cookie", "header", "query", "queryInHeader"} {
			c := xpaddingCase{method: method, placement: placement}
			t.Run(method+"/"+placement, func(t *testing.T) {
				for _, server := range []struct {
					name string
					xray bool
				}{{"xray-server", true}, {"meshbox-server", false}} {
					t.Run(server.name, func(t *testing.T) {
						port := startXPaddingServer(t, bin, c, server.xray)
						upstream := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
						t.Run("length-validation", func(t *testing.T) {
							if server.xray {
								c.checkServerLengths(t, upstream)
							} else {
								c.checkMeshboxServerLengths(t, upstream)
							}
						})
						for _, client := range []struct {
							name string
							xray bool
						}{{"meshbox-client", false}, {"xray-client", true}} {
							if server.xray && client.xray {
								continue
							}
							t.Run(client.name, func(t *testing.T) {
								tapPort, first := observeXPaddingRequest(t, upstream)
								proxy := startXPaddingClient(t, bin, c, tapPort, client.xray)
								echo := startEchoTCP(t)
								conn, err := socks5Dial(proxy, echo)
								if err != nil {
									t.Fatal(err)
								}
								defer func() { _ = conn.Close() }()
								if err := echoTransfer(conn, 1024, 5*time.Second); err != nil {
									t.Error(err)
								}
								select {
								case req := <-first:
									c.checkRequest(t, req)
								default:
									t.Error("relay received no XHTTP request")
								}
							})
						}
					})
				}
			})
		}
	}
}
