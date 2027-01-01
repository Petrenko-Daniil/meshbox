//go:build linux && with_utls && with_xhttp

package meshbox_test

// Conformance and negative tests for the meshbox XHTTP server transport over
// real loopback HTTP/1.1, HTTP/2 TLS, and REALITY listeners, covering metadata
// and uplink placements, configuration validation, HTTP request rejections,
// session limits, authentication failures, user revocation, and deferred 200
// probing parity.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

const xhttpConfUUID = "5c2d8f3b-9e4a-4b7c-8d6f-2a3b4c5d6e7f"

func startXHTTPServerWithTransport(t *testing.T, tlsMode, certPEM, keyPEM, sni, uuid string, transport map[string]any) (*meshbox.Server, uint16, string) {
	t.Helper()
	if tlsMode == "reality" {
		raw, err := json.Marshal(transport)
		if err != nil {
			t.Fatal(err)
		}
		srv, port, pub := startMeshboxVLESSRealityServer(t, "xhttp-conf-reality", sni, uuid, "", &meshbox.V2RayTransportSpec{Raw: raw})
		return srv, port, pub
	}
	port := freeTCPPort(t)
	inbound := map[string]any{
		"type":        "vless",
		"tag":         "xhttp-conf-" + tlsMode,
		"listen":      "127.0.0.1",
		"listen_port": port,
		"users":       []any{map[string]any{"name": "uid_1:d1", "uuid": uuid}},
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
	return srv, port, ""
}

func newXHTTPTestHTTPClient(t *testing.T, certPEM string, useH2 bool) *http.Client {
	t.Helper()
	if useH2 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(certPEM)) {
			t.Fatal("append self-signed cert PEM")
		}
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
		}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func doXHTTPRequest(t *testing.T, client *http.Client, method, rawURL string, body io.Reader, contentLength int64, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = contentLength
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	return resp
}

func assertPlainXHTTPNotFound(t *testing.T, resp *http.Response, body, wantBody []byte) {
	t.Helper()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", got)
	}
	for _, forbidden := range []string{
		"X-Padding",
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Methods",
		"Access-Control-Allow-Headers",
		"Access-Control-Allow-Credentials",
		"X-Accel-Buffering",
		"Cache-Control",
		"X-Content-Type-Options",
	} {
		if got := resp.Header.Get(forbidden); got != "" {
			t.Fatalf("response leaked header %s: %q", forbidden, got)
		}
	}
	if strings.Contains(string(body), "404 page not found") {
		t.Fatalf("body leaked Go default http.NotFound signature: %q", string(body))
	}
	if wantBody != nil && !bytes.Equal(body, wantBody) {
		t.Fatalf("body = %q, want wrong-path baseline %q", string(body), string(wantBody))
	}
}

func TestXHTTPServerConfigValidation(t *testing.T) {
	cases := []struct {
		name      string
		transport map[string]any
		wantErr   string
	}{
		{
			name:      "empty-path",
			transport: map[string]any{"type": "xhttp"},
			wantErr:   "server path",
		},
		{
			name:      "root-path",
			transport: map[string]any{"type": "xhttp", "path": "/"},
			wantErr:   "server path",
		},
		{
			name:      "unknown-mode",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "mode": "bogus"},
			wantErr:   "unknown mode",
		},
		{
			name:      "bad-x-padding-bytes",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "x_padding_bytes": "not-a-range"},
			wantErr:   "x_padding_bytes",
		},
		{
			name:      "bad-x-padding-placement",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "x_padding_obfs_mode": true, "x_padding_placement": "body"},
			wantErr:   "x_padding_placement",
		},
		{
			name:      "bad-x-padding-method",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "x_padding_obfs_mode": true, "x_padding_method": "random-bytes"},
			wantErr:   "x_padding_method",
		},
		{
			name:      "bad-session-placement",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "session_placement": "body"},
			wantErr:   "session_placement",
		},
		{
			name:      "bad-seq-placement",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "seq_placement": "body"},
			wantErr:   "seq_placement",
		},
		{
			name:      "bad-uplink-data-placement",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "uplink_data_placement": "query"},
			wantErr:   "uplink_data_placement",
		},
		{
			name:      "bad-sc-stream-up-server-secs",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "sc_stream_up_server_secs": "abc"},
			wantErr:   "sc_stream_up_server_secs",
		},
		{
			name:      "bad-sc-max-each-post-bytes",
			transport: map[string]any{"type": "xhttp", "path": "/xh", "sc_max_each_post_bytes": "100-xyz"},
			wantErr:   "sc_max_each_post_bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"log": map[string]any{"level": "error"},
				"inbounds": []any{map[string]any{
					"type":        "vless",
					"tag":         "xhttp-bad",
					"listen":      "127.0.0.1",
					"listen_port": freeTCPPort(t),
					"users":       []any{map[string]any{"uuid": xhttpConfUUID}},
					"transport":   tc.transport,
				}},
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = meshbox.NewServer(meshbox.ServerConfig{RawConfig: raw})
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestXHTTPServerNegativeRequests(t *testing.T) {
	const (
		sni         = "xhttp-neg.test"
		allowedHost = "allowed.example"
		basePath    = "/xh-neg"
	)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	pad := strings.Repeat("X", 120)
	validPadHeaders := map[string]string{
		"Referer": "http://example.com" + basePath + "/?x_padding=" + pad,
	}
	echo := startEchoTCP(t)

	t.Run("h1-and-h2-rejections", func(t *testing.T) {
		for _, proto := range []struct {
			name    string
			tlsMode string
			scheme  string
			useH2   bool
		}{
			{name: "h1-cleartext", tlsMode: "none", scheme: "http", useH2: false},
			{name: "h2-tls", tlsMode: "tls", scheme: "https", useH2: true},
		} {
			t.Run(proto.name, func(t *testing.T) {
				transport := map[string]any{
					"type":                   "xhttp",
					"host":                   allowedHost,
					"path":                   basePath,
					"mode":                   "packet-up",
					"sc_max_each_post_bytes": "64",
					"uplink_data_placement":  "auto",
					"uplink_data_key":        "X-Data",
					"server_max_sessions":    4,
				}
				_, port, _ := startXHTTPServerWithTransport(t, proto.tlsMode, certPEM, keyPEM, sni, xhttpConfUUID, transport)
				client := newXHTTPTestHTTPClient(t, certPEM, proto.useH2)
				origin := fmt.Sprintf("%s://127.0.0.1:%d", proto.scheme, port)

				withHost := func(extra map[string]string) map[string]string {
					h := map[string]string{"Host": allowedHost}
					for k, v := range extra {
						h[k] = v
					}
					return h
				}

				// Capture baseline response for a wrong path; every rejected/probing
				// request must be indistinguishable from it.
				baseResp := doXHTTPRequest(t, client, http.MethodGet, origin+"/definitely-wrong-path", nil, 0, withHost(nil))
				baseBody, err := io.ReadAll(baseResp.Body)
				_ = baseResp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				assertPlainXHTTPNotFound(t, baseResp, baseBody, nil)

				assertRejectedAsNotFound := func(t *testing.T, resp *http.Response) {
					t.Helper()
					body, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					assertPlainXHTTPNotFound(t, resp, body, baseBody)
				}

				t.Run("wrong-host", func(t *testing.T) {
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-host/0", strings.NewReader("x"), 1, map[string]string{
						"Host":    "wrong.example",
						"Referer": validPadHeaders["Referer"],
					})
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("wrong-path", func(t *testing.T) {
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+"/other/s-path/0", strings.NewReader("x"), 1, withHost(validPadHeaders))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("missing-padding", func(t *testing.T) {
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-nopad/0", strings.NewReader("x"), 1, withHost(nil))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("oversized-session-id", func(t *testing.T) {
					sid := strings.Repeat("a", 129)
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/"+sid+"/0", strings.NewReader("x"), 1, withHost(validPadHeaders))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("invalid-seq", func(t *testing.T) {
					for _, badSeq := range []string{"abc", "-1", "99999999999999999999999"} {
						resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-seq/"+badSeq, strings.NewReader("x"), 1, withHost(validPadHeaders))
						assertRejectedAsNotFound(t, resp)
					}
				})

				t.Run("malformed-header-uplink-base64", func(t *testing.T) {
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-hdr/0", nil, 0, withHost(map[string]string{
						"Referer":  validPadHeaders["Referer"],
						"X-Data-0": "!!!not-base64!!!",
					}))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("malformed-cookie-uplink-base64", func(t *testing.T) {
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-ck/0", nil, 0, withHost(map[string]string{
						"Referer": validPadHeaders["Referer"],
						"Cookie":  "X-Data_0=***invalid***",
					}))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("oversized-body", func(t *testing.T) {
					big := strings.Repeat("B", 65)
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-big/0", strings.NewReader(big), int64(len(big)), withHost(validPadHeaders))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("oversized-header-payload", func(t *testing.T) {
					bigHdr := base64.RawURLEncoding.EncodeToString(make([]byte, 65))
					resp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-bighdr/0", nil, 0, withHost(map[string]string{
						"Referer":  validPadHeaders["Referer"],
						"X-Data-0": bigHdr,
					}))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("disallowed-stream-modes", func(t *testing.T) {
					respOne := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/", strings.NewReader("x"), 1, withHost(validPadHeaders))
					assertRejectedAsNotFound(t, respOne)
					respUp := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/s-up", strings.NewReader("x"), 1, withHost(validPadHeaders))
					assertRejectedAsNotFound(t, respUp)
				})

				t.Run("cors-preflight-rejected-as-404", func(t *testing.T) {
					resp := doXHTTPRequest(t, client, http.MethodOptions, origin+basePath+"/", nil, 0, withHost(map[string]string{
						"Origin":                        "https://client.example",
						"Access-Control-Request-Method": "POST",
					}))
					assertRejectedAsNotFound(t, resp)
				})

				t.Run("healthy-after-negative-requests", func(t *testing.T) {
					out := meshboxXHTTPClientOutbound(port, proto.tlsMode, certPEM, sni, "", xhttpConfUUID, basePath, "packet-up", nil)
					out["transport"].(map[string]any)["host"] = allowedHost
					if proto.useH2 {
						out["tls"].(map[string]any)["alpn"] = []string{"h2"}
					}
					_, socks := startClientBox(t, out)
					verifyAcceptedEcho(t, socks, echo)
				})
			})
		}
	})

	t.Run("duplicate-download-and-stream-up", func(t *testing.T) {
		_, port, _ := startXHTTPServerWithTransport(t, "none", certPEM, keyPEM, sni, xhttpConfUUID, map[string]any{
			"type": "xhttp",
			"path": basePath,
			"mode": "stream-up",
		})
		origin := fmt.Sprintf("http://127.0.0.1:%d", port)
		dlClient := newXHTTPTestHTTPClient(t, certPEM, false)

		// An unauthenticated download GET alone must NOT flush 200 or transport headers.
		dl, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = dl.Close() }()
		if _, err = fmt.Fprintf(dl, "GET %s/dup-sess HTTP/1.1\r\nHost: localhost\r\nReferer: %s\r\n\r\n", basePath, validPadHeaders["Referer"]); err != nil {
			t.Fatal(err)
		}
		_ = dl.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := dl.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("early response on unauthenticated download GET: %d %v", n, err)
		}

		// Duplicate download GET must return plain 404 (not 409) with zero transport headers.
		dupDL := doXHTTPRequest(t, dlClient, http.MethodGet, origin+basePath+"/dup-sess", nil, 0, validPadHeaders)
		dupDLBody, _ := io.ReadAll(dupDL.Body)
		_ = dupDL.Body.Close()
		assertPlainXHTTPNotFound(t, dupDL, dupDLBody, nil)

		// Hold one stream-up POST open using a pipe.
		pr, pw := io.Pipe()
		upCh := make(chan *http.Response, 1)
		upErr := make(chan error, 1)
		go func() {
			req, err := http.NewRequest(http.MethodPost, origin+basePath+"/dup-sess", pr)
			if err != nil {
				upErr <- err
				return
			}
			req.Header.Set("Referer", validPadHeaders["Referer"])
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				upErr <- err
				return
			}
			upCh <- resp
		}()
		t.Cleanup(func() {
			_ = pw.Close()
			_ = dl.Close()
		})

		// Wait until the first stream-up POST attaches, then expect plain 404 on a second.
		deadline := time.Now().Add(3 * time.Second)
		gotReject := false
		for time.Now().Before(deadline) {
			dupUp := doXHTTPRequest(t, dlClient, http.MethodPost, origin+basePath+"/dup-sess", strings.NewReader("x"), 1, validPadHeaders)
			dupUpBody, _ := io.ReadAll(dupUp.Body)
			_ = dupUp.Body.Close()
			if dupUp.StatusCode == http.StatusNotFound {
				assertPlainXHTTPNotFound(t, dupUp, dupUpBody, nil)
				gotReject = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !gotReject {
			t.Fatal("expected duplicate stream-up POST to return plain 404")
		}
		_ = pw.Close()
		_ = dl.Close()
		select {
		case resp := <-upCh:
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assertPlainXHTTPNotFound(t, resp, body, nil)
		case err := <-upErr:
			t.Logf("stream-up closed during cleanup: %v", err)
		case <-time.After(3 * time.Second):
		}
	})

	t.Run("max-sessions-preserves-active-client", func(t *testing.T) {
		_, port, _ := startXHTTPServerWithTransport(t, "none", certPEM, keyPEM, sni, xhttpConfUUID, map[string]any{
			"type":                "xhttp",
			"path":                basePath,
			"mode":                "packet-up",
			"server_max_sessions": 2,
		})
		origin := fmt.Sprintf("http://127.0.0.1:%d", port)
		client := newXHTTPTestHTTPClient(t, certPEM, false)

		_, socks := startClientBox(t, meshboxXHTTPClientOutbound(port, "none", certPEM, sni, "", xhttpConfUUID, basePath, "packet-up", nil))
		activeConn, err := socks5Dial(socks, echo)
		if err != nil {
			t.Fatalf("active client dial: %v", err)
		}
		defer func() { _ = activeConn.Close() }()
		if err := echoRoundTrip(activeConn); err != nil {
			t.Fatalf("active client initial echo: %v", err)
		}

		// Fill remaining slot with a pre-handshake download GET.
		filler, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = filler.Close() }()
		if _, err := fmt.Fprintf(filler, "GET %s/filler-1 HTTP/1.1\r\nHost: localhost\r\nReferer: %s\r\n\r\n", basePath, validPadHeaders["Referer"]); err != nil {
			t.Fatal(err)
		}
		// Give the server a moment to admit filler-1 into the 2nd session slot.
		time.Sleep(100 * time.Millisecond)

		// Third session must be rejected immediately with plain 404 (not 503).
		r2 := doXHTTPRequest(t, client, http.MethodPost, origin+basePath+"/filler-2/0", strings.NewReader("x"), 1, validPadHeaders)
		r2Body, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		assertPlainXHTTPNotFound(t, r2, r2Body, nil)

		// Established authenticated client must remain intact.
		if err := echoRoundTrip(activeConn); err != nil {
			t.Fatalf("active client broken during session exhaustion: %v", err)
		}
	})

	t.Run("stream-one-defers-headers-until-done", func(t *testing.T) {
		_, port, _ := startXHTTPServerWithTransport(t, "none", certPEM, keyPEM, sni, xhttpConfUUID, map[string]any{
			"type": "xhttp",
			"path": basePath,
			"mode": "stream-one",
		})
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		// Open stream-one without sending VLESS bytes yet: headers must NOT be flushed early.
		reqHead := fmt.Sprintf("POST %s/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nReferer: %s\r\nTransfer-Encoding: chunked\r\n\r\n",
			basePath, port, validPadHeaders["Referer"])
		if _, err := io.WriteString(conn, reqHead); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		probe := make([]byte, 1)
		n, err := conn.Read(probe)
		if n > 0 {
			t.Fatalf("stream-one flushed response bytes before downstream write or completion: %q", probe[:n])
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("stream-one closed unexpectedly while awaiting handshake: err=%v", err)
		}

		// Sending bogus VLESS bytes must reply with plain HTML 404 and zero transport headers.
		badPayload := "GET-NOT-VLESS-DATA-0123456789abcdef"
		chunk := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(badPayload), badPayload)
		if _, err := io.WriteString(conn, chunk); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		respBytes, _ := io.ReadAll(conn)
		rawResp := string(respBytes)
		if !strings.HasPrefix(rawResp, "HTTP/1.1 404 Not Found\r\n") {
			t.Fatalf("unauthenticated stream-one response = %q, want HTTP/1.1 404 Not Found", rawResp)
		}
		for _, forbidden := range []string{"X-Padding", "Access-Control-Allow-", "text/event-stream", "X-Accel-Buffering", "X-Content-Type-Options", "404 page not found"} {
			if strings.Contains(rawResp, forbidden) {
				t.Fatalf("unauthenticated stream-one leaked %q in response: %q", forbidden, rawResp)
			}
		}
	})
}

func TestXHTTPServerPlacementsAndXrayInterop(t *testing.T) {
	bin := xrayBinary(t)
	const (
		basePath = "/xh-place"
	)
	echo := startEchoTCP(t)

	cases := []struct {
		name      string
		transport map[string]any
		xrayTrans map[string]any
	}{
		{
			name: "query-session-and-seq",
			transport: map[string]any{
				"type":              "xhttp",
				"path":              basePath,
				"mode":              "packet-up",
				"session_placement": "query",
				"session_key":       "sid",
				"seq_placement":     "query",
				"seq_key":           "sq",
			},
			xrayTrans: map[string]any{
				"network": "xhttp",
				"xhttpSettings": map[string]any{
					"path":               basePath,
					"mode":               "packet-up",
					"sessionIDPlacement": "query",
					"sessionIDKey":       "sid",
					"seqPlacement":       "query",
					"seqKey":             "sq",
				},
			},
		},
		{
			name: "header-session-seq-and-uplink",
			transport: map[string]any{
				"type":                  "xhttp",
				"path":                  basePath,
				"mode":                  "packet-up",
				"session_placement":     "header",
				"session_key":           "X-Test-Sid",
				"seq_placement":         "header",
				"seq_key":               "X-Test-Seq",
				"uplink_data_placement": "header",
				"uplink_data_key":       "X-Test-Data",
			},
			xrayTrans: map[string]any{
				"network": "xhttp",
				"xhttpSettings": map[string]any{
					"path":                basePath,
					"mode":                "packet-up",
					"sessionIDPlacement":  "header",
					"sessionIDKey":        "X-Test-Sid",
					"seqPlacement":        "header",
					"seqKey":              "X-Test-Seq",
					"uplinkDataPlacement": "header",
					"uplinkDataKey":       "X-Test-Data",
				},
			},
		},
		{
			name: "cookie-session-seq-and-uplink",
			transport: map[string]any{
				"type":                  "xhttp",
				"path":                  basePath,
				"mode":                  "packet-up",
				"session_placement":     "cookie",
				"session_key":           "csid",
				"seq_placement":         "cookie",
				"seq_key":               "cseq",
				"uplink_data_placement": "cookie",
				"uplink_data_key":       "cdata",
			},
			xrayTrans: map[string]any{
				"network": "xhttp",
				"xhttpSettings": map[string]any{
					"path":                basePath,
					"mode":                "packet-up",
					"sessionIDPlacement":  "cookie",
					"sessionIDKey":        "csid",
					"seqPlacement":        "cookie",
					"seqKey":              "cseq",
					"uplinkDataPlacement": "cookie",
					"uplinkDataKey":       "cdata",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, port, _ := startXHTTPServerWithTransport(t, "none", "", "", "", xhttpConfUUID, tc.transport)

			t.Run("meshbox-client", func(t *testing.T) {
				_, socks := startClientBox(t, map[string]any{
					"type":        "vless",
					"server":      "127.0.0.1",
					"server_port": port,
					"uuid":        xhttpConfUUID,
					"transport":   tc.transport,
				})
				verifyAcceptedEcho(t, socks, echo)
			})

			t.Run("xray-client", func(t *testing.T) {
				out := xrayVLESSRealityOutbound(port, xhttpConfUUID, "", "", "", "", "")
				out["streamSettings"] = tc.xrayTrans
				x := startXrayClient(t, bin, out)
				verifyAcceptedEcho(t, x.socks, echo)
			})

			if tc.transport["session_placement"] == "cookie" {
				t.Run("cors-preflight-rejected-as-404", func(t *testing.T) {
					client := newXHTTPTestHTTPClient(t, "", false)
					u := url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port), Path: basePath + "/"}
					resp := doXHTTPRequest(t, client, http.MethodOptions, u.String(), nil, 0, map[string]string{
						"Origin":                        "https://client.example",
						"Access-Control-Request-Method": "POST",
					})
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					assertPlainXHTTPNotFound(t, resp, body, nil)
				})
			}
		})
	}
}

func TestXHTTPServerAuthAndRevocation(t *testing.T) {
	bin := xrayBinary(t)
	const (
		sni       = "xhttp-auth.test"
		goodUUID  = "5c2d8f3b-9e4a-4b7c-8d6f-2a3b4c5d6e7f"
		wrongUUID = "00000000-0000-4000-8000-000000000001"
		basePath  = "/xh-auth"
	)
	echo := startEchoTCP(t)

	for _, mode := range []string{"stream-up", "packet-up", "stream-one"} {
		t.Run(mode, func(t *testing.T) {
			srv, port, pub := startXHTTPServerWithTransport(t, "reality", "", "", sni, goodUUID, map[string]any{
				"type": "xhttp",
				"path": basePath,
				"mode": mode,
			})

			t.Run("wrong-uuid-meshbox", func(t *testing.T) {
				_, socks := startClientBox(t, xhttpClientOutbound(port, wrongUUID, sni, pub, basePath, mode))
				verifyRejectedDialFast(t, socks, echo, 3*time.Second)
			})
			t.Run("wrong-uuid-xray", func(t *testing.T) {
				x := startXrayClient(t, bin, xrayVLESSRealityOutbound(port, wrongUUID, "", sni, pub, basePath, mode))
				verifyRejectedDialFast(t, x.socks, echo, 3*time.Second)
			})
			t.Run("wrong-sni-meshbox", func(t *testing.T) {
				_, socks := startClientBox(t, xhttpClientOutbound(port, goodUUID, "wrong.reality.test", pub, basePath, mode))
				verifyRejectedDialFast(t, socks, echo, 3*time.Second)
			})
			t.Run("wrong-pubkey-meshbox", func(t *testing.T) {
				_, badPub := generateRealityKeys(t)
				_, socks := startClientBox(t, xhttpClientOutbound(port, goodUUID, sni, badPub, basePath, mode))
				verifyRejectedDialFast(t, socks, echo, 3*time.Second)
			})
			t.Run("remove-user-kills-live-session", func(t *testing.T) {
				_, socks := startClientBox(t, xhttpClientOutbound(port, goodUUID, sni, pub, basePath, mode))
				c, err := socks5Dial(socks, echo)
				if err != nil {
					t.Fatalf("dial before revoke: %v", err)
				}
				defer func() { _ = c.Close() }()
				if err := echoRoundTrip(c); err != nil {
					t.Fatalf("echo before revoke: %v", err)
				}
				if err := srv.RemoveUser("xhttp-conf-reality", "uid_1:d1"); err != nil {
					t.Fatalf("RemoveUser: %v", err)
				}
				took := waitConnClosed(t, c, 2*time.Second)
				t.Logf("XHTTP %s session closed %v after RemoveUser", mode, took)
				verifyRejectedDialFast(t, socks, echo, 3*time.Second)
			})
		})
	}
}
