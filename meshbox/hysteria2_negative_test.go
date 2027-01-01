//go:build with_quic

package meshbox_test

// Negative and validation tests for Hysteria2 server configuration and TLS
// verification.

import (
	"testing"
	"time"

	"meshvpn.local/engine/meshbox"
)

func TestHysteria2NegativeAndValidation(t *testing.T) {
	const sni = "hy2-neg.test"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, sni)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	t.Run("spec-validation", func(t *testing.T) {
		if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
			ListenAddr: "127.0.0.1",
			Users:      []meshbox.User{{Key: "uid_1:d1", Password: "pw"}},
			TLS:        meshbox.TLSServerConfig{Certificate: []string{certPEM}, Key: []string{keyPEM}},
		}); err == nil {
			t.Fatal("expected error for missing tag")
		}
		if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
			Tag:        "hy2-empty-pw",
			ListenAddr: "127.0.0.1",
			Users:      []meshbox.User{{Key: "uid_1:d1"}},
			TLS:        meshbox.TLSServerConfig{Certificate: []string{certPEM}, Key: []string{keyPEM}},
		}); err == nil {
			t.Fatal("expected error for empty password")
		}
		if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
			Tag:        "hy2-dup-user",
			ListenAddr: "127.0.0.1",
			Users: []meshbox.User{
				{Key: "uid_1:d1", Password: "pw1"},
				{Key: "uid_1:d1", Password: "pw2"},
			},
			TLS: meshbox.TLSServerConfig{Certificate: []string{certPEM}, Key: []string{keyPEM}},
		}); err == nil {
			t.Fatal("expected error for duplicate user key")
		}
		if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
			Tag:          "hy2-bad-obfs",
			ListenAddr:   "127.0.0.1",
			Users:        []meshbox.User{{Key: "uid_1:d1", Password: "pw"}},
			ObfsType:     "nonexistent-obfs",
			ObfsPassword: "secret",
			TLS:          meshbox.TLSServerConfig{Certificate: []string{certPEM}, Key: []string{keyPEM}},
		}); err == nil {
			t.Fatal("expected error for unknown obfs type")
		}
	})

	t.Run("tls-verification-rejects-untrusted-and-wrong-sni", func(t *testing.T) {
		const validPass = "valid-hy2-pass" //nolint:gosec // test fixture value
		if err := srv.UpsertInbound(meshbox.Hysteria2Inbound{
			Tag:        "hy2-tls-neg",
			ListenAddr: "127.0.0.1",
			Users:      []meshbox.User{{Key: "uid_1:d1", Password: validPass}},
			TLS: meshbox.TLSServerConfig{
				ServerName:  sni,
				Certificate: []string{certPEM},
				Key:         []string{keyPEM},
			},
			IgnoreClientBandwidth: true,
		}); err != nil {
			t.Fatal(err)
		}
		port, err := srv.InboundPort("hy2-tls-neg")
		if err != nil {
			t.Fatal(err)
		}

		// Trusted cert with matching SNI succeeds.
		_, okSocks := startClientBox(t, map[string]any{
			"type":        "hysteria2",
			"server":      "127.0.0.1",
			"server_port": port,
			"password":    validPass,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": sni,
				"certificate": certPEM,
			},
		})
		c, err := socks5Dial(okSocks, echo)
		if err != nil {
			t.Fatalf("trusted hy2 dial: %v", err)
		}
		if err := echoRoundTrip(c); err != nil {
			_ = c.Close()
			t.Fatalf("trusted hy2 echo: %v", err)
		}
		_ = c.Close()

		// Untrusted self-signed cert (insecure=false, no pinned CA) fails.
		_, untrustedSocks := startClientBox(t, map[string]any{
			"type":        "hysteria2",
			"server":      "127.0.0.1",
			"server_port": port,
			"password":    validPass,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    false,
			},
		})
		if bad, err := socks5Dial(untrustedSocks, echo); err == nil {
			_ = bad.SetDeadline(time.Now().Add(2 * time.Second))
			err = echoRoundTrip(bad)
			_ = bad.Close()
			if err == nil {
				t.Fatal("expected untrusted cert to be rejected")
			}
		}

		// Pinned cert with wrong SNI fails.
		_, wrongSNISocks := startClientBox(t, map[string]any{
			"type":        "hysteria2",
			"server":      "127.0.0.1",
			"server_port": port,
			"password":    validPass,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "wrong.hy2-neg.test",
				"certificate": certPEM,
			},
		})
		if bad, err := socks5Dial(wrongSNISocks, echo); err == nil {
			_ = bad.SetDeadline(time.Now().Add(2 * time.Second))
			err = echoRoundTrip(bad)
			_ = bad.Close()
			if err == nil {
				t.Fatal("expected wrong SNI to be rejected")
			}
		}
	})
}
