//go:build with_utls

package meshbox_test

import (
	"encoding/json"
	"testing"

	"meshvpn.local/engine/meshbox"
)

func TestRawInboundSpecPopulatesUsersAndPort(t *testing.T) {
	const sni = "reality.test"
	hsHost, hsPort := startRealityCamouflage(t, sni)
	priv, pub := generateRealityKeys(t)
	echo := startEchoTCP(t)

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const u1Key, u1UUID = "uid_1:d1", "9f0e5c0a-3c1a-4e57-9b1e-2f3d4c5b6a70"
	const u2Key, u2UUID = "uid_2:d1", "3a2b1c0d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	port := freeTCPPort(t)
	raw, err := json.Marshal(map[string]any{
		"type":        "vless",
		"tag":         "vless-raw",
		"listen":      "127.0.0.1",
		"listen_port": port,
		"users": []any{
			map[string]any{"name": u1Key, "uuid": u1UUID},
		},
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"reality": map[string]any{
				"enabled": true,
				"handshake": map[string]any{
					"server":      hsHost,
					"server_port": hsPort,
				},
				"private_key": priv,
				"short_id":    []string{""},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.UpsertInbound(meshbox.RawInboundSpec{Tag: "vless-raw", Type: "vless", Raw: raw}); err != nil {
		t.Fatalf("UpsertInbound raw vless: %v", err)
	}
	gotPort, err := srv.InboundPort("vless-raw")
	if err != nil || gotPort != port {
		t.Fatalf("InboundPort = (%d, %v), want (%d, nil)", gotPort, err, port)
	}
	gotUsers, err := srv.Users("vless-raw")
	if err != nil || len(gotUsers) != 1 || gotUsers[0].Key != u1Key {
		t.Fatalf("Users = (%+v, %v), want [%s]", gotUsers, err, u1Key)
	}

	// Adding u2 must not wipe u1.
	if err := srv.AddUser("vless-raw", meshbox.User{Key: u2Key, UUID: u2UUID}); err != nil {
		t.Fatalf("AddUser u2: %v", err)
	}
	gotUsers, err = srv.Users("vless-raw")
	if err != nil || len(gotUsers) != 2 {
		t.Fatalf("Users after AddUser = (%+v, %v), want 2 users", gotUsers, err)
	}

	_, socks1 := startClientBox(t, vlessClientOutbound(port, u1UUID, "", sni, pub))
	c1, err := socks5Dial(socks1, echo)
	if err != nil {
		t.Fatalf("u1 dial after AddUser on RawInboundSpec: %v", err)
	}
	defer func() { _ = c1.Close() }()
	if err := echoRoundTrip(c1); err != nil {
		t.Fatalf("u1 roundtrip after AddUser on RawInboundSpec: %v", err)
	}
}
