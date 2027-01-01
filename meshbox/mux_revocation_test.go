package meshbox_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"

	"meshvpn.local/engine/meshbox"
)

func TestRevokeBeforeOutboundSelection(t *testing.T) {
	dns := M.ParseSocksaddr("192.0.2.1:53")
	for _, tc := range []struct {
		name    string
		command byte
		dest    M.Socksaddr
	}{
		{"xudp", vmess.CommandMux, M.Socksaddr{}},
		{"sing-mux", vmess.CommandTCP, mux.Destination},
		{"dns-tcp", vmess.CommandTCP, dns},
		{"dns-udp", vmess.CommandUDP, dns},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: []byte(`{"log":{"level":"error"},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"port":53,"action":"hijack-dns"}]}}`)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Close() }()
			if err = srv.Start(); err != nil {
				t.Fatal(err)
			}
			port := freeTCPPort(t)
			raw := fmt.Sprintf(`{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":%d,"users":[{"name":"alice","uuid":"01000000-0000-0000-0000-000000000000"}],"multiplex":{"enabled":true}}`, port)
			if err = srv.UpsertInbound(meshbox.RawInboundSpec{Tag: "in", Type: "vless", Raw: []byte(raw)}); err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			// No child stream or DNS query is necessary to own a live connection.
			if err = vless.WriteRequest(conn, vless.Request{UUID: [16]byte{1}, Command: tc.command, Destination: tc.dest}, nil); err != nil {
				t.Fatal(err)
			}
			until := time.Now().Add(time.Second)
			for len(srv.Sessions()["alice"]) == 0 && time.Now().Before(until) {
				time.Sleep(time.Millisecond)
			}
			if len(srv.Sessions()["alice"]) != 1 {
				t.Fatal("authenticated connection escaped tracking")
			}
			if tc.name == "xudp" || tc.name == "dns-udp" {
				if err = srv.RemoveUser("in", "alice"); err != nil {
					t.Fatal(err)
				}
			} else if srv.KillSessions("alice") != 1 {
				t.Fatal("missed session")
			}
			waitConnClosed(t, conn, time.Second)
		})
	}
}
