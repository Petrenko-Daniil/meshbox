//go:build !windows

package meshbox_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"syscall"
	"testing"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
)

func tcpNoDelay(t *testing.T, c *net.TCPConn) bool {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var val int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			sockErr = fmt.Errorf("fd %d overflows int", fd)
			return
		}
		val, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY)
	}); err != nil {
		t.Fatalf("SyscallConn.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("GetsockoptInt(TCP_NODELAY): %v", sockErr)
	}
	return val != 0
}

func TestTLSFragmentLoopbackHandshakeAndKeepNoDelay(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name        string
		splitPacket bool
		splitRecord bool
	}{
		{name: "record_only", splitPacket: false, splitRecord: true},
		{name: "packet_only", splitPacket: true, splitRecord: false},
		{name: "packet_and_record", splitPacket: true, splitRecord: true},
	}

	const serverName = "www.example.co.uk"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, serverName)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			t.Cleanup(func() { _ = ln.Close() })

			serverErr := make(chan error, 1)
			go func() {
				conn, aErr := ln.Accept()
				if aErr != nil {
					serverErr <- aErr
					return
				}
				defer func() { _ = conn.Close() }()
				srvTLS := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS12,
				})
				_ = srvTLS.SetDeadline(time.Now().Add(5 * time.Second))
				if hErr := srvTLS.Handshake(); hErr != nil {
					serverErr <- hErr
					return
				}
				buf := make([]byte, 4)
				if _, rErr := io.ReadFull(srvTLS, buf); rErr != nil {
					serverErr <- rErr
					return
				}
				_, wErr := srvTLS.Write(buf)
				serverErr <- wErr
			}()

			rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatalf("DialTimeout: %v", err)
			}
			t.Cleanup(func() { _ = rawConn.Close() })

			tcpConn, ok := rawConn.(*net.TCPConn)
			if !ok {
				t.Fatalf("expected *net.TCPConn, got %T", rawConn)
			}
			if !tcpNoDelay(t, tcpConn) {
				t.Fatalf("expected Go default TCP_NODELAY=true before TLS handshake")
			}

			fragConn := tf.NewConn(tcpConn, context.Background(), mode.splitPacket, mode.splitRecord, time.Millisecond)
			tlsConn := tls.Client(fragConn, &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
			})
			_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tlsConn.Handshake(); err != nil {
				t.Fatalf("TLS Handshake failed: %v", err)
			}

			if !tcpNoDelay(t, tcpConn) {
				t.Fatalf("TCP_NODELAY was disabled (Nagle turned on) after handshake in mode %s", mode.name)
			}

			if _, err := tlsConn.Write([]byte("ping")); err != nil {
				t.Fatalf("tlsConn.Write: %v", err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(tlsConn, got); err != nil {
				t.Fatalf("tlsConn.Read: %v", err)
			}
			if string(got) != "ping" {
				t.Fatalf("echo = %q, want ping", got)
			}
			if !tcpNoDelay(t, tcpConn) {
				t.Fatalf("TCP_NODELAY was disabled after application traffic in mode %s", mode.name)
			}
			_ = tlsConn.Close()
			if sErr := <-serverErr; sErr != nil && !errors.Is(sErr, io.EOF) {
				t.Fatalf("server error: %v", sErr)
			}
		})
	}
}
