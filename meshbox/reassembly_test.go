package meshbox_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsRecordHeaderLen      = 5
	tlsHandshakeHeaderLen   = 4
)

type sniffResult struct {
	sni     string
	elapsed time.Duration
	err     error
}

type peerCapture struct {
	helloHandshake []byte
	trailing       []byte
	recordCount    int
	err            error
}

// captureSampleClientHello generates a single real TLS ClientHello once so
// every fragmentation mode and filter reader sees the exact same wire payload.
func captureSampleClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	helloCh := make(chan []byte, 1)
	go func() {
		defer func() { _ = serverConn.Close() }()
		buf := make([]byte, 16*1024)
		_ = serverConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := serverConn.Read(buf)
		if err != nil {
			helloCh <- nil
			return
		}
		helloCh <- append([]byte(nil), buf[:n]...)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tlsConn := tls.Client(clientConn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec // local test capture only
		MinVersion:         tls.VersionTLS13,
	})
	_ = tlsConn.HandshakeContext(ctx)
	_ = tlsConn.Close()

	hello := <-helloCh
	if len(hello) < tlsRecordHeaderLen {
		t.Fatalf("captured ClientHello too short: %d bytes", len(hello))
	}
	parsed := tf.IndexTLSServerName(hello)
	if parsed == nil || parsed.ServerName != serverName {
		t.Fatalf("captured ClientHello SNI = %+v, want %q", parsed, serverName)
	}
	return hello
}

// sniffNaiveSingleRecord models a naive DPI filter that reads a single TCP
// chunk and inspects at most the first TLS record without TCP or multi-record
// reassembly.
func sniffNaiveSingleRecord(conn net.Conn) (sni string, buffered []byte, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	buf := make([]byte, 32*1024)
	n, err := conn.Read(buf)
	if n == 0 {
		return "", nil, err
	}
	chunk := append([]byte(nil), buf[:n]...)
	if len(chunk) < tlsRecordHeaderLen || chunk[0] != tlsContentTypeHandshake {
		return "", chunk, nil
	}
	recLen := int(binary.BigEndian.Uint16(chunk[3:5]))
	if len(chunk) < tlsRecordHeaderLen+recLen {
		// Incomplete first TLS record in the initial read (for example TCP fragment).
		return "", chunk, nil
	}
	parsed := tf.IndexTLSServerName(chunk[:tlsRecordHeaderLen+recLen])
	if parsed == nil {
		return "", chunk, nil
	}
	return parsed.ServerName, chunk, nil
}

// sniffReassemblingMultiRecord models a filter that reassembles TCP reads and
// multiple TLS handshake records to recover the full ClientHello SNI.
//
// Known limitation: common/tlsfragment (fragment / record_fragment) only hides
// the SNI from naive single-packet / single-record readers. Any middlebox that
// reassembles multiple TLS handshake records recovers the original SNI intact
// (matching the 2026-12-25 lab finding of 0/5 against a reassembling emulator).
func sniffReassemblingMultiRecord(conn net.Conn) (sni string, buffered []byte, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var raw bytes.Buffer
	var handshake bytes.Buffer
	expectedHandshakeLen := -1

	for {
		var hdr [tlsRecordHeaderLen]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return "", raw.Bytes(), err
		}
		raw.Write(hdr[:])
		if hdr[0] != tlsContentTypeHandshake {
			return "", raw.Bytes(), fmt.Errorf("unexpected TLS content type 0x%02x", hdr[0])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", raw.Bytes(), err
		}
		raw.Write(payload)
		handshake.Write(payload)

		if expectedHandshakeLen < 0 && handshake.Len() >= tlsHandshakeHeaderLen {
			hs := handshake.Bytes()
			if hs[0] != tlsHandshakeClientHello {
				return "", raw.Bytes(), fmt.Errorf("unexpected handshake type 0x%02x", hs[0])
			}
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			expectedHandshakeLen = tlsHandshakeHeaderLen + hsLen
		}
		if expectedHandshakeLen >= 0 && handshake.Len() >= expectedHandshakeLen {
			hs := handshake.Bytes()[:expectedHandshakeLen]
			synthetic := make([]byte, tlsRecordHeaderLen+len(hs))
			synthetic[0] = tlsContentTypeHandshake
			synthetic[1] = 0x03
			synthetic[2] = 0x01
			binary.BigEndian.PutUint16(synthetic[3:5], uint16(len(hs))) //nolint:gosec // bounded ClientHello length
			copy(synthetic[tlsRecordHeaderLen:], hs)
			if parsed := tf.IndexTLSServerName(synthetic); parsed != nil {
				return parsed.ServerName, raw.Bytes(), nil
			}
			return "", raw.Bytes(), nil
		}
	}
}

func startPeerCaptureServer(t *testing.T) (addr string, results <-chan peerCapture) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan peerCapture, 8)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				ch <- readPeerCapture(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), ch
}

func readPeerCapture(conn net.Conn) peerCapture {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var hs bytes.Buffer
	recordCount := 0
	expectedLen := -1

	for {
		var hdr [tlsRecordHeaderLen]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return peerCapture{err: fmt.Errorf("read TLS record header: %w", err)}
		}
		if hdr[0] != tlsContentTypeHandshake {
			return peerCapture{err: fmt.Errorf("unexpected TLS content type 0x%02x", hdr[0])}
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return peerCapture{err: fmt.Errorf("read TLS record payload: %w", err)}
		}
		recordCount++
		hs.Write(payload)

		if expectedLen < 0 && hs.Len() >= tlsHandshakeHeaderLen {
			b := hs.Bytes()
			hsLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
			expectedLen = tlsHandshakeHeaderLen + hsLen
		}
		if expectedLen >= 0 && hs.Len() >= expectedLen {
			break
		}
	}

	trailing, err := io.ReadAll(conn)
	if err != nil {
		return peerCapture{err: fmt.Errorf("read trailing payload: %w", err)}
	}
	return peerCapture{
		helloHandshake: append([]byte(nil), hs.Bytes()...),
		trailing:       trailing,
		recordCount:    recordCount,
	}
}

func startFilterRelay(
	t *testing.T,
	upstreamAddr string,
	sniff func(net.Conn) (string, []byte, error),
) (addr string, results <-chan sniffResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan sniffResult, 8)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				start := time.Now()
				sni, prefix, err := sniff(c)
				if err != nil {
					ch <- sniffResult{sni: sni, elapsed: time.Since(start), err: err}
					return
				}
				upConn, dialErr := net.DialTimeout("tcp", upstreamAddr, 3*time.Second)
				if dialErr != nil {
					ch <- sniffResult{sni: sni, elapsed: time.Since(start), err: dialErr}
					return
				}
				defer func() { _ = upConn.Close() }()

				if len(prefix) > 0 {
					if _, werr := upConn.Write(prefix); werr != nil {
						ch <- sniffResult{sni: sni, elapsed: time.Since(start), err: werr}
						return
					}
				}
				_, copyErr := io.Copy(upConn, c)
				if tc, ok := upConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				ch <- sniffResult{sni: sni, elapsed: time.Since(start), err: copyErr}
			}(clientConn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), ch
}

func sendClientHello(t *testing.T, addr string, hello, trailing []byte, splitPacket, splitRecord bool, fallbackDelay time.Duration) time.Duration {
	t.Helper()
	rawConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = rawConn.Close() }()

	var writer net.Conn = rawConn
	if splitPacket || splitRecord {
		writer = tf.NewConn(rawConn, context.Background(), splitPacket, splitRecord, fallbackDelay)
	}

	start := time.Now()
	if _, err := writer.Write(hello); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	if len(trailing) > 0 {
		if _, err := writer.Write(trailing); err != nil {
			t.Fatalf("write trailing payload: %v", err)
		}
	}
	elapsed := time.Since(start)
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	return elapsed
}

func TestTLSFragmentReassemblyRegression(t *testing.T) {
	const targetSNI = "blocked.example.com"
	hello := captureSampleClientHello(t, targetSNI)
	wantHandshake := hello[tlsRecordHeaderLen:]
	trailing := []byte("meshbox-post-hello-payload")

	// Use a short fallback delay on loopback so TCP segment fragmentation
	// separates writes deterministically without asserting on absolute timings
	// across old and fixed common/tlsfragment implementations.
	const fallbackDelay = 50 * time.Millisecond

	modes := []struct {
		name        string
		splitPacket bool
		splitRecord bool
		wantNaive   string
	}{
		{
			name:        "unsplit",
			splitPacket: false,
			splitRecord: false,
			wantNaive:   targetSNI,
		},
		{
			name:        "record_fragment",
			splitPacket: false,
			splitRecord: true,
			wantNaive:   "",
		},
		{
			name:        "fragment",
			splitPacket: true,
			splitRecord: false,
			wantNaive:   "",
		},
		{
			name:        "fragment_and_record_fragment",
			splitPacket: true,
			splitRecord: true,
			wantNaive:   "",
		},
	}

	filters := []struct {
		name  string
		sniff func(net.Conn) (string, []byte, error)
		naive bool
	}{
		{name: "naive_single_record", sniff: sniffNaiveSingleRecord, naive: true},
		{name: "reassembling_multi_record", sniff: sniffReassemblingMultiRecord, naive: false},
	}

	for _, mode := range modes {
		for _, filter := range filters {
			t.Run(mode.name+"/"+filter.name, func(t *testing.T) {
				peerAddr, peerCh := startPeerCaptureServer(t)
				filterAddr, sniffCh := startFilterRelay(t, peerAddr, filter.sniff)

				writeElapsed := sendClientHello(t, filterAddr, hello, trailing, mode.splitPacket, mode.splitRecord, fallbackDelay)

				var sr sniffResult
				select {
				case sr = <-sniffCh:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for filter result")
				}
				if sr.err != nil {
					t.Fatalf("filter error: %v", sr.err)
				}

				var pc peerCapture
				select {
				case pc = <-peerCh:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for peer capture")
				}
				if pc.err != nil {
					t.Fatalf("peer capture error: %v", pc.err)
				}

				if !bytes.Equal(pc.helloHandshake, wantHandshake) {
					t.Fatalf("peer reassembled ClientHello mismatch: got %d bytes, want %d bytes", len(pc.helloHandshake), len(wantHandshake))
				}
				if !bytes.Equal(pc.trailing, trailing) {
					t.Fatalf("peer trailing payload = %q, want %q", pc.trailing, trailing)
				}
				if mode.splitRecord && pc.recordCount < 2 {
					t.Fatalf("record_fragment produced %d TLS record(s), want >= 2", pc.recordCount)
				}

				wantSNI := targetSNI
				if filter.naive {
					wantSNI = mode.wantNaive
				}
				if sr.sni != wantSNI {
					t.Fatalf("observed SNI = %q, want %q (mode=%s filter=%s)", sr.sni, wantSNI, mode.name, filter.name)
				}
				t.Logf("mode=%s filter=%s observed_sni=%q records=%d write_delay=%v sniff_elapsed=%v",
					mode.name, filter.name, sr.sni, pc.recordCount, writeElapsed, sr.elapsed)
			})
		}
	}
}

func TestTLSFragmentRealTLSHandshakeIntact(t *testing.T) {
	const targetSNI = "blocked.example.com"
	certPEM, keyPEM := generateSelfSignedCertPEM(t, targetSNI)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}

	modes := []struct {
		name        string
		splitPacket bool
		splitRecord bool
		wantNaive   string
	}{
		{name: "unsplit", splitPacket: false, splitRecord: false, wantNaive: targetSNI},
		{name: "record_fragment", splitPacket: false, splitRecord: true, wantNaive: ""},
		{name: "fragment", splitPacket: true, splitRecord: false, wantNaive: ""},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS13,
			})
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
					go func(conn net.Conn) {
						defer wg.Done()
						defer func() { _ = conn.Close() }()
						_, _ = io.Copy(conn, conn)
					}(c)
				}
			}()
			t.Cleanup(func() {
				_ = ln.Close()
				wg.Wait()
			})

			// Bidirectional filter relay so TLS server handshake responses flow back.
			filterLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = filterLn.Close() })

			sniffCh := make(chan sniffResult, 1)
			go func() {
				clientConn, err := filterLn.Accept()
				if err != nil {
					return
				}
				defer func() { _ = clientConn.Close() }()
				start := time.Now()
				sni, prefix, err := sniffNaiveSingleRecord(clientConn)
				sniffCh <- sniffResult{sni: sni, elapsed: time.Since(start), err: err}
				if err != nil {
					return
				}
				upConn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = upConn.Close() }()
				if len(prefix) > 0 {
					if _, err := upConn.Write(prefix); err != nil {
						return
					}
				}
				var relay sync.WaitGroup
				relay.Add(2)
				go func() {
					defer relay.Done()
					_, _ = io.Copy(upConn, clientConn)
					if tc, ok := upConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer relay.Done()
					_, _ = io.Copy(clientConn, upConn)
					if tc, ok := clientConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				relay.Wait()
			}()

			rawConn, err := net.DialTimeout("tcp", filterLn.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatalf("dial filter: %v", err)
			}
			var transport net.Conn = rawConn
			if mode.splitPacket || mode.splitRecord {
				transport = tf.NewConn(rawConn, context.Background(), mode.splitPacket, mode.splitRecord, 50*time.Millisecond)
			}
			tlsClient := tls.Client(transport, &tls.Config{
				ServerName:         targetSNI,
				InsecureSkipVerify: true, //nolint:gosec // loopback test cert
				MinVersion:         tls.VersionTLS13,
			})
			defer func() { _ = tlsClient.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := tlsClient.HandshakeContext(ctx); err != nil {
				t.Fatalf("TLS handshake (%s): %v", mode.name, err)
			}
			if err := echoRoundTrip(tlsClient); err != nil {
				t.Fatalf("TLS echo (%s): %v", mode.name, err)
			}

			var sr sniffResult
			select {
			case sr = <-sniffCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for naive filter")
			}
			if sr.err != nil && !errors.Is(sr.err, io.EOF) {
				t.Fatalf("naive filter err: %v", sr.err)
			}
			if sr.sni != mode.wantNaive {
				t.Fatalf("naive SNI (%s) = %q, want %q", mode.name, sr.sni, mode.wantNaive)
			}
		})
	}
}
