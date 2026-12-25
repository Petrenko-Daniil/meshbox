package meshbox_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
)

type tlsRecord struct {
	contentType uint8
	version     uint16
	payload     []byte
}

func buildTestClientHello(sni string, sniLastExt, withDummyCCS, withTrailing bool) []byte {
	var ext bytes.Buffer

	// SNI extension (type 0x0000).
	sniBytes := []byte(sni)
	var sniExt bytes.Buffer
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(3+len(sniBytes))) //nolint:gosec // test SNI length
	sniExt.WriteByte(0x00)                                               // host_name
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))   //nolint:gosec // test SNI length
	sniExt.Write(sniBytes)

	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(sniExt.Len())) //nolint:gosec // test extension length
	ext.Write(sniExt.Bytes())

	if !sniLastExt {
		// supported_versions (0x002b): TLS 1.3 (0x0304).
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x002b))
		_ = binary.Write(&ext, binary.BigEndian, uint16(3))
		ext.Write([]byte{0x02, 0x03, 0x04})
	}

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303)) // client_version TLS 1.2
	random := bytes.Repeat([]byte{0x42}, 32)
	body.Write(random)
	body.WriteByte(0x00)                                         // session_id len
	_ = binary.Write(&body, binary.BigEndian, uint16(2))         // cipher_suites len
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))    // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})                               // compression_methods: 1 byte null
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len())) //nolint:gosec // test extensions length
	body.Write(ext.Bytes())

	var handshake bytes.Buffer
	handshake.WriteByte(0x01) // ClientHello
	hsLen := body.Len()
	handshake.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)}) //nolint:gosec // test fixture value
	handshake.Write(body.Bytes())

	var out bytes.Buffer
	if withDummyCCS {
		out.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
	}
	out.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&out, binary.BigEndian, uint16(handshake.Len())) //nolint:gosec // test record length
	out.Write(handshake.Bytes())
	if withTrailing {
		out.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef})
	}
	return out.Bytes()
}

func parseTLSRecords(t *testing.T, stream []byte) []tlsRecord {
	t.Helper()
	var records []tlsRecord
	for len(stream) > 0 {
		if len(stream) < 5 {
			t.Fatalf("truncated TLS record header: %d byte(s) left", len(stream))
		}
		length := int(binary.BigEndian.Uint16(stream[3:5]))
		if len(stream) < 5+length {
			t.Fatalf("truncated TLS record body: want %d bytes, have %d", length, len(stream)-5)
		}
		rec := tlsRecord{
			contentType: stream[0],
			version:     binary.BigEndian.Uint16(stream[1:3]),
			payload:     append([]byte(nil), stream[5:5+length]...),
		}
		if rec.contentType == 22 && len(rec.payload) == 0 {
			t.Fatalf("empty TLS handshake record is invalid")
		}
		records = append(records, rec)
		stream = stream[5+length:]
	}
	return records
}

type writeRecorderConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *writeRecorderConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *writeRecorderConn) recordedWrites() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.writes))
	copy(out, c.writes)
	return out
}

func runFragmentOverPipe(t *testing.T, payload []byte, splitPacket, splitRecord bool) (writes [][]byte, wire []byte, err error) {
	return runFragmentSequenceOverPipe(t, [][]byte{payload}, splitPacket, splitRecord)
}

func runFragmentSequenceOverPipe(t *testing.T, payloads [][]byte, splitPacket, splitRecord bool) (writes [][]byte, wire []byte, err error) {
	t.Helper()
	clientPipe, serverPipe := net.Pipe()
	recorder := &writeRecorderConn{Conn: clientPipe}

	type readResult struct {
		data []byte
		err  error
	}
	readDone := make(chan readResult, 1)
	go func() {
		data, rErr := io.ReadAll(serverPipe)
		readDone <- readResult{data: data, err: rErr}
	}()

	var panicVal any
	func() {
		defer func() {
			panicVal = recover()
		}()
		conn := tf.NewConn(recorder, context.Background(), splitPacket, splitRecord, time.Nanosecond)
		for _, payload := range payloads {
			_, err = conn.Write(payload)
			if err != nil {
				break
			}
		}
		_ = conn.Close()
	}()
	if panicVal != nil {
		_ = serverPipe.Close()
		<-readDone
		t.Fatalf("tf.Conn.Write panicked: %v", panicVal)
	}

	res := <-readDone
	_ = serverPipe.Close()
	if res.err != nil {
		t.Fatalf("serverPipe ReadAll: %v", res.err)
	}
	return recorder.recordedWrites(), res.data, err
}

func extractCutsAndVerifyStream(t *testing.T, original, wire []byte, writes [][]byte, prefixLen int, splitPacket, splitRecord bool) []int {
	t.Helper()
	if len(writes) == 0 {
		t.Fatalf("no writes recorded")
	}
	for i, w := range writes {
		if len(w) == 0 {
			t.Fatalf("write #%d is empty", i)
		}
	}

	hello := original[prefixLen:]
	origRecordLen := 5 + int(binary.BigEndian.Uint16(hello[3:5]))
	origHandshake := hello[5:origRecordLen]
	origTrailing := hello[origRecordLen:]

	if !splitRecord {
		if !bytes.Equal(wire, original) {
			t.Fatalf("reassembled wire mismatch: got %d bytes, want %d", len(wire), len(original))
		}
		var cuts []int
		pos := 0
		for i := 0; i < len(writes)-1; i++ {
			pos += len(writes[i])
			cuts = append(cuts, pos)
		}
		return cuts
	}

	if splitPacket {
		for i, w := range writes {
			_ = parseTLSRecords(t, w)
			if len(w) == 0 {
				t.Fatalf("packet #%d empty", i)
			}
		}
	}

	recs := parseTLSRecords(t, wire)
	idx := 0
	if prefixLen > 0 {
		if len(recs) == 0 || recs[0].contentType != 20 || !bytes.Equal(recs[0].payload, []byte{0x01}) {
			t.Fatalf("expected leading dummy ChangeCipherSpec record")
		}
		idx++
	}

	var hsPayloads [][]byte
	var reassembledHS bytes.Buffer
	for idx < len(recs) && reassembledHS.Len() < len(origHandshake) {
		if recs[idx].contentType != 22 {
			t.Fatalf("unexpected content type %d in ClientHello records", recs[idx].contentType)
		}
		if len(recs[idx].payload) == 0 {
			t.Fatalf("empty ClientHello handshake fragment")
		}
		hsPayloads = append(hsPayloads, recs[idx].payload)
		reassembledHS.Write(recs[idx].payload)
		idx++
	}
	if !bytes.Equal(reassembledHS.Bytes(), origHandshake) {
		t.Fatalf("reassembled ClientHello handshake mismatch: got %d bytes, want %d", reassembledHS.Len(), len(origHandshake))
	}

	var remaining bytes.Buffer
	for ; idx < len(recs); idx++ {
		remaining.WriteByte(recs[idx].contentType)
		_ = binary.Write(&remaining, binary.BigEndian, recs[idx].version)
		_ = binary.Write(&remaining, binary.BigEndian, uint16(len(recs[idx].payload))) //nolint:gosec // parsed uint16 length
		remaining.Write(recs[idx].payload)
	}
	if !bytes.Equal(remaining.Bytes(), origTrailing) {
		t.Fatalf("trailing records mismatch: got %x, want %x", remaining.Bytes(), origTrailing)
	}

	var cuts []int
	pos := prefixLen + 5
	for i := 0; i < len(hsPayloads)-1; i++ {
		pos += len(hsPayloads[i])
		cuts = append(cuts, pos)
	}
	return cuts
}

type labelSpan struct {
	name  string
	start int
	end   int
}

func assertCutStrictlyInside(t *testing.T, cuts []int, baseOffset int, span labelSpan, sni string, iter int) {
	t.Helper()
	absStart := baseOffset + span.start
	absEnd := baseOffset + span.end
	for _, c := range cuts {
		if c > absStart && c < absEnd {
			return
		}
	}
	t.Fatalf("iter %d SNI %q: span %q [%d,%d) was NOT split strictly inside (cuts=%v, base=%d)",
		iter, sni, span.name, absStart, absEnd, cuts, baseOffset)
}

func sniSlicesAcrossFragments(sniStart, sniLen int, cuts []int, payload []byte) []string {
	sniEnd := sniStart + sniLen
	boundaries := append([]int{0}, cuts...)
	boundaries = append(boundaries, len(payload))
	var out []string
	for i := 0; i < len(boundaries)-1; i++ {
		lo := max(boundaries[i], sniStart)
		hi := min(boundaries[i+1], sniEnd)
		if lo < hi {
			out = append(out, string(payload[lo:hi]))
		}
	}
	return out
}

func TestTLSFragmentSplitInsideLabelAndPublicSuffix(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name           string
		sni            string
		requiredSpans  []labelSpan
		forbiddenWhole []string
		sniLastExt     bool
		withDummyCCS   bool
		withTrailing   bool
	}

	cases := []testCase{
		{
			name:           "example.com",
			sni:            "example.com",
			requiredSpans:  []labelSpan{{name: "example", start: 0, end: 7}},
			forbiddenWhole: []string{"example", "example.com"},
		},
		{
			name: "www.youtube.com",
			sni:  "www.youtube.com",
			requiredSpans: []labelSpan{
				{name: "www", start: 0, end: 3},
				{name: "youtube", start: 4, end: 11},
			},
			forbiddenWhole: []string{"www", "youtube", "youtube.com", "www.youtube.com"},
		},
		{
			name: "www.example.co.uk",
			sni:  "www.example.co.uk",
			requiredSpans: []labelSpan{
				{name: "www", start: 0, end: 3},
				{name: "example", start: 4, end: 11},
			},
			forbiddenWhole: []string{"www", "example", "example.co.uk", "www.example.co.uk"},
		},
		{
			name:           "a.b.example.test",
			sni:            "a.b.example.test",
			requiredSpans:  []labelSpan{{name: "example", start: 4, end: 11}},
			forbiddenWhole: []string{"example", "example.test", "a.b.example.test"},
		},
		{
			name:           "x.com",
			sni:            "x.com",
			requiredSpans:  []labelSpan{{name: "x.com", start: 0, end: 5}},
			forbiddenWhole: []string{"x.com"},
		},
		{
			name: "www.x.com",
			sni:  "www.x.com",
			requiredSpans: []labelSpan{
				{name: "www", start: 0, end: 3},
				{name: "x.com", start: 4, end: 9},
			},
			forbiddenWhole: []string{"www", "x.com", "www.x.com"},
		},
		{
			name:           "example.com_last_ext_trailing",
			sni:            "example.com",
			requiredSpans:  []labelSpan{{name: "example", start: 0, end: 7}},
			forbiddenWhole: []string{"example", "example.com"},
			sniLastExt:     true,
			withTrailing:   true,
		},
	}

	modes := []struct {
		name        string
		splitPacket bool
		splitRecord bool
	}{
		{name: "record_only", splitPacket: false, splitRecord: true},
		{name: "packet_only", splitPacket: true, splitRecord: false},
		{name: "packet_and_record", splitPacket: true, splitRecord: true},
	}

	const iterations = 400
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					payload := buildTestClientHello(tc.sni, tc.sniLastExt, tc.withDummyCCS, tc.withTrailing)
					prefixLen := 0
					if tc.withDummyCCS {
						prefixLen = 6
					}
					sn := tf.IndexTLSServerName(payload[prefixLen:])
					if sn == nil || sn.ServerName != tc.sni {
						t.Fatalf("IndexTLSServerName returned %+v, want %q", sn, tc.sni)
					}

					for iter := 0; iter < iterations; iter++ {
						writes, wire, err := runFragmentOverPipe(t, payload, mode.splitPacket, mode.splitRecord)
						if err != nil {
							t.Fatalf("iter %d Write error: %v", iter, err)
						}
						cuts := extractCutsAndVerifyStream(t, payload, wire, writes, prefixLen, mode.splitPacket, mode.splitRecord)
						if len(cuts) == 0 {
							t.Fatalf("iter %d SNI %q: expected >= 1 split cut", iter, tc.sni)
						}
						sniBase := prefixLen + sn.Index
						for _, span := range tc.requiredSpans {
							assertCutStrictlyInside(t, cuts, sniBase, span, tc.sni, iter)
						}
						frags := sniSlicesAcrossFragments(sniBase, len(tc.sni), cuts, payload)
						for _, f := range frags {
							for _, bad := range tc.forbiddenWhole {
								if strings.Contains(f, bad) {
									t.Fatalf("iter %d SNI %q: fragment %q contains intact %q (all=%v)",
										iter, tc.sni, f, bad, frags)
								}
							}
						}
					}
				})
			}
		})
	}
}

func TestTLSFragmentSecondClientHelloWithDummyCCS(t *testing.T) {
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

	const sni = "www.youtube.com"
	firstHello := buildTestClientHello(sni, false, false, false)
	secondHello := buildTestClientHello(sni, true, true, true)
	const prefixLen = 6
	sn := tf.IndexTLSServerName(secondHello[prefixLen:])
	if sn == nil || sn.ServerName != sni {
		t.Fatalf("IndexTLSServerName returned %+v, want %q", sn, sni)
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			for iter := 0; iter < 150; iter++ {
				clientPipe, serverPipe := net.Pipe()
				recorder := &writeRecorderConn{Conn: clientPipe}
				type readRes struct {
					data []byte
					err  error
				}
				readDone := make(chan readRes, 1)
				go func() {
					data, rErr := io.ReadAll(serverPipe)
					readDone <- readRes{data: data, err: rErr}
				}()

				conn := tf.NewConn(recorder, context.Background(), mode.splitPacket, mode.splitRecord, time.Nanosecond)
				if _, err := conn.Write(firstHello); err != nil {
					_ = serverPipe.Close()
					<-readDone
					t.Fatalf("iter %d first Write: %v", iter, err)
				}
				var firstLen int
				for _, w := range recorder.recordedWrites() {
					firstLen += len(w)
				}
				recorder.mu.Lock()
				recorder.writes = nil
				recorder.mu.Unlock()

				if _, err := conn.Write(secondHello); err != nil {
					_ = serverPipe.Close()
					<-readDone
					t.Fatalf("iter %d second Write: %v", iter, err)
				}
				secondWrites := recorder.recordedWrites()
				_ = conn.Close()
				res := <-readDone
				_ = serverPipe.Close()
				if res.err != nil {
					t.Fatalf("iter %d reader: %v", iter, res.err)
				}
				secondWire := res.data[firstLen:]

				cuts := extractCutsAndVerifyStream(t, secondHello, secondWire, secondWrites, prefixLen, mode.splitPacket, mode.splitRecord)
				sniBase := prefixLen + sn.Index
				assertCutStrictlyInside(t, cuts, sniBase, labelSpan{name: "www", start: 0, end: 3}, sni, iter)
				assertCutStrictlyInside(t, cuts, sniBase, labelSpan{name: "youtube", start: 4, end: 11}, sni, iter)
			}
		})
	}
}

func TestTLSFragmentEdgeCasesNoPanicNoEmptyRecord(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		sni            string
		expectSplitSNI bool
		requiredSpans  []labelSpan
	}{
		{
			name:           "ipv4",
			sni:            "192.0.2.1",
			expectSplitSNI: true,
		},
		{
			name:           "ipv4_single_char_octets",
			sni:            "1.1.1.1",
			expectSplitSNI: true,
		},
		{
			name:           "ipv6",
			sni:            "2001:db8::1",
			expectSplitSNI: true,
		},
		{
			name:           "dotless_name",
			sni:            "localhost",
			expectSplitSNI: true,
			requiredSpans:  []labelSpan{{name: "localhost", start: 0, end: 9}},
		},
		{
			name:           "single_char_name",
			sni:            "a",
			expectSplitSNI: false,
		},
		{
			name:           "trailing_dot",
			sni:            "example.com.",
			expectSplitSNI: true,
			requiredSpans:  []labelSpan{{name: "example", start: 0, end: 7}},
		},
		{
			name:           "bare_public_suffix",
			sni:            "co.uk",
			expectSplitSNI: true,
		},
		{
			name:           "empty_sni",
			sni:            "",
			expectSplitSNI: false,
		},
		{
			name:           "ellipsis_prefix",
			sni:            "...example.com",
			expectSplitSNI: true,
			requiredSpans:  []labelSpan{{name: "example", start: 3, end: 10}},
		},
		{
			name:           "ellipsis_label_prefix",
			sni:            "....example.com",
			expectSplitSNI: true,
			requiredSpans:  []labelSpan{{name: "example", start: 4, end: 11}},
		},
		{
			name:           "mixed_case_public_suffix",
			sni:            "WWW.Example.CO.UK",
			expectSplitSNI: true,
			requiredSpans: []labelSpan{
				{name: "WWW", start: 0, end: 3},
				{name: "Example", start: 4, end: 11},
			},
		},
	}

	modes := []struct {
		name        string
		splitPacket bool
		splitRecord bool
	}{
		{name: "record_only", splitPacket: false, splitRecord: true},
		{name: "packet_only", splitPacket: true, splitRecord: false},
		{name: "packet_and_record", splitPacket: true, splitRecord: true},
	}

	const iterations = 150
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					payload := buildTestClientHello(tc.sni, true, false, false)
					sn := tf.IndexTLSServerName(payload)
					if sn == nil || sn.ServerName != tc.sni {
						t.Fatalf("IndexTLSServerName returned %+v, want %q", sn, tc.sni)
					}

					for iter := 0; iter < iterations; iter++ {
						writes, wire, err := runFragmentOverPipe(t, payload, mode.splitPacket, mode.splitRecord)
						if err != nil {
							t.Fatalf("iter %d Write error: %v", iter, err)
						}
						cuts := extractCutsAndVerifyStream(t, payload, wire, writes, 0, mode.splitPacket, mode.splitRecord)
						if tc.expectSplitSNI {
							assertCutStrictlyInside(t, cuts, sn.Index, labelSpan{name: tc.sni, start: 0, end: len(tc.sni)}, tc.sni, iter)
							for _, span := range tc.requiredSpans {
								assertCutStrictlyInside(t, cuts, sn.Index, span, tc.sni, iter)
							}
						}
					}
				})
			}
		})
	}
}
