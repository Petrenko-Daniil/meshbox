package meshbox_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
)

func buildClientHelloWithRawExtensions(rawExt []byte, declaredExtLen uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303)) // client_version TLS 1.2
	body.Write(bytes.Repeat([]byte{0x42}, 32))                // random
	body.WriteByte(0x00)                                      // session_id len
	_ = binary.Write(&body, binary.BigEndian, uint16(2))      // cipher_suites len
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301)) // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})                            // compression_methods: 1 byte null
	_ = binary.Write(&body, binary.BigEndian, declaredExtLen)
	body.Write(rawExt)

	var handshake bytes.Buffer
	handshake.WriteByte(0x01) // ClientHello
	hsLen := body.Len()
	handshake.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)}) //nolint:gosec // test fixture value
	handshake.Write(body.Bytes())

	var out bytes.Buffer
	out.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&out, binary.BigEndian, uint16(handshake.Len())) //nolint:gosec // test record length
	out.Write(handshake.Bytes())
	return out.Bytes()
}

func buildClientHelloWithSNIExtData(sniExtData []byte, withTrailingExt bool) []byte {
	var ext bytes.Buffer
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))          // server_name
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniExtData))) //nolint:gosec // test extension length
	ext.Write(sniExtData)
	if withTrailingExt {
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x002b)) // supported_versions
		_ = binary.Write(&ext, binary.BigEndian, uint16(3))
		ext.Write([]byte{0x02, 0x03, 0x04})
	}
	return buildClientHelloWithRawExtensions(ext.Bytes(), uint16(ext.Len())) //nolint:gosec // test extensions length
}

func TestIndexTLSServerNameBoundsAndTrailingBytes(t *testing.T) {
	t.Parallel()

	t.Run("sni_len_exceeds_extension_len", func(t *testing.T) {
		t.Parallel()
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(14))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(0xffff))
		sniExt.WriteString("example.com")

		payload := buildClientHelloWithSNIExtData(sniExt.Bytes(), true)
		if sn := tf.IndexTLSServerName(payload); sn != nil {
			t.Fatalf("expected nil when sniLen exceeds extension length, got %+v", sn)
		}
	})

	t.Run("sni_list_len_exceeds_extension_len", func(t *testing.T) {
		t.Parallel()
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(200))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(11))
		sniExt.WriteString("example.com")

		payload := buildClientHelloWithSNIExtData(sniExt.Bytes(), false)
		if sn := tf.IndexTLSServerName(payload); sn != nil {
			t.Fatalf("expected nil when server_name_list length exceeds extension length, got %+v", sn)
		}
	})

	t.Run("sni_list_len_smaller_than_extension_len", func(t *testing.T) {
		t.Parallel()
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(14))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(11))
		sniExt.WriteString("example.com")
		sniExt.WriteString("junk")

		payload := buildClientHelloWithSNIExtData(sniExt.Bytes(), false)
		if sn := tf.IndexTLSServerName(payload); sn != nil {
			t.Fatalf("expected nil when server_name_list length does not match extension length, got %+v", sn)
		}
	})

	t.Run("sni_list_len_too_short_for_entry_header", func(t *testing.T) {
		t.Parallel()
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(2))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(0))

		payload := buildClientHelloWithSNIExtData(sniExt.Bytes(), false)
		if sn := tf.IndexTLSServerName(payload); sn != nil {
			t.Fatalf("expected nil when server_name_list length < 3, got %+v", sn)
		}
	})

	t.Run("extensions_len_mismatch_with_handshake", func(t *testing.T) {
		t.Parallel()
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(14))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(11))
		sniExt.WriteString("example.com")

		var ext bytes.Buffer
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&ext, binary.BigEndian, uint16(sniExt.Len())) //nolint:gosec // test extension length
		ext.Write(sniExt.Bytes())

		payload := buildClientHelloWithRawExtensions(ext.Bytes(), uint16(ext.Len()-4)) //nolint:gosec // intentional mismatch
		if sn := tf.IndexTLSServerName(payload); sn != nil {
			t.Fatalf("expected nil when extensions length does not match handshake length, got %+v", sn)
		}
	})

	t.Run("trailing_entry_after_first_hostname", func(t *testing.T) {
		t.Parallel()
		const firstHost = "example.com"
		const secondHost = "evil.invalid"
		var list bytes.Buffer
		list.WriteByte(0x00)
		_ = binary.Write(&list, binary.BigEndian, uint16(len(firstHost)))
		list.WriteString(firstHost)
		list.WriteByte(0x00)
		_ = binary.Write(&list, binary.BigEndian, uint16(len(secondHost)))
		list.WriteString(secondHost)

		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(list.Len())) //nolint:gosec // test list length
		sniExt.Write(list.Bytes())

		payload := buildClientHelloWithSNIExtData(sniExt.Bytes(), true)
		sn := tf.IndexTLSServerName(payload)
		if sn == nil {
			t.Fatalf("expected non-nil MyServerName for multi-entry server_name_list")
		}
		if sn.ServerName != firstHost {
			t.Fatalf("ServerName = %q, want %q", sn.ServerName, firstHost)
		}
		if sn.Length != len(firstHost) {
			t.Fatalf("Length = %d, want %d", sn.Length, len(firstHost))
		}
		if sn.Index < 0 || sn.Index+sn.Length > len(payload) {
			t.Fatalf("SNI bounds [%d:%d] out of range (len=%d)", sn.Index, sn.Index+sn.Length, len(payload))
		}
		if got := string(payload[sn.Index : sn.Index+sn.Length]); got != firstHost {
			t.Fatalf("payload[Index:Index+Length] = %q, want %q", got, firstHost)
		}
	})
}

func FuzzIndexTLSServerName(f *testing.F) {
	f.Add(buildTestClientHello("example.com", false, false, false))
	f.Add(buildTestClientHello("www.example.co.uk", true, false, true))
	f.Add(buildTestClientHello("", true, false, false))

	var oversizedSNI bytes.Buffer
	_ = binary.Write(&oversizedSNI, binary.BigEndian, uint16(14))
	oversizedSNI.WriteByte(0x00)
	_ = binary.Write(&oversizedSNI, binary.BigEndian, uint16(0xffff))
	oversizedSNI.WriteString("example.com")
	f.Add(buildClientHelloWithSNIExtData(oversizedSNI.Bytes(), true))

	var multiEntry bytes.Buffer
	_ = binary.Write(&multiEntry, binary.BigEndian, uint16(14+15))
	multiEntry.WriteByte(0x00)
	_ = binary.Write(&multiEntry, binary.BigEndian, uint16(11))
	multiEntry.WriteString("example.com")
	multiEntry.WriteByte(0x00)
	_ = binary.Write(&multiEntry, binary.BigEndian, uint16(12))
	multiEntry.WriteString("evil.invalid")
	f.Add(buildClientHelloWithSNIExtData(multiEntry.Bytes(), false))

	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		sn := tf.IndexTLSServerName(data)
		if sn == nil {
			return
		}
		if sn.Index < 0 || sn.Length < 0 || sn.Index+sn.Length > len(data) {
			t.Fatalf("SNI bounds out of range: index=%d length=%d len(data)=%d", sn.Index, sn.Length, len(data))
		}
		if len(sn.ServerName) != sn.Length {
			t.Fatalf("len(ServerName)=%d != Length=%d", len(sn.ServerName), sn.Length)
		}
		if got := string(data[sn.Index : sn.Index+sn.Length]); sn.ServerName != got {
			t.Fatalf("ServerName=%q != data[%d:%d]=%q", sn.ServerName, sn.Index, sn.Index+sn.Length, got)
		}
		if sn.ExtensionsListLengthIndex < 0 || sn.ExtensionsListLengthIndex+2 > len(data) {
			t.Fatalf("ExtensionsListLengthIndex=%d out of range for len(data)=%d", sn.ExtensionsListLengthIndex, len(data))
		}
	})
}
