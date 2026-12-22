package meshbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

func TestBoxLifecycleAndParseOutbound(t *testing.T) {
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(Options{RawConfig: raw})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	out, err := ParseOutbound(b.Context(), json.RawMessage(`{"type":"direct","tag":"d"}`))
	if err != nil {
		t.Fatalf("ParseOutbound: %v", err)
	}
	if out.Type != "direct" || out.Tag != "d" {
		t.Fatalf("ParseOutbound = %+v", out)
	}

	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error for empty config")
	}
	if b.Context() == context.Background() {
		t.Fatal("expected non-background context")
	}
	_ = CompiledFeatures()
}

func TestNewRawConfigContract(t *testing.T) {
	t.Run("valid minimal JSON config", func(t *testing.T) {
		raw := []byte(`{"log":{"level":"error"},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`)
		b, err := New(Options{RawConfig: raw})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if b.Context() == context.Background() {
			t.Fatal("expected non-background context")
		}
		if err := b.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := b.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})

	cases := []struct {
		name       string
		raw        []byte
		wantPrefix string
	}{
		{
			name:       "nil config",
			raw:        nil,
			wantPrefix: "meshbox: empty config",
		},
		{
			name:       "empty config",
			raw:        []byte{},
			wantPrefix: "meshbox: empty config",
		},
		{
			name:       "malformed JSON",
			raw:        []byte(`{not json`),
			wantPrefix: "meshbox: parse config: ",
		},
		{
			name:       "non-object JSON",
			raw:        []byte(`[]`),
			wantPrefix: "meshbox: parse config: ",
		},
		{
			name:       "raw CBOR bytes rejected",
			raw:        []byte{0xa1, 0x61, 0x61, 0x01},
			wantPrefix: "meshbox: parse config: ",
		},
		{
			name:       "unknown top-level field",
			raw:        []byte(`{"unknown_field":true}`),
			wantPrefix: "meshbox: parse config: ",
		},
		{
			name:       "unknown outbound type",
			raw:        []byte(`{"outbounds":[{"type":"no-such-outbound","tag":"x"}]}`),
			wantPrefix: "meshbox: parse config: ",
		},
		{
			name:       "missing route final outbound",
			raw:        []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"missing"}}`),
			wantPrefix: "meshbox: box.New: ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b1, err1 := New(Options{RawConfig: tc.raw})
			if err1 == nil {
				_ = b1.Close()
				t.Fatalf("expected error with prefix %q, got nil", tc.wantPrefix)
			}
			if !strings.HasPrefix(err1.Error(), tc.wantPrefix) {
				t.Fatalf("error = %q, want prefix %q", err1.Error(), tc.wantPrefix)
			}
			b2, err2 := New(Options{RawConfig: tc.raw})
			if err2 == nil {
				_ = b2.Close()
				t.Fatalf("second call succeeded unexpectedly")
			}
			if err1.Error() != err2.Error() {
				t.Fatalf("non-deterministic parse error:\n  first:  %q\n  second: %q", err1.Error(), err2.Error())
			}
		})
	}
}

func TestParseOutboundContract(t *testing.T) {
	b, err := New(Options{RawConfig: []byte(`{"log":{"level":"error"},"outbounds":[{"type":"direct","tag":"direct"}]}`)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	out, err := ParseOutbound(b.Context(), json.RawMessage(`{"type":"direct","tag":"d"}`))
	if err != nil {
		t.Fatalf("ParseOutbound valid: %v", err)
	}
	if out.Type != "direct" || out.Tag != "d" {
		t.Fatalf("ParseOutbound = %+v, want type=direct tag=d", out)
	}

	for _, tc := range []struct {
		name string
		raw  json.RawMessage
	}{
		{name: "empty", raw: nil},
		{name: "malformed JSON", raw: json.RawMessage(`{bad`)},
		{name: "unknown type", raw: json.RawMessage(`{"type":"no-such-outbound","tag":"x"}`)},
		{name: "CBOR bytes", raw: json.RawMessage{0xa1, 0x61, 0x61, 0x01}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err1 := ParseOutbound(b.Context(), tc.raw)
			if err1 == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			_, err2 := ParseOutbound(b.Context(), tc.raw)
			if err2 == nil {
				t.Fatalf("second call succeeded unexpectedly for %s", tc.name)
			}
			if err1.Error() != err2.Error() {
				t.Fatalf("non-deterministic error:\n  first:  %q\n  second: %q", err1.Error(), err2.Error())
			}
		})
	}
}

func TestNewServerRawConfigContract(t *testing.T) {
	srv, err := NewServer(ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatalf("NewServer default config: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	const wantPrefix = "meshbox: parse config: "
	bad := json.RawMessage(`{not json`)
	_, err = NewServer(ServerConfig{RawConfig: bad})
	if err == nil || !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Fatalf("NewServer invalid RawConfig err = %v, want prefix %q", err, wantPrefix)
	}
}

type fakePlatformInterface struct {
	adapter.PlatformInterface
	initCalled bool
}

func (f *fakePlatformInterface) Initialize(adapter.NetworkManager) error {
	f.initCalled = true
	return nil
}
func (*fakePlatformInterface) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (*fakePlatformInterface) AutoDetectInterfaceControl(int) error        { return nil }
func (*fakePlatformInterface) UsePlatformInterface() bool                  { return false }
func (*fakePlatformInterface) UsePlatformDefaultInterfaceMonitor() bool    { return true }
func (*fakePlatformInterface) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return &noopInterfaceMonitor{}
}
func (*fakePlatformInterface) UsePlatformNetworkInterfaces() bool { return false }
func (*fakePlatformInterface) UnderNetworkExtension() bool        { return false }
func (*fakePlatformInterface) UnderAppStore() bool                { return false }
func (*fakePlatformInterface) UsePlatformWIFIMonitor() bool       { return false }

type noopInterfaceMonitor struct{}

func (*noopInterfaceMonitor) Start() error                         { return nil }
func (*noopInterfaceMonitor) Close() error                         { return nil }
func (*noopInterfaceMonitor) DefaultInterface() *control.Interface { return nil }
func (*noopInterfaceMonitor) OverrideAndroidVPN() bool             { return false }
func (*noopInterfaceMonitor) AndroidVPNEnabled() bool              { return false }
func (*noopInterfaceMonitor) RegisterCallback(tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}
func (*noopInterfaceMonitor) UnregisterCallback(*list.Element[tun.DefaultInterfaceUpdateCallback]) {}
func (*noopInterfaceMonitor) RegisterMyInterface(string)                                           {}
func (*noopInterfaceMonitor) MyInterfaces() []string                                               { return nil }

func TestNewPlatformInterface(t *testing.T) {
	pi := &fakePlatformInterface{}
	raw := []byte(`{"log":{"level":"error"},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","auto_detect_interface":true}}`)
	b, err := New(Options{RawConfig: raw, PlatformInterface: pi})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if service.FromContext[adapter.PlatformInterface](b.Context()) != pi {
		t.Fatal("PlatformInterface was not registered in box context")
	}
	if !pi.initCalled {
		t.Fatal("PlatformInterface.Initialize was not called")
	}
	if err := b.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
}
