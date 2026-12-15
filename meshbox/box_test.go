package meshbox

import (
	"context"
	"encoding/json"
	"testing"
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
