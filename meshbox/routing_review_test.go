package meshbox

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

type blockingTestOutbound struct {
	adapter.Outbound
	tag      string
	onStart  func()
	release  <-chan struct{}
	closedCh chan<- struct{}
}

func (o *blockingTestOutbound) Type() string           { return "blocking-test" }
func (o *blockingTestOutbound) Tag() string            { return o.tag }
func (o *blockingTestOutbound) Network() []string      { return []string{"tcp", "udp"} }
func (o *blockingTestOutbound) Dependencies() []string { return nil }

func (o *blockingTestOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if scope != nil {
		scope.Add(o.Close)
	}
	if stage == adapter.StartStateStart {
		if o.onStart != nil {
			o.onStart()
		}
		if o.release != nil {
			<-o.release
		}
	}
	return nil
}

func (o *blockingTestOutbound) Close() error {
	if o.closedCh != nil {
		close(o.closedCh)
	}
	return nil
}

func TestApplyRoutingDoesNotHoldServerLockDuringStartOutbound(t *testing.T) {
	srv, err := NewServer(ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	reg, ok := service.FromContext[adapter.OutboundRegistry](srv.box.Context()).(*outbound.Registry)
	if !ok {
		t.Fatal("outbound registry missing from box context")
	}
	started := make(chan struct{})
	release := make(chan struct{})
	outbound.Register[struct{}](reg, "blocking-test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Outbound, error) {
		return &blockingTestOutbound{
			tag:     tag,
			onStart: func() { close(started) },
			release: release,
		}, nil
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ApplyRouting(RoutingUpdate{
			Outbounds: []json.RawMessage{json.RawMessage(`{"type":"blocking-test","tag":"slow"}`)},
		})
	}()

	select {
	case <-started:
	case err := <-errCh:
		close(release)
		t.Fatalf("ApplyRouting returned early: %v", err)
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for StartOutbound to begin")
	}

	// While StartOutbound is blocked, session auth checks and lock-protected
	// server reads must not stall waiting on s.mu.
	authDone := make(chan struct{})
	go func() {
		_ = srv.isUserAllowed("in", "alice")
		_ = srv.Inbounds()
		close(authDone)
	}()

	select {
	case <-authDone:
	case <-time.After(500 * time.Millisecond):
		close(release)
		if err := <-errCh; err != nil {
			t.Errorf("ApplyRouting after timeout: %v", err)
		}
		t.Fatal("ApplyRouting held s.mu during StartOutbound, stalling session checks")
	}

	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("ApplyRouting: %v", err)
	}
}

func TestCheckRemovedOutboundsRequiresRules(t *testing.T) {
	removed := map[string]struct{}{"old": {}}
	if err := checkRemovedOutboundsReferenced(struct{}{}, nil, removed); err == nil {
		t.Fatal("checkRemovedOutboundsReferenced succeeded when router does not expose Rules()")
	}
	if err := checkRemovedOutboundsReferenced(nil, nil, removed); err == nil {
		t.Fatal("checkRemovedOutboundsReferenced succeeded when router is nil")
	}
}
