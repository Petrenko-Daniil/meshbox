// Package meshbox wraps the vendored sing-box-lx engine for in-process use
// by MeshVPN client and server assemblers. It has no dependency on core/*.
package meshbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// Options configures a meshbox Box instance.
type Options struct {
	// RawConfig is a JSON-encoded sing-box configuration.
	RawConfig []byte
	// RegisterOutbounds, if non-nil, is called before parsing RawConfig so
	// callers (such as client/engine) can register custom outbound types.
	RegisterOutbounds func(*outbound.Registry)
	// PlatformInterface, if non-nil, is registered in the box context
	// before box.New so the platform (for example Android VpnService) can
	// supply an external TUN file descriptor and protect outbound sockets.
	PlatformInterface adapter.PlatformInterface
}

// Box wraps an embedded sing-box-lx instance and its lifecycle context.
type Box struct {
	ctx    context.Context
	cancel context.CancelFunc
	box    *box.Box
}

// New constructs a Box from JSON options without starting listeners.
func New(opts Options) (*Box, error) {
	if len(opts.RawConfig) == 0 {
		return nil, errors.New("meshbox: empty config")
	}
	outbounds := include.OutboundRegistry()
	if opts.RegisterOutbounds != nil {
		opts.RegisterOutbounds(outbounds)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if opts.PlatformInterface != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, opts.PlatformInterface)
	}
	ctx = box.Context(ctx,
		include.InboundRegistry(),
		outbounds,
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
	parsed, err := sjson.UnmarshalExtendedContext[option.Options](ctx, opts.RawConfig)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("meshbox: parse config: %w", err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: parsed})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("meshbox: box.New: %w", err)
	}
	return &Box{ctx: ctx, cancel: cancel, box: b}, nil
}

// Start starts the underlying box instance.
func (b *Box) Start() error {
	if err := b.box.Start(); err != nil {
		return fmt.Errorf("meshbox: box.Start: %w", err)
	}
	return nil
}

// Close closes the underlying box instance and cancels its context.
func (b *Box) Close() error {
	err := b.box.Close()
	b.cancel()
	return err
}

// Context returns the box context holding its registries.
func (b *Box) Context() context.Context { return b.ctx }

// Router returns the underlying router.
func (b *Box) Router() adapter.Router { return b.box.Router() }

// Inbound returns the underlying inbound manager.
func (b *Box) Inbound() adapter.InboundManager { return b.box.Inbound() }

// Outbound returns the underlying outbound manager.
func (b *Box) Outbound() adapter.OutboundManager { return b.box.Outbound() }

// Endpoint returns the underlying endpoint manager.
func (b *Box) Endpoint() adapter.EndpointManager { return b.box.Endpoint() }

// ParseOutbound decodes one outbound option object using the registries in ctx.
func ParseOutbound(ctx context.Context, raw json.RawMessage) (option.Outbound, error) {
	return sjson.UnmarshalExtendedContext[option.Outbound](ctx, raw)
}
