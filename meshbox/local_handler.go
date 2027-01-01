package meshbox

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/route"
	N "github.com/sagernet/sing/common/network"
)

// LocalRouteMeta describes an in-tunnel connection or packet flow inspected by
// a LocalRouteHandler.
type LocalRouteMeta struct {
	Inbound           string
	InboundType       string
	Network           string
	User              string
	Source            netip.AddrPort
	Destination       netip.AddrPort
	OriginDestination netip.AddrPort
	Domain            string
}

// LocalConnHandler serves a matched TCP connection in-process. When it returns,
// meshbox closes conn and notifies the inbound close callback.
type LocalConnHandler func(ctx context.Context, conn net.Conn, meta LocalRouteMeta) error

// LocalPacketHandler serves a matched UDP packet connection in-process. When
// it returns, meshbox closes conn and notifies the inbound close callback.
type LocalPacketHandler func(ctx context.Context, conn N.PacketConn, meta LocalRouteMeta) error

// LocalRouteMatcher reports whether an inbound flow should be handled in-process.
type LocalRouteMatcher func(meta LocalRouteMeta) bool

// LocalRouteHandler registers an in-process handler for tunnel traffic matching
// Match without binding a host socket. Match is evaluated in registration order
// before sing-box route rules; the first matching handler serves the flow.
//
// Leave Conn nil to match only UDP, or Packet nil to match only TCP.
type LocalRouteHandler struct {
	Name   string
	Match  LocalRouteMatcher
	Conn   LocalConnHandler
	Packet LocalPacketHandler
}

type localHandlerRegistrar interface {
	RegisterLocalHandler(handler route.LocalHandler) func()
}

// RegisterLocalHandler installs h on the box router and returns an idempotent
// unregister function. Registered handlers survive live route-rule replacements
// and never bind a host socket. Safe to call concurrently with active traffic.
func (b *Box) RegisterLocalHandler(h LocalRouteHandler) (func(), error) {
	if b == nil || b.box == nil {
		return nil, errors.New("meshbox: box is nil")
	}
	if h.Match == nil {
		return nil, errors.New("meshbox: local route handler requires Match")
	}
	if h.Conn == nil && h.Packet == nil {
		return nil, errors.New("meshbox: local route handler requires Conn or Packet")
	}
	reg, ok := b.box.Router().(localHandlerRegistrar)
	if !ok {
		return nil, errors.New("meshbox: router does not support local handlers")
	}

	rh := route.LocalHandler{
		Name: h.Name,
		Match: func(md adapter.InboundContext) bool {
			return h.Match(localRouteMetaFromInbound(md))
		},
	}
	if h.Conn != nil {
		connHandler := h.Conn
		rh.Conn = func(ctx context.Context, conn net.Conn, md adapter.InboundContext, onClose N.CloseHandlerFunc) {
			meta := localRouteMetaFromInbound(md)
			go func() {
				err := connHandler(ctx, conn, meta)
				_ = conn.Close()
				if onClose != nil {
					onClose(err)
				}
			}()
		}
	}
	if h.Packet != nil {
		packetHandler := h.Packet
		rh.Packet = func(ctx context.Context, conn N.PacketConn, md adapter.InboundContext, onClose N.CloseHandlerFunc) {
			meta := localRouteMetaFromInbound(md)
			go func() {
				err := packetHandler(ctx, conn, meta)
				_ = conn.Close()
				if onClose != nil {
					onClose(err)
				}
			}()
		}
	}
	return reg.RegisterLocalHandler(rh), nil
}

// MatchDestination returns a LocalRouteMatcher that matches flows whose
// Destination (or OriginDestination, when an endpoint such as WireGuard/AWG
// rewrote a local overlay address to loopback) lies within prefix and has the
// given port. An invalid prefix matches any address; port 0 matches any port.
func MatchDestination(prefix netip.Prefix, port uint16) LocalRouteMatcher {
	if prefix.IsValid() {
		prefix = prefix.Masked()
	}
	matchAddrPort := func(ap netip.AddrPort) bool {
		if port != 0 && (!ap.IsValid() || ap.Port() != port) {
			return false
		}
		if prefix.IsValid() {
			if !ap.IsValid() {
				return false
			}
			addr := ap.Addr()
			if !prefix.Contains(addr) && !prefix.Contains(addr.Unmap()) {
				return false
			}
		}
		return true
	}
	return func(meta LocalRouteMeta) bool {
		if matchAddrPort(meta.Destination) {
			return true
		}
		return meta.OriginDestination.IsValid() && matchAddrPort(meta.OriginDestination)
	}
}

func localRouteMetaFromInbound(md adapter.InboundContext) LocalRouteMeta {
	meta := LocalRouteMeta{
		Inbound:     md.Inbound,
		InboundType: md.InboundType,
		Network:     md.Network,
		User:        md.User,
		Domain:      md.Domain,
	}
	if meta.Domain == "" {
		meta.Domain = md.Destination.Fqdn
	}
	if md.Source.Addr.IsValid() {
		meta.Source = md.Source.AddrPort()
	}
	if md.Destination.Addr.IsValid() {
		meta.Destination = md.Destination.AddrPort()
	}
	if md.OriginDestination.Addr.IsValid() {
		meta.OriginDestination = md.OriginDestination.AddrPort()
	}
	return meta
}
