package dispatcher

import (
	"context"
	"maps"
	"slices"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol/bittorrent"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

type protocolBlocker interface {
	IsProtocolBlocked(routing.Context) bool
}

type udpFilter struct {
	router protocolBlocker
	route  routing_session.Context
}

func (d *DefaultDispatcher) filterUDP(ctx context.Context, link *transport.Link, ob *session.Outbound) {
	router, ok := d.router.(protocolBlocker)
	if !ok {
		return
	}
	reader, ok := link.Reader.(*cachedReader)
	content := session.ContentFromContext(ctx)
	if !ok || content == nil || !content.SniffingRequest.Enabled || content.SniffingRequest.MetadataOnly {
		return
	}

	// Both directions share this snapshot. The outbound can rewrite the live target after dispatch.
	outbound := *ob
	snapshot := *content
	snapshot.Protocol = "bittorrent"
	snapshot.Attributes = maps.Clone(content.Attributes)
	route := routing_session.Context{Outbound: &outbound, Content: &snapshot}
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		in := *inbound
		if in.User != nil {
			user := *in.User
			in.User = &user
		}
		route.Inbound = &in
	}
	filter := &udpFilter{router: router, route: route}
	reader.udpFilter = filter
	link.Writer = &udpWriter{Writer: link.Writer, filter: filter}
}

func (f *udpFilter) filter(mb buf.MultiBuffer, remember bool) buf.MultiBuffer {
	return slices.DeleteFunc(mb, func(b *buf.Buffer) bool {
		if b == nil {
			return true
		}
		h, err := bittorrent.SniffUDP(b.Bytes())
		if err != nil {
			return false
		}
		route := f.route
		// Endpoint overrides can expose either address of the initially routed peer.
		if peer := b.UDP; peer != nil && peer.Address != nil && *peer != route.Outbound.Target && *peer != route.Outbound.OriginalTarget {
			route.Outbound = &session.Outbound{OriginalTarget: *peer, Target: *peer}
			content := *route.Content
			content.Attributes = nil
			route.Content = &content
		}
		if !f.router.IsProtocolBlocked(&route) {
			return false
		}
		if remember {
			ctx := session.ContextWithInbound(context.Background(), route.Inbound)
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{route.Outbound})
			bittorrent.RememberPeer(ctx, h)
		}
		b.Release()
		return true
	})
}

type udpWriter struct {
	buf.Writer
	filter *udpFilter
}

func (w *udpWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = w.filter.filter(mb, false)
	if len(mb) == 0 {
		return nil
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *udpWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *udpWriter) Interrupt() {
	common.Interrupt(w.Writer)
}
