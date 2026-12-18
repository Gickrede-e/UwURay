package dispatcher

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/bittorrent"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type udpPeerRouter struct{ routing.Router }

func TestUDPTrackerHTTPRequiresOneDatagram(t *testing.T) {
	const first, second = "GET /?info_hash=a&", "peer_id=b HTTP/1.1\r\n\r\n"
	target := net.UDPDestination(net.LocalHostIP, 51413)
	other := net.UDPDestination(net.LocalHostIP, 51414)
	ctx := context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance))
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	sniff := func(packets buf.MultiBuffer) (SniffResult, error) {
		flow := session.ContextWithContent(ctx, &session.Content{})
		reader := &cachedReader{cache: packets}
		return newSniffer(flow, reader).Sniff(flow, []byte(first+second), net.Network_UDP)
	}

	for _, peer := range []net.Destination{target, other} {
		tail := buf.FromBytes([]byte(second))
		tail.UDP = &peer
		if h, err := sniff(buf.MultiBuffer{buf.FromBytes([]byte(first)), tail}); err == nil || h != nil {
			t.Errorf("split request ending at %v matched %v", peer, h)
		}
	}
	h, err := sniff(buf.MultiBuffer{buf.FromBytes([]byte(first + second))})
	if err != nil || h == nil || h.Protocol() != "bittorrent" {
		t.Fatalf("complete tracker request: got %v, %v", h, err)
	}
}

func (udpPeerRouter) IsProtocolBlocked(ctx routing.Context) bool {
	return ctx.GetProtocol() == "bittorrent" && ctx.GetTargetPort() == 51414 &&
		ctx.GetTargetDomain() != "allowed.example" && ctx.GetAttributes()["host"] != "allowed.example"
}

func udpDHT(peer net.Destination) *buf.Buffer {
	dht := buf.FromBytes([]byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"))
	dht.UDP = &peer
	return dht
}

var udpTestRuns atomic.Int32

func TestUDPFilterOnlyAttributesClientEvidenceToActualPeer(t *testing.T) {
	user := &protocol.MemoryUser{Email: fmt.Sprint("udp-filter-", udpTestRuns.Add(1))}
	content := &session.Content{Protocol: "quic", SniffingRequest: session.SniffingRequest{Enabled: true}}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{User: user})
	ctx = session.ContextWithContent(ctx, content)
	target := net.UDPDestination(net.ParseAddress("203.0.113.1"), 51413)
	other := net.UDPDestination(net.ParseAddress("203.0.113.2"), 51414)
	outbound := &session.Outbound{Target: target}
	batch := func() buf.MultiBuffer {
		keep := buf.FromBytes([]byte("keep"))
		keep.UDP = &target
		return buf.MultiBuffer{udpDHT(other), keep}
	}
	var replies buf.MultiBufferContainer
	link := &transport.Link{Reader: &cachedReader{cache: batch()}, Writer: &replies}
	dispatcher := DefaultDispatcher{router: udpPeerRouter{}}
	dispatcher.filterUDP(ctx, link, outbound)

	encrypted := make([]byte, 128)
	rand.NewChaCha8([32]byte{1}).Read(encrypted)
	detect := func(peer net.Destination) string {
		tcp := net.TCPDestination(peer.Address, peer.Port)
		flow := session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: tcp}})
		h, err := bittorrent.SniffEncrypted(flow, encrypted)
		if err != nil {
			return ""
		}
		return h.Protocol()
	}
	check := func(mb buf.MultiBuffer, wantTarget, wantOther string) {
		t.Helper()
		if len(mb) != 1 || mb[0].String() != "keep" || mb[0].UDP != &target {
			t.Fatalf("unexpected surviving datagrams: %v", mb)
		}
		if content.Protocol != "quic" || outbound.Target != target {
			t.Fatal("changed the original route")
		}
		if a, b := detect(target), detect(other); a != wantTarget || b != wantOther {
			t.Fatalf("target and other peer: got %q, %q, want %q, %q", a, b, wantTarget, wantOther)
		}
	}

	if err := link.Writer.WriteMultiBuffer(batch()); err != nil {
		t.Fatal(err)
	}
	check(replies.MultiBuffer, "", "")

	request, err := link.Reader.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	// Strong evidence marks the user, but only the actual peer gets a cache hit.
	check(request, "bittorrent-mse", "bittorrent-cache")
}

func TestUDPOverrideKeepsDomainExceptionLocalToOriginalPeer(t *testing.T) {
	original := net.UDPDestination(net.ParseAddress("203.0.113.1"), 51414)
	other := net.UDPDestination(net.ParseAddress("203.0.113.2"), 51414)
	target := net.UDPDestination(net.DomainAddress("allowed.example"), 51414)
	content := &session.Content{SniffingRequest: session.SniffingRequest{Enabled: true}}
	ctx := session.ContextWithContent(context.Background(), content)
	dispatcher := DefaultDispatcher{router: udpPeerRouter{}}
	for _, attrs := range []map[string]string{nil, {"host": "allowed.example"}} {
		content.Attributes = attrs
		link := &transport.Link{Reader: &cachedReader{cache: buf.MultiBuffer{udpDHT(original), udpDHT(other)}}}
		dispatcher.filterUDP(ctx, link, &session.Outbound{OriginalTarget: original, Target: target})
		reader := buf.EndpointOverrideReader{Reader: link.Reader, OriginalDest: original.Address, Dest: target.Address}

		got, err := reader.ReadMultiBuffer()

		if err != nil || len(got) != 1 || *got[0].UDP != target {
			t.Errorf("attributes %v: expected only the overridden peer, got %v, %v", attrs, got, err)
		}
	}
}

type timedUDPBatch struct{ buf.MultiBufferContainer }

func (r *timedUDPBatch) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return r.ReadMultiBuffer()
}

func TestFullyFilteredUDPReadsReturnTimeout(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("203.0.113.1"), 51414)
	next := new(timedUDPBatch)
	next.MultiBuffer = buf.MultiBuffer{udpDHT(target)}
	reader := &cachedReader{cache: buf.MultiBuffer{udpDHT(target)}, reader: next}
	content := &session.Content{SniffingRequest: session.SniffingRequest{Enabled: true}}
	dispatcher := DefaultDispatcher{router: udpPeerRouter{}}
	ctx := session.ContextWithContent(context.Background(), content)
	dispatcher.filterUDP(ctx, &transport.Link{Reader: reader}, &session.Outbound{Target: target})

	for _, source := range []string{"cached", "subsequent"} {
		got, err := reader.ReadMultiBufferTimeout(time.Second)

		if len(got) != 0 || err != buf.ErrReadTimeout {
			t.Errorf("%s: expected timeout, got %v, %v", source, got, err)
		}
	}
}
