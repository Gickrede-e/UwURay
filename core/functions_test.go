package core_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
	"google.golang.org/protobuf/proto"
)

func xor(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[i] = v ^ 'c'
	}
	return r
}

func xor2(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[i] = v ^ 'd'
	}
	return r
}

func TestXrayDial(t *testing.T) {
	tcpServer := tcp.Server{
		MsgProcessor: xor,
	}
	dest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()

	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				}),
			},
		},
	}

	cfgBytes, err := proto.Marshal(config)
	common.Must(err)

	server, err := core.StartInstance("protobuf", cfgBytes)
	common.Must(err)
	defer server.Close()

	conn, err := core.Dial(context.Background(), server, dest)
	common.Must(err)
	defer conn.Close()

	const size = 10240 * 1024
	payload := make([]byte, size)
	common.Must2(rand.Read(payload))

	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}

	receive := make([]byte, size)
	if _, err := io.ReadFull(conn, receive); err != nil {
		t.Fatal("failed to read all response: ", err)
	}

	if !bytes.Equal(xor(receive), payload) {
		t.Error("decoded echo differs from the sent payload")
	}
}

func TestBitTorrentRoutingOnUDPLinks(t *testing.T) {
	tracker, err := hex.DecodeString("0000041727101980000000001a2b3c4d")
	common.Must(err)
	const (
		payload = `{"enabled":true}`
		sink    = `{"network":"udp","protocol":["bittorrent"],"outboundTag":"sink"}`
		allow   = `{"network":"udp","outboundTag":"blocked"}`
		direct  = `{"protocol":["bittorrent"],"outboundTag":"blocked"}`
		legacy  = `{"protocol":"blackhole","tag":"sink"}`
		block   = `{"protocol":"block","tag":"sink"}`
		full    = `{"protocol":"freedom","tag":"sink","settings":{"firewall":[{"action":"block"}]}}`
		partial = `{"protocol":"freedom","tag":"sink","settings":{"firewall":[{"action":"block","network":"udp"}]}}`
	)
	start := []byte("start")
	for _, tc := range []struct {
		name, sniffing, rules, outbound string
		first                           []byte
		drop                            bool
	}{
		{"initial protocol route", payload, direct + `,{"network":"udp","outboundTag":"sink"}`, legacy, tracker, false},
		{"protocol blackhole", payload, sink, legacy, start, true},
		{"matching inbound", payload, `{"inboundTag":["local"],"protocol":["bittorrent"],"outboundTag":"sink"}`, legacy, start, true},
		{"other inbound", payload, `{"inboundTag":["other"],"protocol":["bittorrent"],"outboundTag":"sink"}`, legacy, start, false},
		{"block alias", payload, sink, block, start, true},
		{"unconditional firewall", payload, sink, full, start, true},
		{"conditional firewall", payload, sink, partial, start, false},
		{"earlier allow", payload, allow + "," + sink, legacy, start, false},
		{"disabled", `{"enabled":false}`, sink, legacy, start, false},
		{"metadata only", `{"enabled":true,"metadataOnly":true}`, sink, legacy, start, false},
		{"no rules", payload, "", legacy, start, false},
		{"direct named blocked", payload, direct, legacy, start, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loopback := &net.UDPAddr{IP: net.LocalHostIP.IP()}
			client, err := net.ListenUDP("udp4", loopback)
			common.Must(err)
			defer client.Close()
			server, err := net.ListenUDP("udp4", loopback)
			common.Must(err)
			defer server.Close()
			inbound := &net.UDPAddr{IP: loopback.IP, Port: int(udp.PickPort())}
			config := fmt.Sprintf(`{
				"inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": %d, "protocol": "tunnel", "sniffing": %s,
					"settings": {"network": "udp", "address": "127.0.0.1", "port": %d}}],
				"routing": {"rules": [%s]},
				"outbounds": [{"protocol":"freedom","tag":"blocked"}, %s]
			}`, inbound.Port, tc.sniffing, server.LocalAddr().(*net.UDPAddr).Port, tc.rules, tc.outbound)
			instance, err := core.StartInstance("json", []byte(config))
			common.Must(err)
			defer instance.Close()

			expect := func(socket *net.UDPConn, want []byte) *net.UDPAddr {
				t.Helper()
				var packet [64]byte
				common.Must(socket.SetReadDeadline(time.Now().Add(3 * time.Second)))
				n, peer, err := socket.ReadFromUDP(packet[:])
				if err != nil {
					t.Fatalf("waiting for %q: %v", want, err)
				}
				if string(packet[:n]) != string(want) {
					t.Fatalf("got %x, want %x", packet[:n], want)
				}
				return peer
			}
			checkDirection := func(from, to *net.UDPConn, relay *net.UDPAddr, marker string) {
				t.Helper()
				common.Must2(from.WriteToUDP(tracker, relay))
				common.Must2(from.WriteToUDP([]byte(marker), relay))
				if !tc.drop {
					expect(to, tracker)
				}
				expect(to, []byte(marker))
			}

			common.Must2(client.WriteToUDP(tc.first, inbound))
			peer := expect(server, tc.first)

			checkDirection(client, server, inbound, "uplink")
			checkDirection(server, client, peer, "downlink")
		})
	}
}

func TestXrayDialUDPConn(t *testing.T) {
	udpServer := udp.Server{
		MsgProcessor: xor,
	}
	dest, err := udpServer.Start()
	common.Must(err)
	defer udpServer.Close()

	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				}),
			},
		},
	}

	cfgBytes, err := proto.Marshal(config)
	common.Must(err)

	server, err := core.StartInstance("protobuf", cfgBytes)
	common.Must(err)
	defer server.Close()

	conn, err := core.Dial(context.Background(), server, dest)
	common.Must(err)
	defer conn.Close()

	const size = 1024
	payload := make([]byte, size)
	common.Must2(rand.Read(payload))

	for i := 0; i < 2; i++ {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(time.Millisecond * 500)

	receive := make([]byte, size*2)
	for i := 0; i < 2; i++ {
		n, err := conn.Read(receive)
		if err != nil {
			t.Fatal("expect no error, but got ", err)
		}
		if n != size {
			t.Fatal("expect read size ", size, " but got ", n)
		}

		if r := cmp.Diff(xor(receive[:n]), payload); r != "" {
			t.Fatal(r)
		}
	}
}

func TestXrayDialUDP(t *testing.T) {
	udpServer1 := udp.Server{
		MsgProcessor: xor,
	}
	dest1, err := udpServer1.Start()
	common.Must(err)
	defer udpServer1.Close()

	udpServer2 := udp.Server{
		MsgProcessor: xor2,
	}
	dest2, err := udpServer2.Start()
	common.Must(err)
	defer udpServer2.Close()

	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				}),
			},
		},
	}

	cfgBytes, err := proto.Marshal(config)
	common.Must(err)

	server, err := core.StartInstance("protobuf", cfgBytes)
	common.Must(err)
	defer server.Close()

	conn, err := core.DialUDP(context.Background(), server)
	common.Must(err)
	defer conn.Close()

	const size = 1024
	{
		payload := make([]byte, size)
		common.Must2(rand.Read(payload))

		if _, err := conn.WriteTo(payload, &net.UDPAddr{
			IP:   dest1.Address.IP(),
			Port: int(dest1.Port),
		}); err != nil {
			t.Fatal(err)
		}

		receive := make([]byte, size)
		if _, _, err := conn.ReadFrom(receive); err != nil {
			t.Fatal(err)
		}

		if r := cmp.Diff(xor(receive), payload); r != "" {
			t.Error(r)
		}
	}

	{
		payload := make([]byte, size)
		common.Must2(rand.Read(payload))

		if _, err := conn.WriteTo(payload, &net.UDPAddr{
			IP:   dest2.Address.IP(),
			Port: int(dest2.Port),
		}); err != nil {
			t.Fatal(err)
		}

		receive := make([]byte, size)
		if _, _, err := conn.ReadFrom(receive); err != nil {
			t.Fatal(err)
		}

		if r := cmp.Diff(xor2(receive), payload); r != "" {
			t.Error(r)
		}
	}
}
