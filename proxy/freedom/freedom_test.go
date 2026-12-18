package freedom

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

func TestIsBlackholeRequiresAnActiveUnconditionalFirstBlock(t *testing.T) {
	block := &FirewallConfig{Action: RuleAction_Block}
	for _, tc := range []struct {
		name   string
		rules  []*FirewallConfig
		dialer bool
		want   bool
	}{
		{"empty", nil, false, false},
		{"block first", []*FirewallConfig{block, {Action: RuleAction_Allow}}, false, true},
		{"allow first", []*FirewallConfig{{Action: RuleAction_Allow}, block}, false, false},
		{"UDP only", []*FirewallConfig{{Action: RuleAction_Block, Networks: []net.Network{net.Network_UDP}}}, false, false},
		{"dialer proxy", []*FirewallConfig{block}, true, false},
	} {
		h := &Handler{usesDialerProxy: tc.dialer}
		if err := h.Init(&Config{Firewall: tc.rules}, nil); err != nil {
			t.Fatal(err)
		}
		if got := h.IsBlackhole(); got != tc.want {
			t.Errorf("%s: IsBlackhole = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestOnlyLegacyUDPBlocksDrainUntilCanceled(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network net.Network
		legacy  bool
	}{
		{"legacy UDP", net.Network_UDP, true},
		{"legacy TCP", net.Network_TCP, true},
		{"zero delay UDP firewall", net.Network_UDP, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := new(Handler)
				rule := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}}
				if err := h.Init(&Config{DrainUdp: tc.legacy, Firewall: []*FirewallConfig{rule}}, nil); err != nil {
					t.Fatal(err)
				}
				target := net.Destination{Network: tc.network, Address: net.LocalHostIP, Port: 443}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
				reader, writer := pipe.New()
				defer writer.Close()
				done := make(chan error, 1)
				go func() { done <- h.Process(ctx, &buf.Link{Reader: reader, Writer: buf.Discard}) }()

				if tc.legacy && tc.network == net.Network_UDP {
					for range 5 {
						time.Sleep(20 * time.Second)
						if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("data"))}); err != nil {
							t.Fatal(err)
						}
						synctest.Wait()
						if len(done) != 0 {
							t.Fatal("closed an active UDP association")
						}
					}
					cancel()
				}
				synctest.Wait()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				default:
					t.Fatal("block did not finish immediately")
				}
			})
		})
	}
}

func TestUnconditionalBlockFastPath(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			const reply = "blocked"
			h := new(Handler)
			if err := h.Init(&Config{Firewall: []*FirewallConfig{{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  &Reply{Type: "custom", CustomResponseData: []byte(reply)},
			}}}, nil); err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.Destination{Network: network, Address: net.DomainAddress("blocked.invalid"), Port: 443},
			}})
			var output bytes.Buffer
			link := &buf.Link{
				Reader: buf.NewReader(bytes.NewReader(nil)),
				Writer: &buf.BufferToBytesWriter{Writer: &output},
			}
			// An unconditional block must finish without touching the dialer or resolving the domain.
			if err := h.Process(ctx, link); err != nil {
				t.Fatal(err)
			}
			if output.String() != reply {
				t.Fatalf("reply = %q, want %q", output.String(), reply)
			}
		})
	}
}

func TestFirewallReply(t *testing.T) {
	custom := bytes.Repeat([]byte("custom response"), buf.Size)
	for _, test := range []struct {
		name  string
		reply *Reply
		want  []byte
	}{
		{name: "default"},
		{name: "none", reply: &Reply{Type: "none"}},
		{name: "http", reply: &Reply{Type: "http"}},
		{name: "custom", reply: &Reply{Type: "custom", CustomResponseData: custom}, want: custom},
	} {
		t.Run(test.name, func(t *testing.T) {
			rule, err := buildRule(&FirewallConfig{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  test.reply,
			})
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			dest := net.TCPDestination(net.LocalHostIP, 80)
			if err := new(Handler).blackhole(context.Background(), buf.NewReader(bytes.NewReader(nil)), &buf.BufferToBytesWriter{Writer: &output}, rule, &dest); err != nil {
				t.Fatal(err)
			}
			if test.name == "http" {
				response, err := http.ReadResponse(bufio.NewReader(&output), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusForbidden {
					t.Fatalf("HTTP status = %d, want 403", response.StatusCode)
				}
			} else if !bytes.Equal(output.Bytes(), test.want) {
				t.Fatalf("reply has %d bytes, want %d", output.Len(), len(test.want))
			}
		})
	}
}
