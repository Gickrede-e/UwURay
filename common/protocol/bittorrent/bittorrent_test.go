package bittorrent

import (
	"encoding/binary"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// utpPacket builds the fixed 20-byte header defined by BEP 29.
func utpPacket(packetType, extension byte, tsDiff uint32, payload ...byte) []byte {
	b := make([]byte, 20)
	b[0] = packetType<<4 | 1
	b[1] = extension
	binary.BigEndian.PutUint16(b[2:4], 0x4a3f)     // connection_id, random
	binary.BigEndian.PutUint32(b[4:8], 0x8c3a91d2) // timestamp_microseconds, sender's clock
	binary.BigEndian.PutUint32(b[8:12], tsDiff)
	binary.BigEndian.PutUint32(b[12:16], 0x00100000) // wnd_size
	binary.BigEndian.PutUint16(b[16:18], 0x71ee)     // seq_nr, random in libutp/libtorrent
	binary.BigEndian.PutUint16(b[18:20], 0x0000)     // ack_nr
	return append(b, payload...)
}

func TestSniffUTP(t *testing.T) {
	selectiveAck := []byte{0, 4, 0xff, 0x00, 0xff, 0x00}
	wrongVersion := utpPacket(4, 0, 0)
	wrongVersion[0] = 4<<4 | 2
	nonzeroAck := utpPacket(4, 0, 0)
	nonzeroAck[19] = 1
	channelData := utpPacket(4, 0, 0)
	channelData[2], channelData[3] = 0, 16
	paddedChannelData := utpPacket(4, 0, 0)
	paddedChannelData[2], paddedChannelData[3] = 0, 13

	cases := []struct {
		name    string
		payload []byte
		err     error
	}{
		{"syn", utpPacket(4, 0, 0), nil},
		{"syn with selective ack", append(utpPacket(4, 1, 0), selectiveAck...), nil},
		{"syn with extension bits", append(utpPacket(4, 2, 0), 0, 8, 1, 2, 3, 4, 5, 6, 7, 8), nil},
		{"extension bits with wrong length", append(utpPacket(4, 2, 0), 0, 4, 1, 2, 3, 4), errNotBittorrent},
		{"syn with nonzero timestamp_difference", utpPacket(4, 0, 0x1234), errNotBittorrent},
		{"syn with trailing payload", utpPacket(4, 0, 0, 'x'), errNotBittorrent},
		{"syn followed by dht query", utpPacket(4, 0, 0, dhtQuery...), nil},
		{"syn with nonzero ack_nr", nonzeroAck, errNotBittorrent},
		{"turn channel data", channelData, errNotBittorrent},
		{"padded turn channel data", paddedChannelData, errNotBittorrent},
		// txid 0x4100, no EDNS0: the worst case colliding with the uTP header
		{"dns query", []byte{
			0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 'a', 0x02, 'c', 'o', 0x00, 0x00, 0x01, 0x00, 0x01,
		}, errNotBittorrent},
		{"established connection packets", utpPacket(0, 0, 0x5678, 'x', 'y', 'z'), errNotBittorrent},
		{"state", utpPacket(2, 0, 0x5678), errNotBittorrent},
		{"fin", utpPacket(1, 0, 0x5678), errNotBittorrent},
		{"wrong version", wrongVersion, errNotBittorrent},
		{"unknown packet type", utpPacket(5, 0, 0), errNotBittorrent},
		{"unknown extension", utpPacket(4, 2, 0), errNotBittorrent},
		{"extension chain past the datagram", utpPacket(4, 1, 0, 0, 8, 0xff), errNotBittorrent},
		{"selective ack not in multiples of 4", append(utpPacket(4, 1, 0), 0, 3, 0xff, 0x00, 0xff), errNotBittorrent},
		{"shorter than the header", utpPacket(4, 0, 0)[:19], errNotBittorrent},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, err := sniffUTP(c.payload)
			if err != c.err {
				t.Fatalf("expected error %v, got %v", c.err, err)
			}
			if err == nil && h == nil {
				t.Fatal("expected a sniff header, got nil")
			}
		})
	}
}

var dhtQuery = []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")

func TestSniffUDPBatch(t *testing.T) {
	target := net.UDPDestination(net.LocalHostIP, 443)
	other := net.UDPDestination(net.LocalHostIP, 444)
	syn := buf.FromBytes(utpPacket(4, 0, 0))
	query := buf.FromBytes(dhtQuery)
	foreign := buf.FromBytes(dhtQuery)
	foreign.UDP = &other
	unknown := buf.FromBytes([]byte("?"))
	tracker := buf.FromBytes([]byte{0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4})
	tracker.UDP = &target
	split := buf.MultiBuffer{buf.FromBytes(tracker.Bytes()[:8]), buf.FromBytes(tracker.Bytes()[8:])}

	for _, tc := range []struct {
		name   string
		batch  buf.MultiBuffer
		budget int32
		match  bool
		weak   bool
	}{
		{"empty", nil, 128, false, false},
		{"SYN then DHT", buf.MultiBuffer{syn, query}, 128, true, false},
		{"repeated SYN", buf.MultiBuffer{syn, syn}, 128, true, true},
		{"foreign DHT", buf.MultiBuffer{unknown, foreign}, 128, false, false},
		{"mixed targets after SYN", buf.MultiBuffer{syn, foreign}, 128, false, false},
		{"mixed targets after tracker", buf.MultiBuffer{tracker, foreign}, 128, false, false},
		{"split tracker", split, 128, false, false},
		{"no budget", buf.MultiBuffer{tracker}, 0, false, false},
		{"tracker ends at budget", buf.MultiBuffer{unknown, tracker}, 17, true, false},
		{"tracker exceeds budget", buf.MultiBuffer{unknown, tracker}, 16, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := SniffUDPBatch(tc.batch, target, tc.budget)

			if !tc.match {
				if h != nil || err == nil {
					t.Fatalf("expected no match, got %v, %v", h, err)
				}
				return
			}
			if err != nil || h == nil || h.Protocol() != "bittorrent" || h.weak != tc.weak {
				t.Fatalf("want bittorrent weak=%t, got %v, %v", tc.weak, h, err)
			}
		})
	}
}

func TestSniffDHT(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		err     error
	}{
		{"query", string(dhtQuery), nil},
		{"response", "d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re", nil},
		{"bep42 response", "d2:ip6:abcdef1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re", nil},
		{"error", "d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee", nil},
		{"bare prefix", "d1:ad", errNotBittorrent},
		{"query without message type", "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aae", errNotBittorrent},
		{"query without node id", "d1:ad6:target20:abcdefghij0123456789e1:y1:qe", errNotBittorrent},
		{"response with wrong message type", "d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:qe", errNotBittorrent},
		{"other bencode", "d4:spaml1:a1:bee", errNotBittorrent},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := sniffDHT([]byte(c.payload)); err != c.err {
				t.Fatalf("expected error %v, got %v", c.err, err)
			}
		})
	}
}

func TestSniffUTPStrength(t *testing.T) {
	if h, err := sniffUTP(utpPacket(4, 0, 0)); err != nil || !h.weak {
		t.Fatalf("expected a lone SYN to be weak evidence, got %v, %v", h, err)
	}
	if h, err := sniffUTP(utpPacket(4, 0, 0, dhtQuery...)); err != nil || h.weak {
		t.Fatalf("expected a SYN followed by DHT to be strong evidence, got %v, %v", h, err)
	}
}
