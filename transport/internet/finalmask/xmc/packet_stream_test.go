package xmc

import (
	"bytes"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

func TestPacketStreamKeepAliveDoesNotDeadlockFullDuplex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ids := latestProtocolVersion.configuration
		var incoming bytes.Buffer
		id := Long(42)
		if err := writePacket(&incoming, ids.clientboundKeepAlive, &id); err != nil {
			t.Fatal(err)
		}
		if err := writeCustomPayload(&incoming, ids.clientboundCustomPayload, DefaultDataChannel, []byte("down")); err != nil {
			t.Fatal(err)
		}
		wire, writer := io.Pipe()
		defer wire.Close()
		client := newTickStream(&incoming, writer, true, ids, DefaultDataChannel, DefaultPaddingChannel)
		defer client.Stop()
		if _, err := client.Write([]byte("up")); err != nil {
			t.Fatal(err)
		}
		// The first tick blocks on the unread pipe until the download completes.
		time.Sleep(tickInterval)
		synctest.Wait()
		timeout := time.AfterFunc(time.Second, func() { wire.CloseWithError(io.ErrNoProgress) })
		defer timeout.Stop()

		download := make([]byte, 4)
		if _, err := io.ReadFull(client, download); err != nil || string(download) != "down" {
			t.Fatalf("download = %q, err = %v", download, err)
		}
		for _, channel := range []string{DefaultDataChannel, DefaultPaddingChannel} {
			packet, err := readPacket(wire)
			if err != nil {
				t.Fatal(err)
			}
			payload, ok, err := parseCustomPayload(packet, channel)
			if err != nil || !ok || packet.packetID != ids.serverboundCustomPayload || len(payload) == 0 {
				t.Fatalf("expected payload on %s, got %v, err = %v", channel, packet, err)
			}
		}
		reply, err := readPacket(wire)
		if err != nil {
			t.Fatal(err)
		}
		var echoed Long
		if err := reply.readFields(&echoed); err != nil || reply.packetID != ids.serverboundKeepAlive || echoed != id {
			t.Fatalf("unexpected keep-alive reply %v, err = %v", reply, err)
		}
	})
}

func TestServerKeepAliveRechecksIdleAfterFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ids := latestProtocolVersion.configuration
		var wire bytes.Buffer
		server := newTickStream(bytes.NewReader(nil), &wire, false, ids, DefaultDataChannel, DefaultPaddingChannel)
		defer server.Stop()
		if _, err := server.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
		if err := server.Flush(); err != nil {
			t.Fatal(err)
		}
		before := wire.Len()

		// A timer that fired during the flush only gets the writer after the data.
		if err := server.writeKeepAlive(ids.clientboundKeepAlive, 1); err != nil {
			t.Fatal(err)
		}
		if before == 0 || wire.Len() != before {
			t.Fatalf("wire length after flush = %d, after pending keep-alive = %d", before, wire.Len())
		}
	})
}

func TestServerKeepAliveWaitsForIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ids := latestProtocolVersion.configuration
		var wire bytes.Buffer
		server := newTickStream(bytes.NewReader(nil), &wire, false, ids, DefaultDataChannel, DefaultPaddingChannel)
		defer server.Stop()
		countKeepAlives := func() int {
			synctest.Wait()
			count := 0
			for wire.Len() > 0 {
				packet, err := readPacket(&wire)
				if err != nil {
					t.Fatal(err)
				}
				if packet.packetID == ids.clientboundKeepAlive {
					count++
				}
			}
			return count
		}

		time.Sleep(keepAlivePeriod / 2)
		if _, err := server.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(keepAlivePeriod / 2)
		if got := countKeepAlives(); got != 0 {
			t.Fatalf("got %d keep-alives after recent data, want 0", got)
		}
		time.Sleep(keepAlivePeriod)
		if got := countKeepAlives(); got != 1 {
			t.Fatalf("got %d keep-alives during idle padding, want 1", got)
		}
	})
}
