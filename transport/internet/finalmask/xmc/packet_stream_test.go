package xmc

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// Mux uploads and downloads on one connection while the server echoes, so a client
// keep-alive reply that waits behind a blocked upload would stall both directions.
func TestPacketStreamKeepAliveDoesNotDeadlockFullDuplex(t *testing.T) {
	previousPeriod := keepAlivePeriod
	keepAlivePeriod = 5 * time.Millisecond
	defer func() { keepAlivePeriod = previousPeriod }()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	client := newPacketStream(clientConn, clientConn, true)
	defer client.Stop()
	server := newPacketStream(serverConn, serverConn, false)
	defer server.Stop()
	const totalLength = 4 * 1024 * 1024
	go func() {
		buffer := make([]byte, 32*1024)
		for {
			n, err := server.Read(buffer)
			if err != nil {
				return
			}
			if _, err = server.Write(buffer[:n]); err != nil {
				return
			}
		}
	}()
	go func() {
		chunk := bytes.Repeat([]byte{0x5a}, 32*1024)
		for written := 0; written < totalLength; written += len(chunk) {
			if _, err := client.Write(chunk); err != nil {
				return
			}
		}
	}()

	readDone := make(chan error, 1)
	go func() {
		_, err := io.CopyN(io.Discard, client, totalLength)
		readDone <- err
	}()

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("full-duplex stream deadlocked")
	}
}

func TestServerKeepAliveWaitsForIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var wire bytes.Buffer
		server := newPacketStream(bytes.NewReader(nil), &wire, false)
		defer server.Stop()

		time.Sleep(keepAlivePeriod / 2)
		if _, err := server.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
		server.writeMu.Lock()
		wire.Reset()
		server.writeMu.Unlock()

		time.Sleep(keepAlivePeriod / 2)
		synctest.Wait()
		server.writeMu.Lock()
		pending := wire.Len()
		server.writeMu.Unlock()
		if pending != 0 {
			t.Fatal("server sent a keep-alive after a recent data write")
		}

		time.Sleep(keepAlivePeriod)
		synctest.Wait()
		server.writeMu.Lock()
		packet, err := readPacket(&wire)
		server.writeMu.Unlock()
		if err != nil {
			t.Fatalf("read first idle keep-alive: %v", err)
		}
		if packet.packetID != configurationKeepAlive {
			t.Fatalf("packet ID = %d, want keep-alive", packet.packetID)
		}
	})
}
