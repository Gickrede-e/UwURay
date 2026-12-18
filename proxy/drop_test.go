package proxy

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/pipe"
)

func TestDropUDPReturnsBeforeOwnerClosesBlockedReader(t *testing.T) {
	for _, reason := range []string{"idle", "canceled", "EOF"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				reader, writer := pipe.New()
				defer writer.Close()
				done := make(chan struct{})
				start := time.Now()
				go func() {
					// Only the owner can close this source.
					DropUDP(ctx, struct{ buf.Reader }{reader})
					close(done)
				}()
				synctest.Wait()

				switch reason {
				case "canceled":
					cancel()
				case "EOF":
					writer.Close()
				}
				select {
				case <-done:
				case <-time.After(90 * time.Second):
					t.Fatal("DropUDP waited for its owner to close the reader")
				}
				elapsed := time.Since(start)
				if reason == "idle" && elapsed < 30*time.Second || reason != "idle" && elapsed != 0 {
					t.Fatalf("DropUDP returned after %v on %s", elapsed, reason)
				}
			})
		})
	}
}
