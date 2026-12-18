package proxy

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/signal"
)

// DropUDP keeps a rejected association from reopening without its initial protocol signature.
func DropUDP(ctx context.Context, reader buf.Reader) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, time.Duration(30+rand.N(60))*time.Second)
	defer timer.SetTimeout(0)

	// Some inbound readers unblock only when their owner closes the connection after dispatch returns.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			mb, err := reader.ReadMultiBuffer()
			if !mb.IsEmpty() {
				timer.Update()
			}
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-ctx.Done():
		common.Interrupt(reader)
	}
}
