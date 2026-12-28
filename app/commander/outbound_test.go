package commander

import (
	"context"
	gonet "net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestOutboundListenerAddAfterCloseDoesNotHangDispatch(t *testing.T) {
	l := &OutboundListener{
		buffer: make(chan gonet.Conn, 4),
		done:   done.New(),
	}
	co := &Outbound{
		tag:      "api",
		listener: l,
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 20; i++ {
		r1, w1 := pipe.New()
		r2, w2 := pipe.New()
		finished := make(chan struct{})
		go func() {
			co.Dispatch(context.Background(), &transport.Link{Reader: r1, Writer: w2})
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(time.Second):
			_ = w1.Close()
			r2.Interrupt()
			t.Fatalf("Dispatch hung after OutboundListener.Close on iteration %d", i)
		}
		_ = w1.Close()
		r2.Interrupt()
	}

	// Concurrent Dispatch vs Close race check.
	l2 := &OutboundListener{
		buffer: make(chan gonet.Conn, 4),
		done:   done.New(),
	}
	co2 := &Outbound{
		tag:      "api",
		listener: l2,
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r1, w1 := pipe.New()
			r2, w2 := pipe.New()
			co2.Dispatch(context.Background(), &transport.Link{Reader: r1, Writer: w2})
			_ = w1.Close()
			r2.Interrupt()
		}()
	}
	time.Sleep(time.Millisecond)
	_ = l2.Close()
	// Drain any accepted conns would only happen before Close; Close drains buffer.
	doneWait := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneWait)
	}()
	select {
	case <-doneWait:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent Dispatch/Close hung")
	}
}
