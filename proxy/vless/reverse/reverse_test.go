package reverse

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/proto"
)

func TestPublicEndpointHeartbeatControlDropClosesWorker(t *testing.T) {
	pubToIntR, pubToIntW := pipe.New(pipe.WithSizeLimit(64 * 1024))
	intToPubR, intToPubW := pipe.New(pipe.WithSizeLimit(64 * 1024))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Fake intranet side: receive the initial control session, then close it
	// without sending Control_DRAIN.
	controlDropped := make(chan struct{})
	srvLink := &transport.Link{Reader: pubToIntR, Writer: intToPubW}
	srvWorker := multiplex.NewServerWorker(ctx, func(ctx context.Context, dest net.Destination, link *transport.Link) error {
		mb, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			return err
		}
		_ = common.Close(link.Writer)
		common.Interrupt(link.Reader)
		close(controlDropped)
		return nil
	}, srvLink)
	defer srvWorker.Close()

	pe := NewPublicEndpoint("rev-test", nil)
	defer pe.Close()

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- pe.Accept(ctx, &transport.Link{Reader: intToPubR, Writer: pubToIntW})
	}()

	select {
	case <-controlDropped:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for control session to drop")
	}

	select {
	case <-acceptDone:
	case <-time.After(2 * time.Second):
		t.Fatal("PublicEndpoint.Accept stayed alive after control session dropped without drain")
	}

	pe.access.Lock()
	remaining := len(pe.workers)
	pe.access.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 active workers after control drop, got %d", remaining)
	}
}

func TestIntranetWorkerUnexpectedControlDropClosesWorker(t *testing.T) {
	internalDest := net.UDPDestination(net.DomainAddress(internalDomain), 0)

	t.Run("unmarshal error closes worker", func(t *testing.T) {
		var closed atomic.Bool
		w := &intranetWorker{closeWorker: func() { closed.Store(true) }}
		r, wr := pipe.New()
		_, outW := pipe.New()
		b := buf.New()
		b.Write([]byte{0xff, 0xff, 0xff})
		_ = wr.WriteMultiBuffer(buf.MultiBuffer{b})
		_ = wr.Close()

		_ = w.handle(context.Background(), internalDest, &transport.Link{Reader: r, Writer: outW})
		if got := Control_State(w.state.Load()); got != Control_DRAIN {
			t.Fatalf("state = %v, want Control_DRAIN", got)
		}
		if !closed.Load() {
			t.Fatal("expected closeWorker to be called on protobuf unmarshal error")
		}
	})

	t.Run("unexpected EOF closes worker", func(t *testing.T) {
		var closed atomic.Bool
		w := &intranetWorker{closeWorker: func() { closed.Store(true) }}
		r, wr := pipe.New()
		_, outW := pipe.New()
		_ = wr.Close()

		_ = w.handle(context.Background(), internalDest, &transport.Link{Reader: r, Writer: outW})
		if got := Control_State(w.state.Load()); got != Control_DRAIN {
			t.Fatalf("state = %v, want Control_DRAIN", got)
		}
		if !closed.Load() {
			t.Fatal("expected closeWorker to be called on unexpected EOF before Control_DRAIN")
		}
	})

	t.Run("clean Control_DRAIN EOF keeps worker draining", func(t *testing.T) {
		var closed atomic.Bool
		w := &intranetWorker{closeWorker: func() { closed.Store(true) }}
		r, wr := pipe.New()
		_, outW := pipe.New()
		raw, err := proto.Marshal(&Control{State: Control_DRAIN})
		if err != nil {
			t.Fatal(err)
		}
		b := buf.New()
		b.Write(raw)
		_ = wr.WriteMultiBuffer(buf.MultiBuffer{b})
		_ = wr.Close()

		_ = w.handle(context.Background(), internalDest, &transport.Link{Reader: r, Writer: outW})
		if got := Control_State(w.state.Load()); got != Control_DRAIN {
			t.Fatalf("state = %v, want Control_DRAIN", got)
		}
		if closed.Load() {
			t.Fatal("expected closeWorker NOT to be called after clean Control_DRAIN")
		}
	})
}
