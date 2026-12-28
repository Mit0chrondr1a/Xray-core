package udp_test

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	. "github.com/xtls/xray-core/transport/internet/udp"
	"github.com/xtls/xray-core/transport/pipe"
)

type TestDispatcher struct {
	OnDispatch func(ctx context.Context, dest net.Destination) (*transport.Link, error)
}

func (d *TestDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	return d.OnDispatch(ctx, dest)
}

func (d *TestDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	return nil
}

func (d *TestDispatcher) Start() error {
	return nil
}

func (d *TestDispatcher) Close() error {
	return nil
}

func (*TestDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

func TestSameDestinationDispatching(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	uplinkReader, uplinkWriter := pipe.New(pipe.WithSizeLimit(1024))
	downlinkReader, downlinkWriter := pipe.New(pipe.WithSizeLimit(1024))

	go func() {
		for {
			data, err := uplinkReader.ReadMultiBuffer()
			if err != nil {
				break
			}
			err = downlinkWriter.WriteMultiBuffer(data)
			common.Must(err)
		}
	}()

	var count uint32
	td := &TestDispatcher{
		OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
			atomic.AddUint32(&count, 1)
			return &transport.Link{Reader: downlinkReader, Writer: uplinkWriter}, nil
		},
	}
	dest := net.UDPDestination(net.LocalHostIP, 53)

	b := buf.New()
	b.WriteString("abcd")

	var msgCount uint32
	dispatcher := NewDispatcher(td, func(ctx context.Context, packet *udp.Packet) {
		atomic.AddUint32(&msgCount, 1)
	})

	dispatcher.Dispatch(ctx, dest, b)
	for i := 0; i < 5; i++ {
		dispatcher.Dispatch(ctx, dest, b)
	}

	time.Sleep(time.Second)
	cancel()

	if count != 1 {
		t.Error("count: ", count)
	}
	if v := atomic.LoadUint32(&msgCount); v != 6 {
		t.Error("msgCount: ", v)
	}
}

func TestListenUDP_NilStreamSettingsAndDispatcherConnClose(t *testing.T) {
	hub, err := ListenUDP(context.Background(), net.LocalHostIP, 0, nil)
	if err != nil {
		t.Fatalf("ListenUDP with nil streamSettings error = %v", err)
	}
	_ = hub.Close()

	dispatched := false
	td := &TestDispatcher{
		OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
			dispatched = true
			r, _ := pipe.New()
			_, w := pipe.New()
			return &transport.Link{Reader: r, Writer: w}, nil
		},
	}
	pc, err := DialDispatcher(context.Background(), td)
	if err != nil {
		t.Fatalf("DialDispatcher error = %v", err)
	}
	if _, err := pc.WriteTo([]byte("hi"), &net.UDPAddr{IP: net.LocalHostIP.IP(), Port: 53}); err != nil {
		t.Fatalf("WriteTo error = %v", err)
	}
	if !dispatched {
		t.Fatal("expected dispatch on first WriteTo")
	}
	if err := pc.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}
	if _, err := pc.WriteTo([]byte("after-close"), &net.UDPAddr{IP: net.LocalHostIP.IP(), Port: 53}); err != io.ErrClosedPipe {
		t.Fatalf("WriteTo after Close error = %v, want io.ErrClosedPipe", err)
	}
}

type failingWriter struct{}

func (failingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return io.ErrClosedPipe
}

func TestConnEntryCloseMarksClosedSynchronously(t *testing.T) {
	var dispatchCount atomic.Int32
	td := &TestDispatcher{
		OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
			n := dispatchCount.Add(1)
			r, _ := pipe.New()
			if n == 1 {
				return &transport.Link{Reader: r, Writer: failingWriter{}}, nil
			}
			_, w := pipe.New()
			return &transport.Link{Reader: r, Writer: w}, nil
		},
	}

	d := NewDispatcher(td, func(ctx context.Context, packet *udp.Packet) {
		packet.Payload.Release()
	})
	defer d.RemoveRay()

	dest := net.UDPDestination(net.LocalHostIP, 53)
	b1 := buf.New()
	b1.WriteString("first")
	d.Dispatch(context.Background(), dest, b1)

	// Without waiting for any timer callback, the dying connEntry must already be closed.
	b2 := buf.New()
	b2.WriteString("second")
	d.Dispatch(context.Background(), dest, b2)

	if got := dispatchCount.Load(); got != 2 {
		t.Fatalf("dispatchCount = %d, want 2 (dying connEntry was reused)", got)
	}
}

func TestDispatcherConnCloseDrainsCacheAndBlocksLateCallback(t *testing.T) {
	var downWriter buf.Writer
	ready := make(chan struct{})
	td := &TestDispatcher{
		OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
			r, w := pipe.New(pipe.WithSizeLimit(64 * 1024))
			_, upW := pipe.New(pipe.WithSizeLimit(64 * 1024))
			downWriter = w
			close(ready)
			return &transport.Link{Reader: r, Writer: upW}, nil
		},
	}

	pc, err := DialDispatcher(context.Background(), td)
	if err != nil {
		t.Fatalf("DialDispatcher error = %v", err)
	}
	dest := &net.UDPAddr{IP: net.LocalHostIP.IP(), Port: 53}
	if _, err := pc.WriteTo([]byte("init"), dest); err != nil {
		t.Fatalf("WriteTo error = %v", err)
	}
	<-ready

	for range 8 {
		b := buf.New()
		b.WriteString("pkt")
		if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("downWriter.WriteMultiBuffer error = %v", err)
		}
	}

	// Give handleInput time to fill c.cache, then race a writer against Close().
	time.Sleep(30 * time.Millisecond)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				b := buf.New()
				b.WriteString("late")
				if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
					b.Release()
					return
				}
			}
		}
	}()

	if err := pc.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}
	close(stop)
	wg.Wait()

	var tmp [64]byte
	if n, _, err := pc.ReadFrom(tmp[:]); err != io.EOF {
		t.Fatalf("ReadFrom after Close = (%d, %v), want (0, io.EOF)", n, err)
	}
}

func TestDispatcherConnRemoteEOFPreservesBufferedPackets(t *testing.T) {
	var downWriter *pipe.Writer
	ready := make(chan struct{})
	td := &TestDispatcher{
		OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
			r, w := pipe.New(pipe.WithSizeLimit(64 * 1024))
			_, upW := pipe.New(pipe.WithSizeLimit(64 * 1024))
			downWriter = w
			close(ready)
			return &transport.Link{Reader: r, Writer: upW}, nil
		},
	}

	pc, err := DialDispatcher(context.Background(), td)
	if err != nil {
		t.Fatalf("DialDispatcher error = %v", err)
	}
	defer pc.Close()

	dest := &net.UDPAddr{IP: net.LocalHostIP.IP(), Port: 53}
	if _, err := pc.WriteTo([]byte("init"), dest); err != nil {
		t.Fatalf("WriteTo error = %v", err)
	}
	<-ready

	b := buf.New()
	b.WriteString("final-pkt")
	if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("WriteMultiBuffer error = %v", err)
	}
	_ = downWriter.Close()

	var tmp [64]byte
	n, _, err := pc.ReadFrom(tmp[:])
	if err != nil {
		t.Fatalf("ReadFrom buffered packet after remote EOF error = %v", err)
	}
	if got := string(tmp[:n]); got != "final-pkt" {
		t.Fatalf("ReadFrom payload = %q, want final-pkt", got)
	}
	if _, _, err := pc.ReadFrom(tmp[:]); err != io.EOF {
		t.Fatalf("ReadFrom after draining remote EOF = %v, want io.EOF", err)
	}
}
