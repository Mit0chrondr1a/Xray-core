package masque

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func newTestClient(dial func(context.Context, internet.Dialer) (*tunnel, error)) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		ctx:     ctx,
		cancel:  cancel,
		dialFn:  dial,
		tunnels: make(map[*tunnel]struct{}),
	}
	c.xmux = splithttp.NewXmuxManager(&splithttp.XmuxConfig{
		MaxConnections: &splithttp.RangeConfig{From: 3, To: 3},
	}, nil)
	return c
}

func TestGetTunnelFallsBack(t *testing.T) {
	refused := errors.New("refused")
	healthy := &tunnel{done: make(chan struct{})}
	dials := 0
	c := newTestClient(func(context.Context, internet.Dialer) (*tunnel, error) {
		if dials++; dials == 1 {
			return healthy, nil
		}
		return nil, refused
	})
	for i := 0; i < 5; i++ {
		if _, got, err := c.getTunnel(context.Background(), nil); err != nil || got != healthy {
			t.Fatalf("flow %d: got %p, %v instead of the healthy tunnel", i, got, err)
		}
	}
	if dials != 2 {
		t.Errorf("dialed %d times, a failed tunnel should not be retried within %v", dials, retryInterval)
	}
}

func TestGetTunnelFailsWithoutTunnels(t *testing.T) {
	refused := errors.New("refused")
	c := newTestClient(func(context.Context, internet.Dialer) (*tunnel, error) {
		return nil, refused
	})
	for i := 0; i < 2; i++ {
		if _, _, err := c.getTunnel(context.Background(), nil); err != refused {
			t.Fatalf("flow %d: got %v instead of %v", i, err, refused)
		}
	}
}

func TestGetTunnelReusesHealthyDuringSlowDial(t *testing.T) {
	healthy := &tunnel{done: make(chan struct{})}
	second := &tunnel{done: make(chan struct{})}
	dial2Started := make(chan struct{})
	releaseDial2 := make(chan struct{})
	var mu sync.Mutex
	dials := 0

	c := newTestClient(func(context.Context, internet.Dialer) (*tunnel, error) {
		mu.Lock()
		dials++
		n := dials
		mu.Unlock()
		if n == 1 {
			return healthy, nil
		}
		close(dial2Started)
		<-releaseDial2
		return second, nil
	})

	if _, got, err := c.getTunnel(context.Background(), nil); err != nil || got != healthy {
		t.Fatalf("flow 1: got %p, %v", got, err)
	}

	flow2Done := make(chan *tunnel, 1)
	go func() {
		_, got, err := c.getTunnel(context.Background(), nil)
		if err != nil {
			t.Errorf("flow 2 failed: %v", err)
			flow2Done <- nil
			return
		}
		flow2Done <- got
	}()
	<-dial2Started

	reused := make(chan *tunnel, 1)
	go func() {
		_, got, err := c.getTunnel(context.Background(), nil)
		if err != nil {
			t.Errorf("flow 3 failed: %v", err)
			reused <- nil
			return
		}
		reused <- got
	}()

	select {
	case got := <-reused:
		if got != healthy {
			t.Fatalf("flow 3 got %p, want healthy %p", got, healthy)
		}
	case <-time.After(time.Second):
		t.Fatal("flow 3 blocked on slow concurrent dial instead of reusing healthy tunnel")
	}

	close(releaseDial2)
	if got := <-flow2Done; got != second {
		t.Fatalf("flow 2 got %p, want second %p", got, second)
	}
}

type writeErrConn struct {
	*fakeTunnelConn
	writeFn func([]byte) (int, error)
}

func (c *writeErrConn) Write(b []byte) (int, error) {
	return c.writeFn(b)
}

type blockingWriteDevice struct {
	*fakeDevice
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (d *blockingWriteDevice) Write(bufs [][]byte, offset int) (int, error) {
	d.once.Do(func() { close(d.started) })
	<-d.release
	return d.fakeDevice.Write(bufs, offset)
}

func TestTunnelWriteErrorClosesTunnel(t *testing.T) {
	dev := &fakeDevice{reads: make(chan []byte, 4)}
	conn := &writeErrConn{
		fakeTunnelConn: newFakeTunnelConn(),
		writeFn: func([]byte) (int, error) {
			return 0, errors.New("write failed")
		},
	}
	tun := &tunnel{
		conn:  conn,
		dev:   dev,
		ptbCh: make(chan []byte, ptbQueueSize),
		done:  make(chan struct{}),
	}
	go tun.writeToTunnel()
	dev.reads <- []byte("packet")

	select {
	case <-tun.done:
	case <-time.After(time.Second):
		t.Fatal("tunnel was not closed on fatal write error")
	}
	if !conn.isClosed() {
		t.Fatal("underlying tunnel conn was not closed")
	}
}

func TestTunnelPTBBounded(t *testing.T) {
	dev := &blockingWriteDevice{
		fakeDevice: &fakeDevice{reads: make(chan []byte, 64)},
		started:    make(chan struct{}),
		release:    make(chan struct{}),
	}
	var writes atomicInt
	conn := &writeErrConn{
		fakeTunnelConn: newFakeTunnelConn(),
		writeFn: func([]byte) (int, error) {
			n := writes.inc()
			return 0, &masque.PacketTooBigError{ICMP: []byte{byte(n)}}
		},
	}
	tun := &tunnel{
		conn:  conn,
		dev:   dev,
		ptbCh: make(chan []byte, ptbQueueSize),
		done:  make(chan struct{}),
	}
	ptbDone := make(chan struct{})
	go tun.writeToTunnel()
	go func() {
		defer close(ptbDone)
		tun.writePTB()
	}()

	const total = ptbQueueSize*2 + 8
	for range total {
		dev.reads <- []byte("big")
	}
	<-dev.started

	deadline := time.Now().Add(time.Second)
	for writes.load() < total && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := writes.load(); got != total {
		close(dev.release)
		tun.close()
		t.Fatalf("writeToTunnel processed %d/%d packets while PTB dev.Write was stalled", got, total)
	}

	close(dev.release)
	deadline = time.Now().Add(time.Second)
	for len(dev.packets()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	pkts := dev.packets()
	if len(pkts) == 0 || !bytes.Equal(pkts[0], []byte{1}) {
		tun.close()
		t.Fatalf("expected queued PTB ICMP packet to be delivered, got %v", pkts)
	}

	tun.close()
	select {
	case <-ptbDone:
	case <-time.After(time.Second):
		t.Fatal("writePTB goroutine did not exit on tunnel close")
	}
}

type atomicInt struct {
	mu sync.Mutex
	v  int
}

func (a *atomicInt) inc() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.v++
	return a.v
}

func (a *atomicInt) load() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.v
}
