package outbound

import (
	"context"
	stdnet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type trackedConn struct {
	stdnet.Conn
	closed atomic.Bool
	open   *atomic.Int64
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.open.Add(-1)
	}
	return c.Conn.Close()
}

type fakePreDialer struct {
	dials atomic.Int64
	open  atomic.Int64
}

func (d *fakePreDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c1, c2 := stdnet.Pipe()
	_ = c2.Close()
	d.open.Add(1)
	return &trackedConn{Conn: c1, open: &d.open}, nil
}

func (d *fakePreDialer) DestIpAddress() net.IP { return nil }

func (d *fakePreDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func newTestPreHandler(testpre uint32) *Handler {
	ctx, stop := context.WithCancel(context.Background())
	return &Handler{
		ctx:     ctx,
		stop:    stop,
		testpre: testpre,
	}
}

func TestPreConnPoolCloseBeforeInitPreventsLaunch(t *testing.T) {
	h := newTestPreHandler(4)
	d := &fakePreDialer{}
	dest := net.TCPDestination(net.LocalHostIP, 443)

	if err := h.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if pool, preCtx, ok := h.ensurePreConnPool(d, dest); ok || pool != nil || preCtx != nil {
		t.Fatalf("ensurePreConnPool() after Close = (%v, %v, %v), want (nil, nil, false)", pool, preCtx, ok)
	}
	if got := d.dials.Load(); got != 0 {
		t.Fatalf("dials = %d, want 0 after Close before init", got)
	}
}

func TestPreConnPoolDoubleCloseAndContextDerivation(t *testing.T) {
	h := newTestPreHandler(2)
	d := &fakePreDialer{}
	dest := net.TCPDestination(net.LocalHostIP, 443)

	pool, preCtx, ok := h.ensurePreConnPool(d, dest)
	if !ok || pool == nil || preCtx == nil {
		t.Fatalf("ensurePreConnPool() = (%v, %v, %v), want active pool", pool, preCtx, ok)
	}

	deadline := time.Now().Add(time.Second)
	for d.dials.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	h.stop()
	select {
	case <-preCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("preCtx was not canceled when h.ctx was canceled")
	}

	var closeWG sync.WaitGroup
	for range 4 {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			if err := h.Close(); err != nil {
				t.Errorf("concurrent Close() error = %v", err)
			}
		}()
	}
	closeWG.Wait()

	if err := h.Close(); err != nil {
		t.Fatalf("sequential second Close() error = %v", err)
	}
	if got := d.open.Load(); got != 0 {
		t.Fatalf("leaked %d pooled connections after Close()", got)
	}
}

func TestPreConnPoolConcurrentInitAndClose(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 443)
	for range 50 {
		h := newTestPreHandler(4)
		d := &fakePreDialer{}
		start := make(chan struct{})
		var wg sync.WaitGroup

		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				h.ensurePreConnPool(d, dest)
			}()
		}
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_ = h.Close()
			}()
		}

		close(start)
		wg.Wait()

		if err := h.Close(); err != nil {
			t.Fatalf("final Close() error = %v", err)
		}
		if got := d.open.Load(); got != 0 {
			t.Fatalf("leaked %d pooled connections", got)
		}
	}
}

func TestPreConnPoolDoesNotBusyDialWhenFull(t *testing.T) {
	h := newTestPreHandler(2)
	d := &fakePreDialer{}
	dest := net.TCPDestination(net.LocalHostIP, 443)

	pool, preCtx, ok := h.ensurePreConnPool(d, dest)
	if !ok || pool == nil || preCtx == nil {
		t.Fatalf("ensurePreConnPool() = (%v, %v, %v), want active pool", pool, preCtx, ok)
	}

	deadline := time.Now().Add(time.Second)
	for len(pool) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(pool) != 2 {
		t.Fatalf("pool len = %d, want 2", len(pool))
	}

	// Each of the 2 workers sends 1 conn into the cap-2 pool, sleeps 200ms,
	// dials 1 more, and then blocks on send until a consumer pops or Close().
	// Wait past the initial 200ms cycle, then verify dialing stops completely.
	time.Sleep(250 * time.Millisecond)
	dialsAtSteady := d.dials.Load()
	time.Sleep(600 * time.Millisecond)
	dialsAfterWait := d.dials.Load()

	if dialsAfterWait != dialsAtSteady {
		t.Fatalf("idle full pool kept dialing: before=%d after=%d", dialsAtSteady, dialsAfterWait)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := d.open.Load(); got != 0 {
		t.Fatalf("leaked %d pooled connections after Close()", got)
	}
}

type assertOutboundsDialer struct {
	fakePreDialer
	sawOutbound atomic.Bool
}

func (d *assertOutboundsDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	if obs := session.OutboundsFromContext(ctx); len(obs) > 0 && obs[len(obs)-1].Target == dest {
		d.sawOutbound.Store(true)
	}
	return d.fakePreDialer.Dial(ctx, dest)
}

func TestPreConnWorkerAttachesSessionOutbounds(t *testing.T) {
	h := newTestPreHandler(1)
	d := &assertOutboundsDialer{}
	dest := net.TCPDestination(net.LocalHostIP, 443)

	pool, _, ok := h.ensurePreConnPool(d, dest)
	if !ok || pool == nil {
		t.Fatal("ensurePreConnPool() failed")
	}
	deadline := time.Now().Add(time.Second)
	for !d.sawOutbound.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	_ = h.Close()
	if !d.sawOutbound.Load() {
		t.Fatal("pre-connect worker dial context missing session.Outbounds")
	}
}
