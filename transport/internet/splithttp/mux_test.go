package splithttp_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	. "github.com/xtls/xray-core/transport/internet/splithttp"
)

type fakeRoundTripper struct{}

func (f *fakeRoundTripper) IsClosed() bool {
	return false
}

func TestMaxConnections(t *testing.T) {
	xmuxConfig := &XmuxConfig{
		MaxConnections: &RangeConfig{From: 4, To: 4},
	}

	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		return &fakeRoundTripper{}
	})

	xmuxClients := make(map[interface{}]struct{})
	for i := 0; i < 8; i++ {
		xmuxClients[xmuxManager.GetXmuxClient(context.Background())] = struct{}{}
	}

	if len(xmuxClients) != 4 {
		t.Error("did not get 4 distinct clients, got ", len(xmuxClients))
	}
}

func TestCMaxReuseTimes(t *testing.T) {
	xmuxConfig := &XmuxConfig{
		CMaxReuseTimes: &RangeConfig{From: 2, To: 2},
	}

	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		return &fakeRoundTripper{}
	})

	xmuxClients := make(map[interface{}]struct{})
	for i := 0; i < 64; i++ {
		xmuxClients[xmuxManager.GetXmuxClient(context.Background())] = struct{}{}
	}

	if len(xmuxClients) != 32 {
		t.Error("did not get 32 distinct clients, got ", len(xmuxClients))
	}
}

func TestMaxConcurrency(t *testing.T) {
	xmuxConfig := &XmuxConfig{
		MaxConcurrency: &RangeConfig{From: 2, To: 2},
	}

	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		return &fakeRoundTripper{}
	})

	xmuxClients := make(map[interface{}]struct{})
	for i := 0; i < 64; i++ {
		xmuxClient := xmuxManager.GetXmuxClient(context.Background())
		xmuxClient.AddRunning()
		xmuxClients[xmuxClient] = struct{}{}
	}

	if len(xmuxClients) != 32 {
		t.Error("did not get 32 distinct clients, got ", len(xmuxClients))
	}
}

func TestDefault(t *testing.T) {
	xmuxConfig := &XmuxConfig{}

	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		return &fakeRoundTripper{}
	})

	xmuxClients := make(map[interface{}]struct{})
	for i := 0; i < 64; i++ {
		xmuxClient := xmuxManager.GetXmuxClient(context.Background())
		xmuxClient.AddRunning()
		xmuxClients[xmuxClient] = struct{}{}
	}

	if len(xmuxClients) != 1 {
		t.Error("did not get 1 distinct clients, got ", len(xmuxClients))
	}
}

func TestGetExistingXmuxClient(t *testing.T) {
	xmuxConfig := &XmuxConfig{
		MaxConnections: &RangeConfig{From: 2, To: 2},
	}

	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		return &fakeRoundTripper{}
	})

	if xmuxManager.GetExistingXmuxClient(context.Background()) != nil {
		t.Error("got a client without creating one")
	}
	xmuxClient := xmuxManager.GetXmuxClient(context.Background())
	for i := 0; i < 4; i++ {
		if xmuxManager.GetExistingXmuxClient(context.Background()) != xmuxClient {
			t.Error("did not reuse the existing client")
		}
	}
}

type closeTrackingXmuxConn struct {
	closed     atomic.Bool
	closeCalls atomic.Int32
}

func (c *closeTrackingXmuxConn) IsClosed() bool {
	return c.closed.Load()
}

func (c *closeTrackingXmuxConn) Close() error {
	c.closed.Store(true)
	c.closeCalls.Add(1)
	return nil
}

func TestAcquireXmuxClientPreventsEvictionBeforeUse(t *testing.T) {
	xmuxConfig := &XmuxConfig{
		CMaxReuseTimes: &RangeConfig{From: 1, To: 1},
	}
	var conns []*closeTrackingXmuxConn
	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		c := &closeTrackingXmuxConn{}
		conns = append(conns, c)
		return c
	})

	c1 := xmuxManager.AcquireXmuxClient(context.Background())
	c2 := xmuxManager.AcquireXmuxClient(context.Background())
	if c1 == c2 {
		t.Fatal("expected distinct clients for CMaxReuseTimes == 1")
	}
	conn1 := c1.XmuxConn.(*closeTrackingXmuxConn)
	if conn1.closeCalls.Load() != 0 {
		t.Fatalf("first conn closed while still leased: closeCalls=%d", conn1.closeCalls.Load())
	}

	c1.DoneRunning()
	if conn1.closeCalls.Load() != 1 {
		t.Fatalf("first conn closeCalls = %d, want 1", conn1.closeCalls.Load())
	}
	c2.DoneRunning()
	xmuxManager.CloseAll()
	if conn1.closeCalls.Load() != 1 {
		t.Fatalf("first conn closeCalls after CloseAll = %d, want 1", conn1.closeCalls.Load())
	}
	if c2.XmuxConn.(*closeTrackingXmuxConn).closeCalls.Load() != 1 {
		t.Fatalf("second conn closeCalls = %d, want 1", c2.XmuxConn.(*closeTrackingXmuxConn).closeCalls.Load())
	}
}

func TestXmuxClientConcurrentDoneRunningAndCloseAllSingleClose(t *testing.T) {
	for range 50 {
		conn := &closeTrackingXmuxConn{}
		mgr := NewXmuxManager(&XmuxConfig{}, func() XmuxConn { return conn })
		c := mgr.AcquireXmuxClient(context.Background())

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.DoneRunning()
		}()
		go func() {
			defer wg.Done()
			mgr.CloseAll()
		}()
		wg.Wait()

		if got := conn.closeCalls.Load(); got != 1 {
			t.Fatalf("closeCalls = %d, want 1", got)
		}
	}
}

func TestSelectAndAddXmuxClient(t *testing.T) {
	mgr := NewXmuxManager(&XmuxConfig{
		MaxConnections: &RangeConfig{From: 2, To: 2},
		MaxConcurrency: &RangeConfig{From: 1, To: 1},
	}, nil)

	c, needCreate := mgr.SelectXmuxClient(context.Background())
	if !needCreate || c != nil {
		t.Fatalf("empty pool: got (%v, %v), want (nil, true)", c, needCreate)
	}

	first := mgr.AddXmuxClient(&fakeRoundTripper{})
	c, needCreate = mgr.SelectXmuxClient(context.Background())
	if !needCreate || c != nil {
		t.Fatalf("below maxConnections: got (%v, %v), want (nil, true)", c, needCreate)
	}

	second := mgr.AddXmuxClient(&fakeRoundTripper{})
	c, needCreate = mgr.SelectXmuxClient(context.Background())
	if needCreate || (c != first && c != second) {
		t.Fatalf("at maxConnections: got (%v, %v), want existing client", c, needCreate)
	}

	first.AddRunning()
	second.AddRunning()
	c, needCreate = mgr.SelectXmuxClient(context.Background())
	if !needCreate || c != nil {
		t.Fatalf("concurrency hit: got (%v, %v), want (nil, true)", c, needCreate)
	}
}
