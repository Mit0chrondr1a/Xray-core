package inbound

import (
	"context"
	"errors"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type runnableStubProxy struct {
	started   bool
	closed    bool
	processed bool
}

func (p *runnableStubProxy) Network() []net.Network { return []net.Network{net.Network_TCP} }
func (p *runnableStubProxy) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	p.processed = true
	return nil
}
func (p *runnableStubProxy) Start() error {
	p.started = true
	return nil
}
func (p *runnableStubProxy) Close() error {
	p.closed = true
	return nil
}

type stubWorker struct {
	startErr error
	started  bool
	closed   bool
	port     net.Port
	p        proxy.Inbound
}

func (w *stubWorker) Start() error {
	if w.startErr != nil {
		return w.startErr
	}
	w.started = true
	return nil
}

func (w *stubWorker) Close() error {
	w.closed = true
	return nil
}

func (w *stubWorker) Port() net.Port       { return w.port }
func (w *stubWorker) Proxy() proxy.Inbound { return w.p }

func TestAlwaysOnInboundHandlerStartRollback(t *testing.T) {
	p := &runnableStubProxy{}
	w0 := &stubWorker{port: 1000, p: p}
	w1 := &stubWorker{port: 1001, p: p}
	wantErr := errors.New("bind failed")
	w2 := &stubWorker{port: 1002, p: p, startErr: wantErr}
	w3 := &stubWorker{port: 1003, p: p}

	h := &AlwaysOnInboundHandler{
		proxy:   p,
		workers: []worker{w0, w1, w2, w3},
	}

	err := h.Start()
	if !errors.Is(err, wantErr) {
		t.Fatalf("Start() error = %v, want %v", err, wantErr)
	}
	if !p.started || !p.closed {
		t.Fatalf("runnable proxy started=%v closed=%v, want true/true", p.started, p.closed)
	}
	if !w0.started || !w0.closed {
		t.Fatalf("w0 started=%v closed=%v, want true/true", w0.started, w0.closed)
	}
	if !w1.started || !w1.closed {
		t.Fatalf("w1 started=%v closed=%v, want true/true", w1.started, w1.closed)
	}
	if w2.started || w2.closed {
		t.Fatalf("w2 started=%v closed=%v, want false/false", w2.started, w2.closed)
	}
	if w3.started || w3.closed {
		t.Fatalf("w3 started=%v closed=%v, want false/false", w3.started, w3.closed)
	}
}

type localAddrConn struct {
	gonet.Conn
	local  gonet.Addr
	remote gonet.Addr
}

func (c *localAddrConn) LocalAddr() gonet.Addr  { return c.local }
func (c *localAddrConn) RemoteAddr() gonet.Addr { return c.remote }

func TestTCPWorkerCallbackLoopbackWithoutHub(t *testing.T) {
	c1, c2 := gonet.Pipe()
	defer c2.Close()

	p := &runnableStubProxy{}
	w := &tcpWorker{
		address:      net.ParseAddress("127.0.0.1"),
		port:         net.Port(12345),
		proxy:        p,
		recvOrigDest: true,
		stream: &internet.MemoryStreamConfig{
			SocketSettings: &internet.SocketConfig{
				Tproxy: internet.SocketConfig_TProxy,
			},
		},
		hub: nil, // Simulate connection accepted before w.hub assignment completes.
		ctx: context.Background(),
	}

	// Same IP and port as worker -> must be rejected as loopback without dereferencing w.hub.
	w.callback(&localAddrConn{
		Conn:   c1,
		local:  &gonet.TCPAddr{IP: gonet.ParseIP("127.0.0.1"), Port: 12345},
		remote: &gonet.TCPAddr{IP: gonet.ParseIP("127.0.0.1"), Port: 54321},
	})
	if p.processed {
		t.Fatal("expected loopback connection to be rejected without calling proxy.Process")
	}
}
