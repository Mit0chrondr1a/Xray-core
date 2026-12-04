package tcp

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

type testWrappedConn struct {
	net.Conn
	closeCount atomic.Int32
	closedCh   chan struct{}
}

func newTestWrappedConn(conn net.Conn) *testWrappedConn {
	return &testWrappedConn{
		Conn:     conn,
		closedCh: make(chan struct{}),
	}
}

func (c *testWrappedConn) Close() error {
	if c.closeCount.Add(1) == 1 {
		close(c.closedCh)
	}
	return c.Conn.Close()
}

type testWrappingAuthenticator struct {
	wrapped chan *testWrappedConn
}

func (a *testWrappingAuthenticator) Client(conn net.Conn) net.Conn {
	return conn
}

func (a *testWrappingAuthenticator) Server(conn net.Conn) net.Conn {
	w := newTestWrappedConn(conn)
	select {
	case a.wrapped <- w:
	default:
	}
	return w
}

func TestVuln_CWE_362_PanicHandlerClosesSharedConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	auth := &testWrappingAuthenticator{wrapped: make(chan *testWrappedConn, 1)}
	panicHit := make(chan struct{}, 1)
	v := &Listener{
		listener:      ln,
		connSemaphore: make(chan struct{}, 1),
		authConfig:    auth,
		addConn: func(stat.Connection) {
			select {
			case panicHit <- struct{}{}:
			default:
			}
			panic("test panic")
		},
	}
	go v.keepAccepting()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var wrapped *testWrappedConn
	select {
	case wrapped = <-auth.wrapped:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for wrapped connection")
	}

	select {
	case <-panicHit:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for addConn panic path")
	}

	select {
	case <-wrapped.closedCh:
	case <-time.After(time.Second):
		t.Fatal("wrapped connection was not closed by panic handler")
	}
}

func TestVuln_CWE_404_TLSWrapperLeakOnHandshakePanic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	auth := &testWrappingAuthenticator{wrapped: make(chan *testWrappedConn, 1)}
	v := &Listener{
		listener:      ln,
		connSemaphore: make(chan struct{}, 1),
		authConfig:    auth,
		addConn: func(stat.Connection) {
			panic("panic after wrapper assignment")
		},
	}
	go v.keepAccepting()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var wrapped *testWrappedConn
	select {
	case wrapped = <-auth.wrapped:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for wrapped connection")
	}

	select {
	case <-wrapped.closedCh:
	case <-time.After(time.Second):
		t.Fatal("wrapped connection was not closed on panic")
	}

	if got := wrapped.closeCount.Load(); got != 1 {
		t.Fatalf("wrapped connection close count = %d, want 1", got)
	}
}
