package splithttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPostPacketHonorsContextCancellation(t *testing.T) {
	// H2/H3 path
	ctx, cancel := context.WithCancel(context.Background())
	var sawCanceled bool
	dc := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "2",
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cancel()
				sawCanceled = req.Context().Err() != nil
				return nil, req.Context().Err()
			}),
		},
	}
	b := buf.New()
	_, _ = b.Write([]byte("hi"))
	err := dc.PostPacket(ctx, "https://example.com/", "sess", "0", buf.MultiBuffer{b})
	b.Release()
	if !errors.Is(err, context.Canceled) || !sawCanceled {
		t.Fatalf("H2 PostPacket err=%v sawCanceled=%v, want context.Canceled/true", err, sawCanceled)
	}

	// H1 dialUploadConn path
	ctx1, cancel1 := context.WithCancel(context.Background())
	var dialSawCanceled bool
	dc1 := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "1.1",
		dialUploadConn: func(dctx context.Context) (net.Conn, error) {
			cancel1()
			dialSawCanceled = dctx.Err() != nil
			return nil, dctx.Err()
		},
	}
	b1 := buf.New()
	_, _ = b1.Write([]byte("hi"))
	err1 := dc1.PostPacket(ctx1, "http://example.com/", "sess", "0", buf.MultiBuffer{b1})
	b1.Release()
	if !errors.Is(err1, context.Canceled) || !dialSawCanceled {
		t.Fatalf("H1 PostPacket err=%v dialSawCanceled=%v, want context.Canceled/true", err1, dialSawCanceled)
	}
}

func TestOpenStreamDuplicateGotConnNoRace(t *testing.T) {
	c1, c2 := gonet.Pipe()
	defer c1.Close()
	defer c2.Close()

	dc := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "2",
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				trace := httptrace.ContextClientTrace(req.Context())
				if trace != nil && trace.GotConn != nil {
					trace.GotConn(httptrace.GotConnInfo{Conn: c1})
					// Simulate retry invoking GotConn concurrently with OpenStream returning.
					go trace.GotConn(httptrace.GotConnInfo{Conn: c2})
				}
				return nil, errors.New("boom")
			}),
		},
	}
	rc, _, _, err := dc.OpenStream(context.Background(), "https://example.com/", "sess", nil, false)
	if err != nil {
		t.Fatalf("unexpected OpenStream err: %v", err)
	}
	if rc != nil {
		_ = rc.Close()
	}
	time.Sleep(10 * time.Millisecond)
}

func TestHTTPServerConnSetWriteDeadlineAfterClose(t *testing.T) {
	c := &httpServerConn{
		Instance: done.New(),
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetWriteDeadline(time.Now().Add(time.Second)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("SetWriteDeadline after Close() = %v, want io.ErrClosedPipe", err)
	}
}

func TestListenXHClosesListenerOnInvalidH2Params(t *testing.T) {
	probe, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := net.Port(probe.Addr().(*gonet.TCPAddr).Port)
	_ = probe.Close()

	settings := &internet.MemoryStreamConfig{
		ProtocolName: protocolName,
		ProtocolSettings: &Config{
			H2Params: json.RawMessage(`{invalid`),
		},
	}
	_, err = ListenXH(context.Background(), net.ParseAddress("127.0.0.1"), port, settings, func(stat.Connection) {})
	if err == nil {
		t.Fatal("expected error for invalid H2Params")
	}

	rebind, err := gonet.Listen("tcp", net.TCPDestination(net.ParseAddress("127.0.0.1"), port).NetAddr())
	if err != nil {
		t.Fatalf("listener leaked on invalid H2Params, rebind failed: %v", err)
	}
	_ = rebind.Close()
}

type closeCountingConn struct {
	net.Conn
	closed chan struct{}
}

func (c *closeCountingConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return c.Conn.Close()
}

func TestDefaultDialerClientH1PostPacketClosedDoesNotDial(t *testing.T) {
	dialCalled := false
	dc := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "1.1",
		dialUploadConn: func(context.Context) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("should not dial")
		},
	}
	_ = dc.Close()

	b := buf.New()
	_, _ = b.Write([]byte("hi"))
	defer b.Release()

	err := dc.PostPacket(context.Background(), "http://example.com/", "sess", "0", buf.MultiBuffer{b})
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("PostPacket on closed client err = %v, want io.ErrClosedPipe", err)
	}
	if dialCalled {
		t.Fatal("dialUploadConn should not be called on closed client")
	}
}

func TestDefaultDialerClientOpenStreamErrorDrainsH1Pool(t *testing.T) {
	c1, c2 := gonet.Pipe()
	defer c2.Close()
	cc := &closeCountingConn{Conn: c1, closed: make(chan struct{})}

	dc := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "1.1",
		uploadRawPool:   []*H1Conn{NewH1Conn(cc)},
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, errors.New("transport failed")
			}),
		},
	}

	rc, _, _, err := dc.OpenStream(context.Background(), "http://example.com/", "sess", nil, false)
	if err != nil {
		t.Fatalf("unexpected OpenStream err: %v", err)
	}
	if rc != nil {
		_ = rc.Close()
	}

	select {
	case <-cc.closed:
	case <-time.After(time.Second):
		t.Fatal("pooled H1 conn was not closed on OpenStream transport error")
	}
}

func TestDefaultDialerClientH2PostPacketClosePolicy(t *testing.T) {
	// Canceled caller ctx must NOT close the shared client.
	ctx, cancel := context.WithCancel(context.Background())
	dc := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "2",
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cancel()
				return nil, req.Context().Err()
			}),
		},
	}
	b := buf.New()
	_, _ = b.Write([]byte("hi"))

	if err := dc.PostPacket(ctx, "https://example.com/", "sess", "0", buf.MultiBuffer{b}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if dc.IsClosed() {
		t.Fatal("caller context cancellation must not close shared DefaultDialerClient")
	}

	// Transport error with live ctx MUST close the client.
	dc.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("connection reset")
	})
	b2 := buf.New()
	_, _ = b2.Write([]byte("hi2"))
	if err := dc.PostPacket(context.Background(), "https://example.com/", "sess", "1", buf.MultiBuffer{b2}); err == nil {
		t.Fatal("expected transport error")
	}
	if !dc.IsClosed() {
		t.Fatal("transport error with live ctx should close DefaultDialerClient")
	}

	// Closed client fast-fail must release payload buffers.
	b3 := buf.New()
	_, _ = b3.Write([]byte("leaked"))
	if err := dc.PostPacket(context.Background(), "https://example.com/", "sess", "2", buf.MultiBuffer{b3}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed PostPacket err = %v, want io.ErrClosedPipe", err)
	}
	if !b3.IsEmpty() {
		t.Fatal("PostPacket on closed client did not release payload buffer")
	}

	// Invalid request error must also release payload buffers.
	dcOpen := &DefaultDialerClient{
		transportConfig: &Config{},
		httpVersion:     "2",
		client:          &http.Client{},
	}
	b4 := buf.New()
	_, _ = b4.Write([]byte("bad-url"))
	if err := dcOpen.PostPacket(context.Background(), "http://[::1", "sess", "3", buf.MultiBuffer{b4}); err == nil {
		t.Fatal("expected invalid URL error")
	}
	if !b4.IsEmpty() {
		t.Fatal("PostPacket on request build error did not release payload buffer")
	}
}
