package http

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// A malformed upstream response containing a bare '\n' before the real
// status line used to crash readResponseAndHandle100Continue: the first
// ReadSlice('\n') returns fewer than 4 bytes, and slicing
// ResponseHeader1xx[len(ResponseHeader1xx)-4:] panicked with a negative
// index instead of returning an error.
func TestReadResponseAndHandle100ContinueDoesNotPanicOnEarlyNewline(t *testing.T) {
	payload := "X\nHTTP/1.1 100 Continue\r\n\r\n" + strings.Repeat("A", 40)
	r := bufio.NewReader(bytes.NewReader([]byte(payload)))
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Must not panic; a parse error for the garbage trailing bytes is fine.
	_, _ = readResponseAndHandle100Continue(r, req, io.Discard)
}

func TestReadResponseAndHandle100ContinueForwardsAndParsesFinalResponse(t *testing.T) {
	payload := "HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
	r := bufio.NewReader(iotest.OneByteReader(bytes.NewReader([]byte(payload))))
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}

	var forwarded bytes.Buffer
	resp, err := readResponseAndHandle100Continue(r, req, &forwarded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if !strings.Contains(forwarded.String(), "100 Continue") {
		t.Fatalf("expected 1xx response to be forwarded, got %q", forwarded.String())
	}
}

type captureDispatcher struct {
	payload []byte
	done    chan struct{}
}

func (d *captureDispatcher) Type() interface{} { return nil }
func (d *captureDispatcher) Start() error      { return nil }
func (d *captureDispatcher) Close() error      { return nil }
func (d *captureDispatcher) Dispatch(_ context.Context, _ net.Destination) (*transport.Link, error) {
	return nil, nil
}
func (d *captureDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	mb, err := link.Reader.ReadMultiBuffer()
	if err == nil {
		d.payload = make([]byte, mb.Len())
		mb.Copy(d.payload)
		buf.ReleaseMulti(mb)
	}
	close(d.done)
	return nil
}

func TestProcessWithFirstbytePreservesEarlyData(t *testing.T) {
	c1, c2 := gonet.Pipe()
	defer c1.Close()
	defer c2.Close()

	paddingHdr := "X-Pad: " + strings.Repeat("p", 9000) + "\r\n\r\n"
	earlyBody := "EARLY-PAYLOAD-12345"
	fullReq := "ONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n" + paddingHdr + earlyBody

	go func() {
		_, _ = c2.Write([]byte(fullReq))
		_, _ = io.Copy(io.Discard, c2)
	}()

	pm, err := policy.New(context.Background(), &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()

	disp := &captureDispatcher{done: make(chan struct{})}
	s := &Server{config: &ServerConfig{}, policyManager: pm}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Source: net.TCPDestination(net.LocalHostIP, 1234),
	})
	if err := s.ProcessWithFirstbyte(ctx, net.Network_TCP, &stat.CounterConnection{Connection: c1}, disp, 'C'); err != nil {
		t.Fatalf("ProcessWithFirstbyte error = %v", err)
	}
	<-disp.done
	if string(disp.payload) != earlyBody {
		t.Fatalf("captured early data = %q, want %q", string(disp.payload), earlyBody)
	}
}

type h2TestDialer struct {
	tlsCfg *gotls.Config
}

func (d *h2TestDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	raw, err := (&gonet.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	return tls.Client(raw, d.tlsCfg), nil
}
func (d *h2TestDialer) DestIpAddress() net.IP { return nil }
func (d *h2TestDialer) SetOutboundGateway(context.Context, *session.Outbound) {
}

func TestHTTP2ConnectFailureKeepsSharedConnAndAvoidsUAF(t *testing.T) {
	var stream1Done sync.WaitGroup
	stream1Done.Add(1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "allow.example:443" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			buf := make([]byte, 5)
			_, _ = io.ReadFull(r.Body, buf)
			_, _ = w.Write([]byte("pong"))
			w.(http.Flusher).Flush()
			stream1Done.Done()
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cliTLS := &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "example.com"}

	addr := srv.Listener.Addr().(*gonet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{
		server: &protocol.ServerSpec{Destination: dest},
	}
	defer client.Close()
	dialer := &h2TestDialer{tlsCfg: cliTLS}

	c1, err := client.setUpHTTPTunnel(context.Background(), dest, "allow.example:443", nil, dialer, nil, []byte("ping1"), 0)
	if err != nil {
		t.Fatalf("stream1 setUpHTTPTunnel error = %v", err)
	}
	defer c1.Close()

	// Rejected stream with large payload must not UAF, leak writer goroutine, or close c1.
	if c2, err := client.setUpHTTPTunnel(context.Background(), dest, "deny.example:443", nil, dialer, nil, bytes.Repeat([]byte("x"), 16), 0); err == nil {
		c2.Close()
		t.Fatal("expected error for 403 CONNECT")
	}

	reply := make([]byte, 4)
	if _, err := io.ReadFull(c1, reply); err != nil {
		t.Fatalf("sibling H2 stream1 died after stream2 error: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("stream1 reply = %q, want pong", string(reply))
	}
	stream1Done.Wait()
}

func TestHTTP2TunnelSurvivesPastHandshakeTimeoutAndHTTP1EnforcesIt(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		b := make([]byte, 5)
		_, _ = io.ReadFull(r.Body, b)
		_, _ = w.Write([]byte("live"))
		w.(http.Flusher).Flush()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cliTLS := &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "example.com"}
	addr := srv.Listener.Addr().(*gonet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{server: &protocol.ServerSpec{Destination: dest}}
	defer client.Close()

	c1, err := client.setUpHTTPTunnel(context.Background(), dest, "h2.example:443", nil, &h2TestDialer{tlsCfg: cliTLS}, nil, []byte("hello"), 50*time.Millisecond)
	if err != nil {
		t.Fatalf("setUpHTTPTunnel error = %v", err)
	}
	defer c1.Close()

	time.Sleep(80 * time.Millisecond)
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c1, reply); err != nil {
		t.Fatalf("H2 tunnel died after handshake timeout elapsed: %v", err)
	}
	if string(reply) != "live" {
		t.Fatalf("reply = %q, want live", string(reply))
	}

	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(300 * time.Millisecond)
	}()

	stalledAddr := ln.Addr().(*gonet.TCPAddr)
	stalledDest := net.TCPDestination(net.IPAddress(stalledAddr.IP), net.Port(stalledAddr.Port))
	start := time.Now()
	if c, err := client.setUpHTTPTunnel(context.Background(), stalledDest, "h1.example:443", nil, &h2TestDialer{}, nil, nil, 40*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("expected HTTP/1.1 handshake timeout error")
	} else if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("HTTP/1.1 handshake took %v, expected <= 250ms timeout", elapsed)
	}
}

func TestReadResponseAndHandle100ContinueMultipleAndWriteError(t *testing.T) {
	payload := "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n" +
		"HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	r := bufio.NewReader(bytes.NewReader([]byte(payload)))
	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	var forwarded bytes.Buffer
	resp, err := readResponseAndHandle100Continue(r, req, &forwarded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(forwarded.String(), "103 Early Hints") || !strings.Contains(forwarded.String(), "100 Continue") {
		t.Fatalf("expected both 1xx responses forwarded, got %q", forwarded.String())
	}

	// Write error during 1xx forwarding must be returned.
	r2 := bufio.NewReader(bytes.NewReader([]byte(payload)))
	wantErr := errors.New("write failed")
	if _, err := readResponseAndHandle100Continue(r2, req, errWriter{err: wantErr}); !errors.Is(err, wantErr) {
		t.Fatalf("expected write error %v, got %v", wantErr, err)
	}
}

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

type errorLinkDispatcher struct{}

func (errorLinkDispatcher) Type() interface{} { return nil }
func (errorLinkDispatcher) Start() error      { return nil }
func (errorLinkDispatcher) Close() error      { return nil }
func (errorLinkDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	return &transport.Link{
		Reader: buf.NewReader(bytes.NewReader(nil)), // Immediate EOF -> upstream read error -> 503
		Writer: buf.Discard,
	}, nil
}
func (errorLinkDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

type fixedRespDispatcher struct{ resp string }

func (fixedRespDispatcher) Type() interface{} { return nil }
func (fixedRespDispatcher) Start() error      { return nil }
func (fixedRespDispatcher) Close() error      { return nil }
func (d fixedRespDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	return &transport.Link{
		Reader: buf.NewReader(strings.NewReader(d.resp)),
		Writer: buf.Discard,
	}, nil
}
func (fixedRespDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func TestHandlePlainHTTP503AndKeepAliveHeaders(t *testing.T) {
	pm, err := policy.New(context.Background(), &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	s := &Server{config: &ServerConfig{}, policyManager: pm}
	dest := net.TCPDestination(net.DomainAddress("example.com"), 80)

	// 503 branch must return nil (not errWaitAnother).
	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	var out503 bytes.Buffer
	if err := s.handlePlainHTTP(context.Background(), req, &out503, dest, errorLinkDispatcher{}, true); err != nil {
		t.Fatalf("503 handlePlainHTTP returned %v, want nil", err)
	}
	if !strings.Contains(out503.String(), "503 Service Unavailable") {
		t.Fatalf("expected 503 response, got %q", out503.String())
	}

	// keepAlive=false must emit Connection: close / Proxy-Connection: close even when ContentLength >= 0.
	req2, _ := http.NewRequest("GET", "http://example.com/", nil)
	var outClose bytes.Buffer
	disp := fixedRespDispatcher{resp: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}
	if err := s.handlePlainHTTP(context.Background(), req2, &outClose, dest, disp, false); err != nil {
		t.Fatalf("close handlePlainHTTP returned %v, want nil", err)
	}
	if !strings.Contains(outClose.String(), "Connection: close") || !strings.Contains(outClose.String(), "Proxy-Connection: close") {
		t.Fatalf("expected close headers, got %q", outClose.String())
	}
}

type trackingConn struct {
	gonet.Conn
	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
}

func (c *trackingConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
	})
	return c.Conn.Close()
}

type trackingH2Dialer struct {
	tlsCfg *gotls.Config
	delay  time.Duration
	dials  atomic.Int32
	mu     sync.Mutex
	conns  []*trackingConn
}

func (d *trackingH2Dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	raw, err := (&gonet.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	tc := &trackingConn{Conn: raw, closedCh: make(chan struct{})}
	d.mu.Lock()
	d.conns = append(d.conns, tc)
	d.mu.Unlock()
	return tls.Client(tc, d.tlsCfg), nil
}
func (d *trackingH2Dialer) DestIpAddress() net.IP                      { return nil }
func (d *trackingH2Dialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func TestHTTP2ConnDeadlinesDoNotAffectSiblingStream(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(flushWriter{w}, r.Body)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cliTLS := &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "example.com"}
	addr := srv.Listener.Addr().(*gonet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{server: &protocol.ServerSpec{Destination: dest}}
	defer client.Close()
	dialer := &h2TestDialer{tlsCfg: cliTLS}

	c1, err := client.setUpHTTPTunnel(context.Background(), dest, "s1.example:443", nil, dialer, nil, []byte("a"), 0)
	if err != nil {
		t.Fatalf("c1 error = %v", err)
	}
	defer c1.Close()

	c2, err := client.setUpHTTPTunnel(context.Background(), dest, "s2.example:443", nil, dialer, nil, []byte("b"), 0)
	if err != nil {
		t.Fatalf("c2 error = %v", err)
	}
	defer c2.Close()

	past := time.Now().Add(-time.Second)
	_ = c1.SetDeadline(past)
	_ = c1.SetReadDeadline(past)
	_ = c1.SetWriteDeadline(past)

	if _, err := c2.Write([]byte("hello")); err != nil {
		t.Fatalf("c2.Write failed after c1 deadlines: %v", err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(c2, got); err != nil {
		t.Fatalf("c2.Read failed after c1 deadlines: %v", err)
	}
	if string(got) != "bhello" {
		t.Fatalf("c2 reply = %q, want bhello", string(got))
	}
}

type flushWriter struct{ http.ResponseWriter }

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.ResponseWriter.Write(p)
	fw.ResponseWriter.(http.Flusher).Flush()
	return n, err
}

func TestHTTP2ConcurrentColdDialsCoalesceAndCloseCleansAll(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		b := make([]byte, 4)
		_, _ = io.ReadFull(r.Body, b)
		_, _ = w.Write(b)
		w.(http.Flusher).Flush()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cliTLS := &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "example.com"}
	addr := srv.Listener.Addr().(*gonet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{server: &protocol.ServerSpec{Destination: dest}}
	dialer := &trackingH2Dialer{tlsCfg: cliTLS, delay: 25 * time.Millisecond}

	const n = 8
	conns := make([]gonet.Conn, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			conns[idx], errs[idx] = client.setUpHTTPTunnel(context.Background(), dest, "coal.example:443", nil, dialer, nil, []byte("ping"), 0)
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("tunnel[%d] error = %v", i, err)
		}
		reply := make([]byte, 4)
		if _, err := io.ReadFull(conns[i], reply); err != nil {
			t.Fatalf("tunnel[%d] read error = %v", i, err)
		}
		if string(reply) != "ping" {
			t.Fatalf("tunnel[%d] reply = %q, want ping", i, string(reply))
		}
		_ = conns[i].Close()
	}

	if got := dialer.dials.Load(); got != 1 {
		t.Fatalf("cold concurrent dials = %d, want 1", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close error = %v", err)
	}
	dialer.mu.Lock()
	tracked := append([]*trackingConn(nil), dialer.conns...)
	dialer.mu.Unlock()
	for i, tc := range tracked {
		select {
		case <-tc.closedCh:
		case <-time.After(time.Second):
			t.Fatalf("tracked conn[%d] was not closed by client.Close()", i)
		}
	}
}

func TestHTTP2MaxConcurrentStreamsReplacementKeepsActiveAndClosesOnDrain(t *testing.T) {
	release1 := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if r.Host == "first.example:443" {
			<-release1
			_, _ = w.Write([]byte("one"))
			w.(http.Flusher).Flush()
			return
		}
		_, _ = w.Write([]byte("two"))
		w.(http.Flusher).Flush()
	}))
	if err := http2.ConfigureServer(srv.Config, &http2.Server{MaxConcurrentStreams: 1}); err != nil {
		t.Fatal(err)
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cliTLS := &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "example.com"}
	addr := srv.Listener.Addr().(*gonet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{server: &protocol.ServerSpec{Destination: dest}}
	defer client.Close()
	dialer := &trackingH2Dialer{tlsCfg: cliTLS}

	c1, err := client.setUpHTTPTunnel(context.Background(), dest, "first.example:443", nil, dialer, nil, []byte("1"), 0)
	if err != nil {
		t.Fatalf("c1 error = %v", err)
	}

	// Wait briefly for the server SETTINGS frame (MaxConcurrentStreams=1) to reach the client.
	time.Sleep(30 * time.Millisecond)

	c2, err := client.setUpHTTPTunnel(context.Background(), dest, "second.example:443", nil, dialer, nil, []byte("2"), 0)
	if err != nil {
		t.Fatalf("c2 error = %v", err)
	}
	defer c2.Close()

	r2 := make([]byte, 3)
	if _, err := io.ReadFull(c2, r2); err != nil || string(r2) != "two" {
		t.Fatalf("c2 read = (%q, %v), want (two, nil)", string(r2), err)
	}

	// c1 must remain open and finish cleanly even though conn #1 was retired and replaced.
	close(release1)
	r1 := make([]byte, 3)
	if _, err := io.ReadFull(c1, r1); err != nil || string(r1) != "one" {
		t.Fatalf("c1 read = (%q, %v), want (one, nil)", string(r1), err)
	}

	dialer.mu.Lock()
	var firstConn *trackingConn
	if len(dialer.conns) > 0 {
		firstConn = dialer.conns[0]
	}
	dialer.mu.Unlock()
	if firstConn == nil {
		t.Fatal("expected at least one dialed connection")
	}

	_ = c1.Close()
	if dialer.dials.Load() >= 2 {
		select {
		case <-firstConn.closedCh:
		case <-time.After(time.Second):
			t.Fatal("retired conn #1 was not closed after its last active stream drained")
		}
	}
}

