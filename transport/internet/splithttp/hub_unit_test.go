package splithttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// --- httpServerConn.Write: safe Flusher assertion (M6 fix validation) ---

// nonFlushingWriter implements http.ResponseWriter but NOT http.Flusher.
// Before the M6 fix, httpServerConn.Write would panic on this.
type nonFlushingWriter struct {
	written []byte
	header  http.Header
}

func (w *nonFlushingWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *nonFlushingWriter) Write(b []byte) (int, error) {
	w.written = append(w.written, b...)
	return len(b), nil
}

func (w *nonFlushingWriter) WriteHeader(int) {}

// flushTrackingWriter implements both http.ResponseWriter and http.Flusher.
type flushTrackingWriter struct {
	nonFlushingWriter
	flushed bool
}

func (w *flushTrackingWriter) Flush() {
	w.flushed = true
}

func TestHttpServerConn_Write_WithFlusher_Flushes(t *testing.T) {
	w := &flushTrackingWriter{}
	sc := &httpServerConn{
		Instance:       done.New(),
		Reader:         nil,
		ResponseWriter: w,
	}

	n, err := sc.Write([]byte("hello"))
	if err != nil {
		t.Fatal("write error:", err)
	}
	if n != 5 {
		t.Fatalf("expected n=5, got %d", n)
	}
	if !w.flushed {
		t.Fatal("expected Flush() to be called")
	}
	if string(w.written) != "hello" {
		t.Fatalf("expected written 'hello', got %q", string(w.written))
	}
}

func TestHttpServerConn_Write_WithoutFlusher_NoPanic(t *testing.T) {
	w := &nonFlushingWriter{}
	sc := &httpServerConn{
		Instance:       done.New(),
		Reader:         nil,
		ResponseWriter: w,
	}

	// Before M6 fix, this would panic with type assertion failure
	n, err := sc.Write([]byte("safe"))
	if err != nil {
		t.Fatal("write error:", err)
	}
	if n != 4 {
		t.Fatalf("expected n=4, got %d", n)
	}
	if string(w.written) != "safe" {
		t.Fatalf("expected written 'safe', got %q", string(w.written))
	}
}

func TestHttpServerConn_Write_AfterClose_ReturnsClosedPipe(t *testing.T) {
	w := &nonFlushingWriter{}
	sc := &httpServerConn{
		Instance:       done.New(),
		Reader:         nil,
		ResponseWriter: w,
	}
	sc.Close()

	_, err := sc.Write([]byte("should fail"))
	if err != io.ErrClosedPipe {
		t.Fatalf("expected io.ErrClosedPipe, got %v", err)
	}
}

func TestHttpServerConn_DoubleClose_NoPanic(t *testing.T) {
	w := &nonFlushingWriter{}
	sc := &httpServerConn{
		Instance:       done.New(),
		Reader:         nil,
		ResponseWriter: w,
	}
	sc.Close()
	// Second close should not panic
	sc.Close()
}

func TestRequestHandler_ReleaseSession_DecrementsOnlyOnce(t *testing.T) {
	h := &requestHandler{}
	sessionID := "session-1"
	session := &httpSession{
		uploadQueue:      NewUploadQueue(1),
		isFullyConnected: done.New(),
	}
	h.sessions.Store(sessionID, session)
	h.sessionCount.Store(1)

	h.releaseSession(sessionID, session)
	h.releaseSession(sessionID, session)

	if got := h.sessionCount.Load(); got != 0 {
		t.Fatalf("expected sessionCount to be 0, got %d", got)
	}
	if _, ok := h.sessions.Load(sessionID); ok {
		t.Fatal("expected session to be removed from sessions map")
	}
	if err := session.uploadQueue.Push(Packet{Payload: []byte("x"), Seq: 0}); err == nil {
		t.Fatal("expected upload queue to be closed")
	}
}

func TestRequestHandler_ReleaseSession_StaleCleanupDoesNotDeleteNewSession(t *testing.T) {
	h := &requestHandler{}
	sessionID := "session-1"
	stale := &httpSession{
		uploadQueue:      NewUploadQueue(1),
		isFullyConnected: done.New(),
	}
	current := &httpSession{
		uploadQueue:      NewUploadQueue(1),
		isFullyConnected: done.New(),
	}

	h.sessions.Store(sessionID, current)
	h.sessionCount.Store(2) // stale + current

	h.releaseSession(sessionID, stale)

	loaded, ok := h.sessions.Load(sessionID)
	if !ok {
		t.Fatal("expected current session to remain in sessions map")
	}
	if loaded.(*httpSession) != current {
		t.Fatal("expected stale cleanup to keep current session")
	}
	if got := h.sessionCount.Load(); got != 1 {
		t.Fatalf("expected sessionCount to decrement to 1, got %d", got)
	}
}

func TestUploadQueue_PushContextCanceledAndMaxBytes(t *testing.T) {
	q := NewUploadQueue(1)
	defer q.Close()

	if err := q.PushContext(context.Background(), Packet{Payload: []byte("first"), Seq: 0}); err != nil {
		t.Fatalf("unexpected initial push error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- q.PushContext(ctx, Packet{Payload: []byte("second"), Seq: 1})
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("PushContext did not unblock on context cancellation")
	}

	q2 := NewUploadQueue(100)
	defer q2.Close()
	q2.maxBytes = 8
	if err := q2.PushContext(context.Background(), Packet{Payload: []byte("123456"), Seq: 0}); err != nil {
		t.Fatalf("unexpected push error: %v", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if err := q2.PushContext(ctx2, Packet{Payload: []byte("7890"), Seq: 1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded when byte cap reached, got %v", err)
	}
}

func TestRequestHandler_DuplicateGET_ReturnsConflict(t *testing.T) {
	connCh := make(chan stat.Connection, 2)
	cfg := &Config{Path: "/"}
	h := &requestHandler{
		config:    cfg,
		path:      "/",
		sessionMu: &sync.Mutex{},
		ln: &Listener{
			config:  cfg,
			addConn: func(c stat.Connection) { connCh <- c },
		},
	}

	padding := strings.Repeat("a", 200)
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	req1 := httptest.NewRequest(http.MethodGet, "http://example.com/sess-1?x_padding="+padding, nil).WithContext(ctx1)
	rec1 := httptest.NewRecorder()

	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		h.ServeHTTP(rec1, req1)
	}()

	var firstConn stat.Connection
	select {
	case firstConn = <-connCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first GET connection")
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/sess-1?x_padding="+padding, nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate GET, got %d", rec2.Code)
	}

	cancel1()
	_ = firstConn.Close()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("first GET handler did not exit after cancel")
	}
}

func TestDefaultDialerClient_Close_ClosesPooledH1Conns(t *testing.T) {
	c := &DefaultDialerClient{}
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()

	c.putH1Conn(NewH1Conn(c1))
	c.putH1Conn(NewH1Conn(c2))

	if err := c.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if !c.IsClosed() {
		t.Fatal("expected IsClosed() == true after Close()")
	}
	if conn, closed := c.popH1Conn(); conn != nil || !closed {
		t.Fatalf("expected popH1Conn() == (nil, true) after Close(), got (%v, %v)", conn, closed)
	}
	if _, err := s1.Write([]byte("x")); err == nil {
		t.Fatal("expected peer 1 to be closed")
	}
	if _, err := s2.Write([]byte("x")); err == nil {
		t.Fatal("expected peer 2 to be closed")
	}

	c3, s3 := net.Pipe()
	defer s3.Close()
	c.putH1Conn(NewH1Conn(c3))
	if _, err := s3.Write([]byte("x")); err == nil {
		t.Fatal("expected putH1Conn on closed client to close conn immediately")
	}
}

func TestUploadQueue_ByteCapAllowsNextSeqAndBroadcasts(t *testing.T) {
	q := NewUploadQueue(100)
	defer q.Close()
	q.maxBytes = 8

	// Fill byte budget with out-of-order seq 1 before seq 0 arrives.
	if err := q.PushContext(context.Background(), Packet{Payload: []byte("12345678"), Seq: 1}); err != nil {
		t.Fatalf("push seq 1 error = %v", err)
	}

	// seq == nextSeq (0) must bypass byte cap to prevent out-of-order deadlock.
	ctx0, cancel0 := context.WithTimeout(context.Background(), time.Second)
	defer cancel0()
	if err := q.PushContext(ctx0, Packet{Payload: []byte("0"), Seq: 0}); err != nil {
		t.Fatalf("push seq 0 error = %v", err)
	}

	// Start a large waiter (size 8) then a small waiter (size 2). Draining partial bytes
	// must broadcast so the small waiter wakes once 2 bytes fit even if 8 bytes do not.
	largeDone := make(chan error, 1)
	smallDone := make(chan error, 1)
	go func() {
		largeDone <- q.PushContext(context.Background(), Packet{Payload: make([]byte, 8), Seq: 2})
	}()
	time.Sleep(15 * time.Millisecond)
	go func() {
		smallDone <- q.PushContext(context.Background(), Packet{Payload: []byte("22"), Seq: 3})
	}()
	time.Sleep(15 * time.Millisecond)

	buf := make([]byte, 4)
	if n, err := q.Read(buf); err != nil || n != 1 {
		t.Fatalf("Read seq 0 = (%d, %v), want (1, nil)", n, err)
	}
	if n, err := q.Read(buf[:3]); err != nil || n != 3 {
		t.Fatalf("Read partial seq 1 = (%d, %v), want (3, nil)", n, err)
	}

	select {
	case err := <-smallDone:
		if err != nil {
			t.Fatalf("small waiter error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("small waiter deadlocked behind larger waiter")
	}
	_ = q.Close()
	<-largeDone
}
