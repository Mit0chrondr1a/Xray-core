package realm

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testRealmServerOnURL(t *testing.T, rawURL string, pc net.PacketConn, deregTimeout time.Duration) *realmConnServer {
	t.Helper()
	scheme, rest, _ := strings.Cut(rawURL, "://")
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &realmConnServer{
		ctx:               ctx,
		cancel:            cancel,
		PacketConn:        pc,
		realmClient:       NewClient(scheme, host, port, "tok", nil),
		realmID:           "r1",
		family:            Family_V4,
		stunTimeout:       50 * time.Millisecond,
		punchTimeout:      5 * time.Second,
		punchInterval:     10 * time.Millisecond,
		deregisterTimeout: deregTimeout,
		events:            make(map[PunchMetadata]chan PunchPacketEvent),
		stun:              make(chan STUNPacketEvent, defaultEventBuffer),
	}
	srv.wg.Add(1)
	go srv.run()
	return srv
}

func TestRealmConnServerCloseBoundedWhenDeregisterHangs(t *testing.T) {
	eventsOpened := make(chan struct{})
	releaseDereg := make(chan struct{})

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/r1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RegisterResponse{SessionID: "s1", TTL: 60})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			select {
			case <-eventsOpened:
			default:
				close(eventsOpened)
			}
			<-r.Context().Done()
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/r1":
			<-releaseDereg
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer httpSrv.Close()
	defer close(releaseDereg)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := testRealmServerOnURL(t, httpSrv.URL, pc, 80*time.Millisecond)

	select {
	case <-eventsOpened:
	case <-time.After(time.Second):
		t.Fatal("events stream never opened")
	}

	start := time.Now()
	closeDone := make(chan error, 1)
	go func() { closeDone <- srv.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close hung waiting on Deregister")
	}
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("Close took %v, expected bounded Deregister timeout", elapsed)
	}
}

type postCloseCheckPacketConn struct {
	net.PacketConn
	closed      atomic.Bool
	writeAfter  atomic.Bool
	wrotePacket chan struct{}
	wroteOnce   atomic.Bool
}

func (c *postCloseCheckPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		c.writeAfter.Store(true)
	}
	if c.wroteOnce.CompareAndSwap(false, true) {
		close(c.wrotePacket)
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *postCloseCheckPacketConn) Close() error {
	c.closed.Store(true)
	return c.PacketConn.Close()
}

func TestRealmConnServerJoinsSessionAndPunchGoroutinesBeforeClose(t *testing.T) {
	meta, err := NewPunchMetadata()
	if err != nil {
		t.Fatal(err)
	}
	evBytes, err := json.Marshal(PunchEvent{
		Addresses:     []string{"127.0.0.1:45678"},
		PunchMetadata: meta,
	})
	if err != nil {
		t.Fatal(err)
	}

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/r1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RegisterResponse{SessionID: "s1", TTL: 60})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: punch\ndata: %s\n\n", evBytes)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer httpSrv.Close()

	rawPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc := &postCloseCheckPacketConn{PacketConn: rawPC, wrotePacket: make(chan struct{})}
	srv := testRealmServerOnURL(t, httpSrv.URL, pc, 80*time.Millisecond)
	// Seed locals so punchEvent proceeds straight to punching without external STUN.
	srv.localsMu.Lock()
	srv.locals = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:40000")}
	srv.localsLast = time.Now()
	srv.localsMu.Unlock()

	select {
	case <-pc.wrotePacket:
	case <-time.After(time.Second):
		t.Fatal("punchEvent never sent a punch packet")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	if pc.writeAfter.Load() {
		t.Fatal("punch goroutine wrote to PacketConn after Close()")
	}
}
