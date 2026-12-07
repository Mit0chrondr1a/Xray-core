package inbound

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/udp"
)

type packetCaptureWriter struct {
	calls atomic.Int32
	bytes atomic.Int64
}

func (w *packetCaptureWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	w.calls.Add(1)
	w.bytes.Add(int64(mb.Len()))
	return nil
}

func (w *packetCaptureWriter) Close() error {
	return nil
}

func TestVuln_CWE_400_QueueTimeoutRetryBypass(t *testing.T) {
	t.Run("retry admits when slot frees near deadline", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		sem <- struct{}{}

		go func() {
			time.Sleep(8 * time.Millisecond)
			<-sem
		}()

		if !simulateTimerWaitQueue(sem, 10*time.Millisecond) {
			t.Fatal("expected final retry path to admit when capacity becomes available")
		}
		<-sem
	})

	t.Run("rejects when capacity never frees", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		sem <- struct{}{}

		if simulateTimerWaitQueue(sem, 5*time.Millisecond) {
			t.Fatal("unexpected admission when semaphore remained saturated")
		}
	})
}

func TestVuln_CWE_459_UDPConnLeakOnQueueTimeout(t *testing.T) {
	t.Setenv("XRAY_CONNECTION_QUEUE_TIMEOUT_MS", "1")

	w := &udpWorker{
		activeConn:       make(map[connID]*udpConn),
		sessionSemaphore: make(chan struct{}, 1),
		ctx:              context.Background(),
	}
	w.sessionSemaphore <- struct{}{}

	for i := 0; i < 16; i++ {
		payload := makeTestBuffer([]byte{byte(i)})
		src := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(30000+i))
		w.callback(payload, src, xnet.Destination{})
		if !payload.IsEmpty() {
			t.Fatalf("payload %d was not released on queue rejection", i)
		}
	}

	if len(w.activeConn) != 0 {
		t.Fatalf("expected no sessions to be created while queue is saturated, got=%d", len(w.activeConn))
	}
	if got := len(w.sessionSemaphore); got != 1 {
		t.Fatalf("session semaphore mismatch after rejection flood: len=%d want=1", got)
	}
}

func TestVuln_CWE_362_UDPConnCancelRace(t *testing.T) {
	t.Run("existing_sessions_continue_when_queue_for_new_sessions_is_full", func(t *testing.T) {
		source := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(12010))
		id := connID{src: source}
		writer := &packetCaptureWriter{}
		conn := &udpConn{
			lastActivityTime: time.Now().Unix(),
			writer:           writer,
			done:             done.New(),
		}
		w := &udpWorker{
			activeConn: map[connID]*udpConn{
				id: conn,
			},
			sessionSemaphore: make(chan struct{}, 1),
			ctx:              context.Background(),
		}
		w.sessionSemaphore <- struct{}{}

		w.callback(makeTestBuffer([]byte("existing-session")), source, xnet.Destination{})

		if got := writer.calls.Load(); got != 1 {
			t.Fatalf("existing session payload should be written once, got=%d", got)
		}
		if got := writer.bytes.Load(); got != int64(len("existing-session")) {
			t.Fatalf("unexpected payload size written for existing session: got=%d", got)
		}
		if got := len(w.sessionSemaphore); got != 1 {
			t.Fatalf("new-session queue token changed unexpectedly: len=%d", got)
		}
	})

	t.Run("clean_closes_expired_conn_even_when_cancel_is_nil", func(t *testing.T) {
		source := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(12011))
		id := connID{src: source}
		conn := &udpConn{
			lastActivityTime: time.Now().Add(-3 * time.Minute).Unix(),
			writer:           &packetCaptureWriter{},
			done:             done.New(),
			cancel:           nil,
		}
		w := &udpWorker{
			activeConn: map[connID]*udpConn{
				id: conn,
			},
		}

		if err := w.clean(); err != nil {
			t.Fatalf("clean() returned unexpected error: %v", err)
		}
		if !conn.done.Done() {
			t.Fatal("expired connection was not closed by clean()")
		}
		if len(w.activeConn) != 0 {
			t.Fatalf("expired connection was not removed from activeConn: len=%d", len(w.activeConn))
		}
	})
}

func TestUDPWorkerRemoveConnDoesNotDeleteReplacement(t *testing.T) {
	source := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(12020))
	id := connID{src: source}
	oldConn := &udpConn{done: done.New(), writer: &packetCaptureWriter{}}
	liveConn := &udpConn{done: done.New(), writer: &packetCaptureWriter{}}
	w := &udpWorker{
		activeConn: map[connID]*udpConn{
			id: liveConn,
		},
	}

	w.removeConn(id, oldConn)
	if got := w.activeConn[id]; got != liveConn {
		t.Fatalf("removeConn(oldConn) deleted live replacement: got=%v want=%v", got, liveConn)
	}

	w.removeConn(id, liveConn)
	if _, ok := w.activeConn[id]; ok {
		t.Fatal("removeConn(liveConn) did not remove matching connection")
	}
}

func TestUDPWorkerHandlePacketsNoHOLStallUnderSaturation(t *testing.T) {
	t.Setenv("XRAY_CONNECTION_QUEUE_TIMEOUT_MS", "2000")

	hub, err := udp.ListenUDP(context.Background(), xnet.LocalHostIP, xnet.Port(0), &internet.MemoryStreamConfig{}, udp.HubCapacity(256))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer hub.Close()

	// Connect a client socket for an already-active UDP session.
	activeClient, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, hub.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP active: %v", err)
	}
	defer activeClient.Close()

	activeSrc := xnet.DestinationFromAddr(activeClient.LocalAddr())
	activeID := connID{src: activeSrc}
	writer := &packetCaptureWriter{}
	activeConn := &udpConn{
		lastActivityTime: time.Now().Unix(),
		writer:           writer,
		done:             done.New(),
	}

	w := &udpWorker{
		hub:              hub,
		activeConn:       map[connID]*udpConn{activeID: activeConn},
		sessionSemaphore: make(chan struct{}, 1),
		ctx:              context.Background(),
	}
	w.sessionSemaphore <- struct{}{} // saturate new-session admission

	packetsDone := make(chan struct{})
	go func() {
		defer close(packetsDone)
		w.handlePackets()
	}()

	// Flood unknown-source packets while sessionSemaphore is saturated.
	for i := 0; i < 8; i++ {
		floodClient, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, hub.Addr().(*net.UDPAddr))
		if err != nil {
			t.Fatalf("DialUDP flood %d: %v", i, err)
		}
		_, _ = floodClient.Write([]byte("flood"))
		_ = floodClient.Close()
	}

	start := time.Now()
	if _, err := activeClient.Write([]byte("keep-flowing")); err != nil {
		t.Fatalf("activeClient.Write: %v", err)
	}

	deadline := time.Now().Add(400 * time.Millisecond)
	for writer.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if writer.calls.Load() == 0 {
		t.Fatalf("active UDP session stalled under sessionSemaphore saturation after %v", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("active UDP session experienced HOL stall: elapsed=%v", elapsed)
	}

	_ = hub.Close()
	select {
	case <-packetsDone:
	case <-time.After(time.Second):
		t.Fatal("handlePackets did not exit after hub.Close()")
	}
}

func TestInboundManagerSharedConnSemaphore(t *testing.T) {
	mgr, err := New(context.Background(), nil)
	if err != nil {
		t.Fatalf("New Manager: %v", err)
	}
	if mgr.connSemaphore == nil || cap(mgr.connSemaphore) == 0 {
		t.Fatal("expected Manager to initialize shared connSemaphore")
	}

	w1 := &tcpWorker{}
	w2 := &tcpWorker{}
	w3 := &dsWorker{}
	h1 := &AlwaysOnInboundHandler{tag: "in-1", workers: []worker{w1}}
	h2 := &AlwaysOnInboundHandler{tag: "in-2", workers: []worker{w2, w3}}

	if err := mgr.AddHandler(context.Background(), h1); err != nil {
		t.Fatalf("AddHandler h1: %v", err)
	}
	if err := mgr.AddHandler(context.Background(), h2); err != nil {
		t.Fatalf("AddHandler h2: %v", err)
	}

	if w1.connSemaphore == nil || w2.connSemaphore == nil || w3.connSemaphore == nil {
		t.Fatal("expected Manager.AddHandler to inject shared connSemaphore into all workers")
	}

	// Prove w1, w2, and w3 share the exact same semaphore channel.
	w1.connSemaphore <- struct{}{}
	defer func() { <-w1.connSemaphore }()
	if len(w2.connSemaphore) != 1 || len(w3.connSemaphore) != 1 {
		t.Fatalf("workers do not share connSemaphore budget: w1=%d w2=%d w3=%d",
			len(w1.connSemaphore), len(w2.connSemaphore), len(w3.connSemaphore))
	}
}
