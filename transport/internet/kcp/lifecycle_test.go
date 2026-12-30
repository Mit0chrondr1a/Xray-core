package kcp

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

func newTestKCPConn(conv uint16) *Connection {
	return NewConnection(ConnMetadata{Conversation: conv}, buf.DiscardBytes, noopCloser{}, &Config{
		Mtu:              1350,
		Tti:              50,
		UplinkCapacity:   5,
		DownlinkCapacity: 20,
		CwndMultiplier:   20,
		MaxSendingWindow: 2 * 1024 * 1024,
	})
}

func TestConnectionStateTerminatedIsMonotonic(t *testing.T) {
	conn := newTestKCPConn(11)
	conn.SetState(StateTerminated)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				conn.SetState(StateTerminating)
				conn.SetState(StateActive)
				conn.OnPeerClosed()
				_ = conn.Close()
				seg := NewCmdOnlySegment()
				seg.Conv = 11
				seg.Cmd = CommandTerminate
				conn.Input([]Segment{seg})
				conn.flush()
			}
		})
	}
	wg.Wait()

	if got := conn.State(); got != StateTerminated {
		t.Fatalf("state reverted from StateTerminated to %v", got)
	}
	conn.Terminate()
}

func TestConnectionReadReturnsEOFOnPeerTerminating(t *testing.T) {
	conn := newTestKCPConn(12)
	defer conn.Terminate()
	conn.SetState(StatePeerTerminating)

	done := make(chan struct {
		n   int
		err error
	}, 1)
	go func() {
		n, err := conn.Read(make([]byte, 16))
		done <- struct {
			n   int
			err error
		}{n, err}
	}()

	select {
	case res := <-done:
		if res.n != 0 || res.err != io.EOF {
			t.Fatalf("got (%d, %v), want (0, io.EOF)", res.n, res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read stalled in StatePeerTerminating")
	}
}

func TestUpdaterSetIntervalResetsTickerAndStopsOnTerminate(t *testing.T) {
	var terminated atomic.Bool
	var updates atomic.Int32
	u := NewUpdater(5000, func() bool { return !terminated.Load() }, terminated.Load, func() {
		updates.Add(1)
	})
	u.WakeUp()

	// Wait for the initial update triggered by WakeUp.
	deadline := time.Now().Add(time.Second)
	for updates.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if updates.Load() < 1 {
		t.Fatal("expected initial update")
	}

	u.SetInterval(20 * time.Millisecond)
	deadline = time.Now().Add(500 * time.Millisecond)
	for updates.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := updates.Load(); got < 3 {
		t.Fatalf("SetInterval(20ms) did not reset ticker: updates=%d", got)
	}

	terminated.Store(true)
	u.WakeUp()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		running := u.running
		u.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("Updater did not stop after termination")
}

func TestReceivingWorkerCloseReadDropsLateSegments(t *testing.T) {
	conn := newTestKCPConn(13)
	defer conn.Terminate()

	rw := NewReceivingWorker(conn)
	rw.CloseRead()

	seg := NewDataSegment()
	seg.Conv = 13
	seg.Number = 0
	seg.payload = buf.New()
	_, _ = seg.payload.Write([]byte("late"))
	rw.ProcessSegment(seg)

	rw.RLock()
	cacheLen := len(rw.window.cache)
	rw.RUnlock()
	if cacheLen != 0 {
		t.Fatalf("expected empty cache after CloseRead, got %d", cacheLen)
	}
	if got := rw.Read(make([]byte, 16)); got != 0 {
		t.Fatalf("expected 0 bytes after CloseRead, got %d", got)
	}
}

func TestSendingWindowClearDecrementsInFlightAndCloseWriteBlocksPush(t *testing.T) {
	conn := newTestKCPConn(14)
	defer conn.Terminate()

	sw := conn.sendingWorker
	for range 3 {
		b := buf.New()
		_, _ = b.Write([]byte("msg"))
		if !sw.Push(b) {
			t.Fatal("Push failed")
		}
	}
	sw.Flush(100)

	sw.Lock()
	inFlightBefore := sw.window.totalInFlightSize
	sw.window.Clear(2)
	inFlightAfterClear := sw.window.totalInFlightSize
	sw.Unlock()

	if inFlightBefore != 3 {
		t.Fatalf("inFlightBefore = %d, want 3", inFlightBefore)
	}
	if inFlightAfterClear != 1 {
		t.Fatalf("inFlightAfterClear = %d, want 1", inFlightAfterClear)
	}

	sw.CloseWrite()
	sw.Lock()
	inFlightAfterClose := sw.window.totalInFlightSize
	sw.Unlock()
	if inFlightAfterClose != 0 {
		t.Fatalf("inFlightAfterClose = %d, want 0", inFlightAfterClose)
	}
	b := buf.New()
	defer b.Release()
	if sw.Push(b) {
		t.Fatal("Push succeeded after CloseWrite")
	}
}

func TestListenerCloseRejectsLateOnReceive(t *testing.T) {
	ln, err := NewListener(context.Background(), net.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolName: "mkcp",
		ProtocolSettings: &Config{
			Mtu:              1350,
			Tti:              50,
			UplinkCapacity:   5,
			DownlinkCapacity: 20,
			CwndMultiplier:   20,
			MaxSendingWindow: 2 * 1024 * 1024,
		},
	}, func(stat.Connection) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	seg := NewCmdOnlySegment()
	seg.Conv = 99
	seg.Cmd = CommandPing
	payload := buf.New()
	raw := payload.Extend(seg.ByteSize())
	seg.Serialize(raw)
	seg.Release()

	ln.OnReceive(payload, net.UDPDestination(net.LocalHostIP, 12345))
	if got := ln.ActiveConnections(); got != 0 {
		t.Fatalf("ActiveConnections = %d after Close+OnReceive, want 0", got)
	}
}

func TestConnectionFlushDoesNotUnderflowOnNewerTimestamp(t *testing.T) {
	t.Run("StateReadyToClose with unsent data survives newer stateBeginTime", func(t *testing.T) {
		conn := newTestKCPConn(21)
		defer conn.Terminate()
		b := buf.New()
		_, _ = b.Write([]byte("keep-me"))
		if !conn.sendingWorker.Push(b) {
			t.Fatal("Push failed")
		}
		conn.stateMu.Lock()
		conn.state.Store(int32(StateReadyToClose))
		conn.stateBeginTime = conn.Elapsed() + 5
		conn.stateMu.Unlock()

		conn.flush()
		if got := conn.State(); got != StateReadyToClose {
			t.Fatalf("state = %v, want StateReadyToClose (uint32 underflow aborted graceful close)", got)
		}
		if conn.sendingWorker.IsEmpty() {
			t.Fatal("sendingWorker data was prematurely discarded")
		}
	})

	t.Run("StateTerminating survives newer stateBeginTime", func(t *testing.T) {
		conn := newTestKCPConn(22)
		defer conn.Terminate()
		conn.stateMu.Lock()
		conn.state.Store(int32(StateTerminating))
		conn.stateBeginTime = conn.Elapsed() + 5
		conn.stateMu.Unlock()

		conn.flush()
		if got := conn.State(); got != StateTerminating {
			t.Fatalf("state = %v, want StateTerminating", got)
		}
	})

	t.Run("StatePeerTerminating survives newer stateBeginTime", func(t *testing.T) {
		conn := newTestKCPConn(23)
		defer conn.Terminate()
		conn.stateMu.Lock()
		conn.state.Store(int32(StatePeerTerminating))
		conn.stateBeginTime = conn.Elapsed() + 5
		conn.stateMu.Unlock()

		conn.flush()
		if got := conn.State(); got != StatePeerTerminating {
			t.Fatalf("state = %v, want StatePeerTerminating", got)
		}
	})

	t.Run("StateActive survives newer lastIncomingTime", func(t *testing.T) {
		conn := newTestKCPConn(24)
		defer conn.Terminate()
		atomic.StoreUint32(&conn.lastIncomingTime, conn.Elapsed()+5)

		conn.flush()
		if got := conn.State(); got != StateActive {
			t.Fatalf("state = %v, want StateActive", got)
		}
	})
}
