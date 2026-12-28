package xdrive

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func TestSlotWriterFailUnblocksAwaitImmediately(t *testing.T) {
	store := newMemSlots()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w := newSlotWriter(ctx, store, slotTable{Slots: []string{"s0"}, Watermark: "w"}, params{
		concurrency:   1,
		segmentBytes:  64,
		flushInterval: 10 * time.Millisecond,
	})
	defer w.fail(errors.New("done"))

	wantErr := errors.New("announce failed")
	done := make(chan error, 1)
	go func() {
		// seq=1 requires acked >= 0 (slot count = 1), so await blocks until fail() fires.
		done <- w.await(1)
	}()

	time.Sleep(25 * time.Millisecond)
	w.fail(wantErr)

	select {
	case err := <-done:
		if !errors.Is(err, wantErr) {
			t.Fatalf("await returned %v, want %v", err, wantErr)
		}
	case <-time.After(time.Second):
		t.Fatal("await did not unblock after slotWriter.fail")
	}
}

func TestSessionTransportTryAcquireAndSlowAtReset(t *testing.T) {
	pool := &connPool{
		xmux: splithttp.NewXmuxManager(&splithttp.XmuxConfig{}, func() splithttp.XmuxConn {
			_, cancel := context.WithCancel(context.Background())
			return &poolConn{
				next: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader("ok")),
					}, nil
				}),
				cancel: cancel,
			}
		}),
	}
	st := &sessionTransport{pool: pool}
	defer st.Close()

	// Seed slowAt as if a prior connection had stalled right now.
	st.slowAt = time.Now()
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	resp, err := st.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip error: %v", err)
	}
	_ = resp.Body.Close()

	st.mu.Lock()
	slowAt := st.slowAt
	st.mu.Unlock()
	if !slowAt.IsZero() {
		t.Fatalf("expected slowAt to reset on connection rotation, got %v", slowAt)
	}

	// Concurrent RoundTrip vs poolConn.Close() under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				r, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
				if rsp, err := st.RoundTrip(r); err == nil {
					_ = rsp.Body.Close()
				}
			}
		}()
	}
	for range 20 {
		st.mu.Lock()
		c := st.client
		st.mu.Unlock()
		if c != nil {
			_ = c.XmuxConn.(*poolConn).Close()
		}
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestListenerCollectSweepsAnnounceWarnedAndRefreshesHandled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := &failPutStore{memSlots: newMemSlots()}
	l := &Listener{
		ctx:            ctx,
		cancel:         cancel,
		storage:        store,
		params: params{
			sessionTTL:      50 * time.Millisecond,
			flushInterval:   10 * time.Millisecond,
			maxPollInterval: 20 * time.Millisecond,
		},
		active:         make(map[string]bool),
		handled:        make(map[string]time.Time),
		idleSince:      make(map[string]time.Time),
		announceWarned: make(map[string]time.Time),
		firstSeen:      make(map[string]time.Time),
	}

	oldTime := time.Now().Add(-time.Second)
	l.announceWarned["stale"] = oldTime
	l.announceWarned["fresh"] = time.Now()
	if err := l.collect(); err != nil {
		t.Fatalf("collect error: %v", err)
	}
	l.mu.Lock()
	_, hasStale := l.announceWarned["stale"]
	_, hasFresh := l.announceWarned["fresh"]
	l.mu.Unlock()
	if hasStale {
		t.Fatal("expected stale announceWarned entry to be swept")
	}
	if !hasFresh {
		t.Fatal("expected fresh announceWarned entry to be kept")
	}

	// Verify onClose refreshes handled timestamp.
	l.active["s1"] = true
	l.handled["s1"] = oldTime
	conn := l.newSessionConn(ctx, "s1", nil)
	_ = conn.Close()
	l.mu.Lock()
	refreshed := l.handled["s1"]
	l.mu.Unlock()
	if !refreshed.After(oldTime) {
		t.Fatalf("expected handled[s1] to be refreshed on close, got %v <= %v", refreshed, oldTime)
	}
}
