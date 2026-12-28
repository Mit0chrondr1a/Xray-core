package signal

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type ActivityUpdater interface {
	Update()
}

type ActivityTimer struct {
	mu        sync.Mutex
	timer     *time.Timer
	timeout   time.Duration
	gen       uint64
	closed    bool
	updated   atomic.Bool
	onTimeout func()
}

func (t *ActivityTimer) Update() {
	if !t.updated.Load() {
		t.updated.Store(true)
	}
}

func (t *ActivityTimer) onTick(gen uint64) {
	t.mu.Lock()
	if t.closed || t.gen != gen {
		t.mu.Unlock()
		return
	}
	if t.updated.Swap(false) {
		t.timer.Reset(t.timeout)
		t.mu.Unlock()
		return
	}
	t.closed = true
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	onTimeout := t.onTimeout
	t.mu.Unlock()

	if onTimeout != nil {
		onTimeout()
	}
}

func (t *ActivityTimer) SetTimeout(timeout time.Duration) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	if timeout <= 0 {
		t.closed = true
		t.gen++
		if t.timer != nil {
			t.timer.Stop()
			t.timer = nil
		}
		onTimeout := t.onTimeout
		t.mu.Unlock()

		if onTimeout != nil {
			onTimeout()
		}
		return
	}

	t.gen++
	t.timeout = timeout
	t.updated.Store(false)
	if t.timer != nil {
		t.timer.Stop()
	}
	gen := t.gen
	t.timer = time.AfterFunc(timeout, func() {
		t.onTick(gen)
	})
	t.mu.Unlock()
}

func CancelAfterInactivity(ctx context.Context, cancel context.CancelFunc, timeout time.Duration) *ActivityTimer {
	timer := &ActivityTimer{
		onTimeout: cancel,
	}
	timer.SetTimeout(timeout)
	return timer
}
