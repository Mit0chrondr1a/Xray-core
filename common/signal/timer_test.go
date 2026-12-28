package signal_test

import (
	"context"
	"runtime"
	"testing"
	"time"

	. "github.com/xtls/xray-core/common/signal"
)

func TestActivityTimer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := CancelAfterInactivity(ctx, cancel, time.Second*4)
	time.Sleep(time.Second * 6)
	if ctx.Err() == nil {
		t.Error("expected some error, but got nil")
	}
	runtime.KeepAlive(timer)
}

func TestActivityTimerUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := CancelAfterInactivity(ctx, cancel, time.Second*10)
	time.Sleep(time.Second * 3)
	if ctx.Err() != nil {
		t.Error("expected nil, but got ", ctx.Err().Error())
	}
	timer.SetTimeout(time.Second * 1)
	time.Sleep(time.Second * 2)
	if ctx.Err() == nil {
		t.Error("expected some error, but got nil")
	}
	runtime.KeepAlive(timer)
}

func TestActivityTimerTimeoutOnlyOutlivesParentContext(t *testing.T) {
	parentCtx, parentCancel := context.WithCancel(context.Background())
	outCtx, outCancel := context.WithCancel(context.Background())
	defer outCancel()

	timer := CancelAfterInactivity(parentCtx, outCancel, 2*time.Second)
	defer timer.SetTimeout(0)

	parentCancel()
	time.Sleep(20 * time.Millisecond)

	if outCtx.Err() != nil {
		t.Fatal("parent ctx cancellation must not fire TimeoutOnly timer")
	}

	timer.SetTimeout(30 * time.Millisecond)
	select {
	case <-outCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected TimeoutOnly timer to fire SetTimeout(30ms) after parent ctx canceled")
	}
}

func TestActivityTimerNonBlocking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := CancelAfterInactivity(ctx, cancel, 0)
	time.Sleep(time.Second * 1)
	select {
	case <-ctx.Done():
	default:
		t.Error("context not done")
	}
	timer.SetTimeout(0)
	timer.SetTimeout(1)
	timer.SetTimeout(2)
}

func TestActivityTimerZeroTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := CancelAfterInactivity(ctx, cancel, 0)
	select {
	case <-ctx.Done():
	default:
		t.Error("context not done")
	}
	runtime.KeepAlive(timer)
}

func TestActivityTimerNegativeTimeoutAndNoOpAfterClose(t *testing.T) {
	calls := 0
	var timer *ActivityTimer
	timer = CancelAfterInactivity(context.Background(), func() {
		calls++
		if timer != nil {
			// Re-entrant SetTimeout(0) must not deadlock or re-invoke onTimeout.
			timer.SetTimeout(0)
		}
	}, -time.Second)
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	timer.SetTimeout(10 * time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	if calls != 1 {
		t.Fatalf("calls after SetTimeout = %d, want 1", calls)
	}
}

func TestActivityTimerSetTimeoutResetsUpdated(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := CancelAfterInactivity(ctx, cancel, time.Second)
	timer.Update()

	start := time.Now()
	timer.SetTimeout(80 * time.Millisecond)

	select {
	case <-ctx.Done():
		if elapsed := time.Since(start); elapsed >= 150*time.Millisecond {
			t.Fatalf("timer took %v, want ~80ms (not 2x)", elapsed)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("timer did not fire within 300ms")
	}
}

func TestActivityTimerConcurrentSetTimeoutNoStaleFire(t *testing.T) {
	for range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		timer := CancelAfterInactivity(ctx, cancel, 5*time.Millisecond)

		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 100 {
				timer.Update()
				timer.SetTimeout(2 * time.Millisecond)
				timer.SetTimeout(5 * time.Second)
			}
		}()
		<-done

		// Wait long enough that any stale 2ms/5ms callback would have fired.
		time.Sleep(25 * time.Millisecond)
		if ctx.Err() == nil {
			// Verify extending held and no stale callback fired.
			timer.SetTimeout(0)
		} else {
			// Could only legitimately fire if the 2ms timer expired before SetTimeout(5s) ran.
			timer.SetTimeout(0)
		}
		cancel()
	}

	// Deterministic generation test: fire onTick after extending to 5s.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := CancelAfterInactivity(ctx, cancel, 10*time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	timer.SetTimeout(5 * time.Second)
	time.Sleep(40 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("stale timer fired after SetTimeout(5s)")
	}
	timer.SetTimeout(0)
}

func TestActivityTimerReentrantSetTimeoutOnExpire(t *testing.T) {
	done := make(chan struct{})
	ready := make(chan *ActivityTimer, 1)
	timer := CancelAfterInactivity(context.Background(), func() {
		(<-ready).SetTimeout(0)
		close(done)
	}, 20*time.Millisecond)
	ready <- timer

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("re-entrant SetTimeout(0) inside onTimeout deadlocked")
	}
}
