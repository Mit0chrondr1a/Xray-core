package log

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type spyLogWriter struct {
	onWrite func(string)
	onClose func()
}

func (w *spyLogWriter) Write(s string) error {
	if w.onWrite != nil {
		w.onWrite(s)
	}
	return nil
}

func (w *spyLogWriter) Close() error {
	if w.onClose != nil {
		w.onClose()
	}
	return nil
}

func TestGeneralLoggerDrainsAndAwaitsClose(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	var closed atomic.Bool
	var creates atomic.Int32

	l := newGeneralLogger(func() Writer {
		creates.Add(1)
		return &spyLogWriter{
			onWrite: func(s string) {
				mu.Lock()
				lines = append(lines, s)
				mu.Unlock()
			},
			onClose: func() {
				time.Sleep(10 * time.Millisecond)
				closed.Store(true)
			},
		}
	})

	for i := range 20 {
		l.Handle(&GeneralMessage{Content: fmt.Sprintf("msg-%d", i)})
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close() err = %v", err)
	}
	if !closed.Load() {
		t.Fatal("Close() returned before Writer.Close() completed")
	}

	mu.Lock()
	got := len(lines)
	mu.Unlock()
	if got != 20 {
		t.Fatalf("drained lines = %d, want 20", got)
	}

	// Post-Close Handle must not reopen writer.
	before := creates.Load()
	l.Handle(&GeneralMessage{Content: "after-close"})
	if creates.Load() != before {
		t.Fatalf("creator invoked after Close(): before=%d after=%d", before, creates.Load())
	}
}

func TestGeneralLoggerIdleExitReopensForConcurrentHandle(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	var injected atomic.Bool
	var l *generalLogger
	delivered := make(chan struct{}, 1)

	l = newGeneralLogger(func() Writer {
		return &spyLogWriter{
			onWrite: func(s string) {
				mu.Lock()
				lines = append(lines, s)
				mu.Unlock()
				if strings.Contains(s, "during-idle-close") {
					select {
					case delivered <- struct{}{}:
					default:
					}
				}
			},
			onClose: func() {
				if injected.CompareAndSwap(false, true) {
					l.Handle(&GeneralMessage{Content: "during-idle-close"})
				}
			},
		}
	})
	l.idleTimeout = 10 * time.Millisecond
	l.Handle(&GeneralMessage{Content: "initial"})

	select {
	case <-delivered:
	case <-time.After(time.Second):
		t.Fatal("message logged during idle Writer.Close() was stranded")
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close() err = %v", err)
	}
}

func TestGeneralLoggerConcurrentHandleAndClose(t *testing.T) {
	var writes atomic.Int64
	l := newGeneralLogger(func() Writer {
		return &spyLogWriter{
			onWrite: func(string) {
				writes.Add(1)
			},
		}
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				l.Handle(&GeneralMessage{Content: fmt.Sprintf("concurrent-%d", i)})
			}
		}()
	}

	time.Sleep(time.Millisecond)
	var closeWG sync.WaitGroup
	for range 2 {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			_ = l.Close()
		}()
	}
	wg.Wait()
	closeWG.Wait()
}
