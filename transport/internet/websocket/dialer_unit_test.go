package websocket

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestDelayDialConn_ConcurrentReadDeadlineClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := &delayDialConn{
		dialed: make(chan struct{}),
		cancel: cancel,
		ctx:    ctx,
	}

	var wg sync.WaitGroup
	readErrCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var b [16]byte
		_, err := conn.Read(b[:])
		readErrCh <- err
	}()

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = conn.LocalAddr()
			_ = conn.RemoteAddr()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		}()
	}

	time.Sleep(15 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatal("Read() after Close() expected error, got nil")
		}
	case <-time.After(time.Second):
		t.Fatal("Read() blocked after Close()")
	}

	wg.Wait()
}
