package xicmp

import (
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"
)

func TestXICMPReadDeadlineClearExtendAndExpiry(t *testing.T) {
	c := &xicmpConnClient{
		readCh:   make(chan packet, 1),
		readDone: make(chan struct{}),
		closeCh:  make(chan struct{}),
	}

	if err := c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if _, _, err := c.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first ReadFrom err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Clearing deadline must immediately allow the next packet without stale timeout errors.
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	pktBuf := pool.Get().([]byte)
	copy(pktBuf, "pong")
	c.readCh <- packet{p: pktBuf[:4]}

	// An expired deadline must return os.ErrDeadlineExceeded even when a live packet is queued.
	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom with past deadline and queued packet = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	n, _, err := c.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("ReadFrom after clear = (%q, %v), want (pong, nil)", string(buf[:n]), err)
	}

	// Closed readDone with expired deadline must return io.EOF.
	closedClient := &xicmpConnClient{
		readCh:   make(chan packet),
		readDone: make(chan struct{}),
		closeCh:  make(chan struct{}),
	}
	close(closedClient.readDone)
	_ = closedClient.SetReadDeadline(time.Now().Add(-time.Second))
	if _, _, err := closedClient.ReadFrom(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("closed ReadFrom with expired deadline = %v, want io.EOF", err)
	}

	// Concurrent deadline updates must be race-free.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 20 {
			if i%2 == 0 {
				_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			} else {
				_ = c.SetReadDeadline(time.Time{})
			}
			time.Sleep(time.Millisecond)
		}
	}()
	pktBuf2 := pool.Get().([]byte)
	copy(pktBuf2, "ok")
	c.readCh <- packet{p: pktBuf2[:2]}
	n, _, err = c.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("ReadFrom during deadline churn = (%q, %v), want (ok, nil)", string(buf[:n]), err)
	}
	wg.Wait()
}

func TestXICMPSupervisorClosesReadChOnDualExitAndJoinsClean(t *testing.T) {
	t.Run("client supervisor closes readCh on dual exit", func(t *testing.T) {
		c := &xicmpConnClient{
			readCh:   make(chan packet),
			readDone: make(chan struct{}),
			closeCh:  make(chan struct{}),
		}
		c.wg.Add(2)
		go func() {
			defer c.wg.Done()
		}()
		go func() {
			defer c.wg.Done()
		}()
		go func() {
			c.wg.Wait()
			close(c.readCh)
			close(c.readDone)
		}()

		var buf [16]byte
		if _, _, err := c.ReadFrom(buf[:]); err != io.EOF {
			t.Fatalf("ReadFrom err = %v, want io.EOF", err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("Close error = %v", err)
		}
	})

	t.Run("server Close joins clean goroutine and unblocks ReadFrom", func(t *testing.T) {
		s := &xicmpConnServer{
			rec:      make(map[string]record),
			readCh:   make(chan packet),
			readDone: make(chan struct{}),
			closeCh:  make(chan struct{}),
		}
		cleanExited := make(chan struct{})
		s.cleanWg.Add(1)
		go func() {
			defer close(cleanExited)
			s.clean()
		}()
		s.wg.Add(2)
		go func() { defer s.wg.Done() }()
		go func() { defer s.wg.Done() }()
		go func() {
			s.wg.Wait()
			close(s.readCh)
			close(s.readDone)
		}()

		var buf [16]byte
		if _, _, err := s.ReadFrom(buf[:]); err != io.EOF {
			t.Fatalf("server ReadFrom err = %v, want io.EOF", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("server Close error = %v", err)
		}
		select {
		case <-cleanExited:
		default:
			t.Fatal("server Close returned before clean() exited")
		}
	})
}
