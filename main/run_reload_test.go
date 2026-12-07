package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

type stubServer struct {
	closeFn func() error
}

func (s stubServer) Type() interface{} { return s }
func (s stubServer) Start() error      { return nil }
func (s stubServer) Close() error      { return s.closeFn() }

func TestCloseServerWithTimeout(t *testing.T) {
	t.Run("completes", func(t *testing.T) {
		err, timedOut := closeServerWithTimeout(stubServer{closeFn: func() error { return nil }}, time.Second)
		if timedOut || err != nil {
			t.Fatalf("closeServerWithTimeout() = (%v, %v), want (nil, false)", err, timedOut)
		}
	})

	t.Run("propagates-error", func(t *testing.T) {
		want := errors.New("close failed")
		err, timedOut := closeServerWithTimeout(stubServer{closeFn: func() error { return want }}, time.Second)
		if timedOut || !errors.Is(err, want) {
			t.Fatalf("closeServerWithTimeout() = (%v, %v), want (%v, false)", err, timedOut, want)
		}
	})

	t.Run("times-out", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		err, timedOut := closeServerWithTimeout(stubServer{closeFn: func() error {
			<-unblock
			return nil
		}}, 20*time.Millisecond)
		if !timedOut || err != nil {
			t.Fatalf("closeServerWithTimeout() = (%v, %v), want (nil, true)", err, timedOut)
		}
	})
}

func TestWaitForShutdownIgnoresSIGHUP(t *testing.T) {
	done := make(chan struct{})
	sigs := make(chan os.Signal, 4)

	finished := make(chan struct{})
	go func() {
		waitForShutdown(done, sigs, 200*time.Millisecond)
		close(finished)
	}()

	sigs <- syscall.SIGHUP
	select {
	case <-finished:
		t.Fatal("waitForShutdown exited on SIGHUP instead of continuing drain")
	case <-time.After(30 * time.Millisecond):
	}

	close(done)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("waitForShutdown did not exit when done closed")
	}
}

func TestWaitForShutdownExitsOnSecondTermSignal(t *testing.T) {
	done := make(chan struct{})
	sigs := make(chan os.Signal, 4)

	finished := make(chan struct{})
	go func() {
		waitForShutdown(done, sigs, time.Second)
		close(finished)
	}()

	sigs <- syscall.SIGTERM
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("waitForShutdown did not force exit on second SIGTERM")
	}
}
