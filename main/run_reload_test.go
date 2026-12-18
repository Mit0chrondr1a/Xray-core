package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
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

func TestStartRollbackServerRetriesTransientFailure(t *testing.T) {
	attempts := 0
	srv, err := startRollbackServer(func() (core.Server, error) {
		attempts++
		if attempts < 3 {
			return failingStartServer{startErr: errors.New("address in use"), closeErr: nil}, nil
		}
		return stubServer{closeFn: func() error { return nil }}, nil
	}, 5, time.Millisecond)
	if err != nil {
		t.Fatalf("startRollbackServer() error = %v", err)
	}
	if srv == nil || attempts != 3 {
		t.Fatalf("got srv=%v attempts=%d, want non-nil after 3 attempts", srv, attempts)
	}
}

type failingStartServer struct {
	startErr error
	closeErr error
}

func (s failingStartServer) Type() interface{} { return s }
func (s failingStartServer) Start() error      { return s.startErr }
func (s failingStartServer) Close() error      { return s.closeErr }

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
