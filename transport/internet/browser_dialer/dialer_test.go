package browser_dialer

import (
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
)

func TestReloadSynchronousBindAndRetry(t *testing.T) {
	t.Cleanup(func() {
		t.Setenv(platform.BrowserDialerAddress, "")
		Reload()
	})

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := occupied.Addr().String()

	t.Setenv(platform.BrowserDialerAddress, addr)
	Reload()
	if HasBrowserDialer() {
		_ = occupied.Close()
		t.Fatal("HasBrowserDialer() = true after failed bind, want false")
	}

	_ = occupied.Close()
	Reload()
	if !HasBrowserDialer() {
		t.Fatal("HasBrowserDialer() = false after freeing port and retrying Reload")
	}
}

func TestReloadUnblocksWaitingDialTask(t *testing.T) {
	t.Cleanup(func() {
		t.Setenv(platform.BrowserDialerAddress, "")
		Reload()
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	t.Setenv(platform.BrowserDialerAddress, addr)
	Reload()
	if !HasBrowserDialer() {
		t.Fatal("expected browser dialer enabled")
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := dialTask(task{Method: "GET", URL: "https://example.com"})
		errCh <- err
	}()
	time.Sleep(15 * time.Millisecond)

	stopCh := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = HasBrowserDialer()
			}
		}
	}()

	t.Setenv(platform.BrowserDialerAddress, "")
	Reload()
	close(stopCh)

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected dialTask to fail when Reload disables dialer")
		}
	case <-time.After(time.Second):
		t.Fatal("dialTask hung after Reload disabled dialer")
	}
}
