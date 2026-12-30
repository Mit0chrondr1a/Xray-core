package burst

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

func withTestTaggedDialer(t *testing.T, fn func(ctx context.Context, dispatcher routing.Dispatcher, dest net.Destination, tag string) (net.Conn, error)) {
	t.Helper()
	orig := tagged.Dialer
	tagged.Dialer = fn
	t.Cleanup(func() { tagged.Dialer = orig })
}

func TestHealthPingZeroDurationSuccessRecorded(t *testing.T) {
	hp := NewHealthPing(context.Background(), nil, &HealthPingConfig{SamplingCount: 4})
	hp.PutResult("fast", 0)

	stats := hp.Results["fast"].getStatistics()
	if stats.All != 1 || stats.Fail != 0 || stats.Average != 0 {
		t.Fatalf("stats for 0ms probe = %+v, want All=1 Fail=0 Average=0", stats)
	}
}

func TestHealthPingDoCheckRecordsOKAndFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	withTestTaggedDialer(t, func(ctx context.Context, _ routing.Dispatcher, _ net.Destination, tag string) (net.Conn, error) {
		if tag == "bad-node" {
			return nil, context.Canceled
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	})

	hp := NewHealthPing(context.Background(), nil, &HealthPingConfig{
		Destination:   srv.URL,
		Connectivity:  srv.URL,
		SamplingCount: 3,
		Timeout:       int64(2 * time.Second),
	})
	hp.doCheck(hp.ctx, []string{"ok-node", "bad-node"}, 0, 1)

	if hp.Results == nil || hp.Results["ok-node"] == nil {
		t.Fatal("expected doCheck to record result for ok-node")
	}
	if st := hp.Results["ok-node"].getStatistics(); st.All != 1 || st.Fail != 0 {
		t.Fatalf("ok-node stats = %+v, want All=1 Fail=0", st)
	}
	if hp.Results["bad-node"] == nil {
		t.Fatal("expected doCheck to record failure result for bad-node")
	}
	if st := hp.Results["bad-node"].getStatistics(); st.All != 1 || st.Fail != 1 {
		t.Fatalf("bad-node stats = %+v, want All=1 Fail=1", st)
	}
}

func TestHealthPingPreemptedRoundSkipsCleanup(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var round atomic.Int32
	withTestTaggedDialer(t, func(ctx context.Context, _ routing.Dispatcher, _ net.Destination, _ string) (net.Conn, error) {
		if round.Add(1) == 1 {
			close(entered)
			select {
			case <-ctx.Done():
			case <-release:
			}
		}
		return nil, context.Canceled
	})

	hp := NewHealthPing(context.Background(), nil, &HealthPingConfig{
		Destination:   "http://127.0.0.1:1/generate_204",
		SamplingCount: 2,
		Timeout:       int64(2 * time.Second),
	})
	hp.PutResult("keep-me", 10*time.Millisecond)

	subCtx1, cancel1 := context.WithCancel(hp.ctx)
	hp.cancelPending.Store(&cancel1)
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		hp.doCheck(subCtx1, []string{"old-node"}, 0, 1)
		cleared := hp.cancelPending.CompareAndSwap(&cancel1, nil)
		preempted := subCtx1.Err() != nil
		cancel1()
		if cleared && !preempted {
			hp.Cleanup([]string{"old-node"})
		}
	}()

	<-entered
	_, cancel2 := context.WithCancel(hp.ctx)
	old := hp.cancelPending.Swap(&cancel2)
	if old != nil {
		(*old)()
	}
	close(release)
	<-done1

	if _, ok := hp.Results["keep-me"]; !ok {
		t.Fatal("preempted round must not clean up keep-me")
	}
}
