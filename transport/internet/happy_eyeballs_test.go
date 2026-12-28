package internet

import (
	"context"
	stderrors "errors"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

type stubSystemDialer struct {
	dial func(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error)
}

func (s stubSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	return s.dial(ctx, src, dest, sockopt)
}

func (s stubSystemDialer) DestIpAddress() net.IP { return nil }

type trackedConn struct {
	gonet.Conn
	closes atomic.Int32
}

func (c *trackedConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func withStubDialer(t *testing.T, fn func(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error)) {
	t.Helper()
	orig := effectiveSystemDialer
	effectiveSystemDialer = stubSystemDialer{dial: fn}
	t.Cleanup(func() { effectiveSystemDialer = orig })
}

func TestTcpRaceDialReturnsWinnerImmediately(t *testing.T) {
	fastIP := net.IP{1, 1, 1, 1}
	slowIP := net.IP{2, 2, 2, 2}
	slowCanceled := make(chan struct{})

	withStubDialer(t, func(ctx context.Context, _ net.Address, dest net.Destination, _ *SocketConfig) (net.Conn, error) {
		if dest.Address.IP().Equal(fastIP) {
			c1, c2 := gonet.Pipe()
			t.Cleanup(func() { _ = c2.Close() })
			return &trackedConn{Conn: c1}, nil
		}
		<-ctx.Done()
		close(slowCanceled)
		return nil, ctx.Err()
	})

	cfg := &SocketConfig{
		HappyEyeballs: &HappyEyeballsConfig{
			TryDelayMs:       5,
			MaxConcurrentTry: 2,
		},
	}
	start := time.Now()
	conn, err := TcpRaceDial(context.Background(), nil, []net.IP{slowIP, fastIP}, 443, cfg, "example.com")
	if err != nil {
		t.Fatalf("TcpRaceDial err = %v", err)
	}
	defer conn.Close()

	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("TcpRaceDial took %v, want immediate return on winner", elapsed)
	}
	select {
	case <-slowCanceled:
	case <-time.After(time.Second):
		t.Fatal("losing dial context was not canceled")
	}
}

func TestTcpRaceDialSimultaneousWinnersCloseLoserOnce(t *testing.T) {
	ip1 := net.IP{1, 1, 1, 1}
	ip2 := net.IP{2, 2, 2, 2}
	var mu sync.Mutex
	var conns []*trackedConn
	ready := make(chan struct{})
	var count atomic.Int32

	withStubDialer(t, func(ctx context.Context, _ net.Address, _ net.Destination, _ *SocketConfig) (net.Conn, error) {
		c1, c2 := gonet.Pipe()
		t.Cleanup(func() { _ = c2.Close() })
		tc := &trackedConn{Conn: c1}
		mu.Lock()
		conns = append(conns, tc)
		mu.Unlock()
		if count.Add(1) == 2 {
			close(ready)
		}
		<-ready
		return tc, nil
	})

	cfg := &SocketConfig{
		HappyEyeballs: &HappyEyeballsConfig{
			TryDelayMs:       1,
			MaxConcurrentTry: 2,
		},
	}
	winner, err := TcpRaceDial(context.Background(), nil, []net.IP{ip1, ip2}, 443, cfg, "example.com")
	if err != nil {
		t.Fatalf("TcpRaceDial err = %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		loserClosed := false
		for _, c := range conns {
			if c != winner && c.closes.Load() > 0 {
				loserClosed = true
			}
		}
		mu.Unlock()
		if loserClosed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(conns) != 2 {
		t.Fatalf("dialed %d conns, want 2", len(conns))
	}
	for _, c := range conns {
		if c == winner {
			if c.closes.Load() != 0 {
				t.Fatalf("winner closed %d times, want 0", c.closes.Load())
			}
		} else {
			if c.closes.Load() != 1 {
				t.Fatalf("loser closed %d times, want 1", c.closes.Load())
			}
		}
	}
	_ = winner.Close()
}

func TestTcpRaceDialCanceledContextStopsLaunching(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var dials atomic.Int32
	withStubDialer(t, func(ctx context.Context, _ net.Address, _ net.Destination, _ *SocketConfig) (net.Conn, error) {
		dials.Add(1)
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	})

	cfg := &SocketConfig{
		HappyEyeballs: &HappyEyeballsConfig{
			TryDelayMs:       20,
			MaxConcurrentTry: 2,
		},
	}
	ips := []net.IP{{1, 1, 1, 1}, {2, 2, 2, 2}, {3, 3, 3, 3}, {4, 4, 4, 4}}
	_, err := TcpRaceDial(ctx, nil, ips, 443, cfg, "example.com")
	if !stderrors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	time.Sleep(60 * time.Millisecond)
	if got := dials.Load(); got != 1 {
		t.Fatalf("launched %d dials after cancel, want 1", got)
	}
}

func TestTcpRaceDialAllFail(t *testing.T) {
	wantErr := stderrors.New("refused")
	withStubDialer(t, func(context.Context, net.Address, net.Destination, *SocketConfig) (net.Conn, error) {
		return nil, wantErr
	})
	cfg := &SocketConfig{
		HappyEyeballs: &HappyEyeballsConfig{
			TryDelayMs:       1,
			MaxConcurrentTry: 2,
		},
	}
	_, err := TcpRaceDial(context.Background(), nil, []net.IP{{1, 1, 1, 1}, {2, 2, 2, 2}}, 443, cfg, "example.com")
	if !stderrors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
}
