package udphop

import (
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func TestUDPHopConn_ExpiredDeadlineDoesNotSpinAndClosesCleanly(t *testing.T) {
	srvPC, err := xnet.ListenUDP("udp", &xnet.UDPAddr{IP: xnet.LocalHostIP.IP(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC.Close()
	srvAddr := srvPC.LocalAddr().(*xnet.UDPAddr)

	dialer := &finalmask.Dialer{
		DialUDP: func(dest xnet.Destination) (xnet.Conn, error) {
			pc, err := xnet.ListenUDP("udp", &xnet.UDPAddr{IP: xnet.LocalHostIP.IP(), Port: 0})
			if err != nil {
				return nil, err
			}
			return &xnet.PacketConnWrapper{
				PacketConn: pc,
				Dest:       &xnet.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)},
			}, nil
		},
	}

	dest := xnet.UDPDestination(xnet.IPAddress(srvAddr.IP), xnet.Port(srvAddr.Port))
	cfg := &Config{
		IntervalMin: 5,
		IntervalMax: 5,
		RemotePorts: []uint32{uint32(srvAddr.Port)},
		RemoteIPs:   []string{netip.MustParseAddr("127.0.0.1").String() + "/32"},
	}

	conn, err := NewUDPHopConn(cfg, &dest, dialer)
	if err != nil {
		t.Fatalf("NewUDPHopConn error = %v", err)
	}

	if err := conn.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if _, _, err := conn.ReadFrom(buf[:]); err == nil {
		t.Fatal("expected timeout error")
	}

	// Verify SetReadDeadline unblocks subsequent ReadFrom after reset and Close() terminates cleanly.
	var gotN atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, _ := conn.ReadFrom(buf[:])
		gotN.Store(int32(n))
	}()

	time.Sleep(30 * time.Millisecond)
	if _, err := srvPC.WriteTo([]byte("pong"), conn.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom did not receive after deadline reset")
	}
	if got := gotN.Load(); got != 4 {
		t.Fatalf("got %d bytes, want 4", got)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestUDPHopConn_RepeatExpiredReadAndClearRace(t *testing.T) {
	dialer := &finalmask.Dialer{
		DialUDP: func(dest xnet.Destination) (xnet.Conn, error) {
			pc, err := xnet.ListenUDP("udp", &xnet.UDPAddr{IP: xnet.LocalHostIP.IP(), Port: 0})
			if err != nil {
				return nil, err
			}
			return &xnet.PacketConnWrapper{
				PacketConn: pc,
				Dest:       &xnet.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)},
			}, nil
		},
	}

	dest := xnet.UDPDestination(xnet.LocalHostIP, 12345)
	cfg := &Config{IntervalMin: 5, IntervalMax: 5}
	conn, err := NewUDPHopConn(cfg, &dest, dialer)
	if err != nil {
		t.Fatalf("NewUDPHopConn error = %v", err)
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if _, _, err := conn.ReadFrom(buf[:]); err == nil {
		t.Fatal("expected first timeout error")
	}

	// Second ReadFrom with expired deadline must return immediately instead of hanging.
	done := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(buf[:])
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("second ReadFrom err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("repeat ReadFrom on expired deadline hung")
	}

	// Rapid deadline updates/clears under -race must not stall recv or panic.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 20 {
			if i%2 == 0 {
				_ = conn.SetReadDeadline(time.Now().Add(time.Millisecond))
			} else {
				_ = conn.SetReadDeadline(time.Time{})
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
}
