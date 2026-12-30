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

func TestUDPHopConn_SoleReaderFatalExitUnblocksReadFrom(t *testing.T) {
	var rawPC xnet.PacketConn
	dialer := &finalmask.Dialer{
		DialUDP: func(dest xnet.Destination) (xnet.Conn, error) {
			pc, err := xnet.ListenUDP("udp", &xnet.UDPAddr{IP: xnet.LocalHostIP.IP(), Port: 0})
			if err != nil {
				return nil, err
			}
			rawPC = pc
			return &xnet.PacketConnWrapper{
				PacketConn: pc,
				Dest:       &xnet.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)},
			}, nil
		},
	}

	dest := xnet.UDPDestination(xnet.LocalHostIP, 12345)
	cfg := &Config{IntervalMin: 5, IntervalMax: 5, Local: false}
	conn, err := NewUDPHopConn(cfg, &dest, dialer)
	if err != nil {
		t.Fatalf("NewUDPHopConn error = %v", err)
	}
	defer conn.Close()

	readErr := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, _, err := conn.ReadFrom(buf[:])
		readErr <- err
	}()

	time.Sleep(15 * time.Millisecond)
	_ = rawPC.Close()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected non-nil error when sole reader exits fatally")
		}
	case <-time.After(time.Second):
		t.Fatal("ReadFrom hung after sole reader exited fatally")
	}
}

type closeTrackingPacketConn struct {
	xnet.PacketConn
	closedCh  chan struct{}
	closeOnce sync.Once
}

func (c *closeTrackingPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return c.PacketConn.Close()
}

func TestUDPHopConn_HopDialDoesNotBlockWriteOrClose(t *testing.T) {
	var dials atomic.Int32
	secondDialEntered := make(chan struct{})
	releaseSecondDial := make(chan struct{})
	var secondPC *closeTrackingPacketConn

	dialer := &finalmask.Dialer{
		DialUDP: func(dest xnet.Destination) (xnet.Conn, error) {
			n := dials.Add(1)
			if n == 2 {
				close(secondDialEntered)
				<-releaseSecondDial
			}
			pc, err := xnet.ListenUDP("udp", &xnet.UDPAddr{IP: xnet.LocalHostIP.IP(), Port: 0})
			if err != nil {
				return nil, err
			}
			wrapped := &closeTrackingPacketConn{PacketConn: pc, closedCh: make(chan struct{})}
			if n == 2 {
				secondPC = wrapped
			}
			return &xnet.PacketConnWrapper{
				PacketConn: wrapped,
				Dest:       &xnet.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)},
			}, nil
		},
	}

	dest := xnet.UDPDestination(xnet.LocalHostIP, 12345)
	cfg := &Config{IntervalMin: 5, IntervalMax: 5, Local: true}
	conn, err := NewUDPHopConn(cfg, &dest, dialer)
	if err != nil {
		t.Fatalf("NewUDPHopConn error = %v", err)
	}
	hopConn := conn.(*udpHopConn)

	hopDone := make(chan struct{})
	go func() {
		defer close(hopDone)
		hopConn.hop()
	}()

	<-secondDialEntered

	// WriteTo must not stall waiting on hop()'s DialUDP.
	if _, err := conn.WriteTo([]byte("hi"), nil); err != nil {
		t.Fatalf("WriteTo blocked or failed during hop dial: %v", err)
	}

	// Close must complete promptly without waiting for the blocked dial.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- conn.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close stalled waiting for hop dial")
	}

	close(releaseSecondDial)
	<-hopDone

	select {
	case <-secondPC.closedCh:
	case <-time.After(time.Second):
		t.Fatal("late-dialed socket after Close was not closed")
	}
}

func TestUDPHopConn_ExpiredDeadlineDoesNotReturnQueuedPacket(t *testing.T) {
	c := &udpHopConn{
		readCh:     make(chan packet, 1),
		closeCh:    make(chan struct{}),
		fatalCh:    make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	pktBuf := pool.Get().([]byte)
	copy(pktBuf, "live")
	c.readCh <- packet{p: pktBuf[:4], addr: &xnet.UDPAddr{IP: xnet.LocalHostIP.IP(), Port: 53}}

	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if _, _, err := c.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom on expired deadline = %v, want os.ErrDeadlineExceeded", err)
	}

	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	n, _, err := c.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "live" {
		t.Fatalf("ReadFrom after clearing deadline = (%q, %v), want (live, nil)", string(buf[:n]), err)
	}
}
