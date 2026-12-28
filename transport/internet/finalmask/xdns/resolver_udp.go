package xdns

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

type UDPResolver struct {
	dest   net.Destination
	dialer *finalmask.Dialer

	conn    net.PacketConn
	udpAddr atomic.Pointer[net.UDPAddr]

	readCh  chan []byte
	closeCh chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
}

func NewUDPResolver(config *ResolverProto, dialer *finalmask.Dialer) (Resolver, error) {
	dest, err := net.ParseDestination("udp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	r := &UDPResolver{
		dest:    dest,
		dialer:  dialer,
		readCh:  make(chan []byte),
		closeCh: make(chan struct{}),
	}
	if _, _, err := r.dial(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (r *UDPResolver) closed() bool {
	select {
	case <-r.closeCh:
		return true
	default:
		return false
	}
}

func (r *UDPResolver) dial() (net.PacketConn, *net.UDPAddr, error) {
	r.mu.Lock()
	if r.closed() {
		r.mu.Unlock()
		return nil, nil, errors.New("closed")
	}
	if r.conn != nil {
		conn, addr := r.conn, r.udpAddr.Load()
		r.mu.Unlock()
		return conn, addr, nil
	}
	r.mu.Unlock()

	rawConn, err := r.dialer.DialUDP(r.dest)
	if err != nil {
		return nil, nil, err
	}
	pktConn := rawConn.(*net.PacketConnWrapper).PacketConn
	udpAddr := rawConn.RemoteAddr().(*net.UDPAddr)

	r.mu.Lock()
	if r.closed() {
		r.mu.Unlock()
		_ = pktConn.Close()
		return nil, nil, errors.New("closed")
	}
	if r.conn != nil {
		conn, addr := r.conn, r.udpAddr.Load()
		r.mu.Unlock()
		_ = pktConn.Close()
		return conn, addr, nil
	}
	r.conn = pktConn
	r.udpAddr.Store(udpAddr)
	r.wg.Add(1)
	go r.recv(pktConn)
	r.mu.Unlock()
	return pktConn, udpAddr, nil
}

func (r *UDPResolver) recv(conn net.PacketConn) {
	defer r.wg.Done()

	var buf [4096]byte
loop:
	for {
		n, _, err := conn.ReadFrom(buf[:])
		if err != nil {
			break
		}
		p := pool4K.Get().([]byte)
		copy(p, buf[:n])
		select {
		case <-r.closeCh:
			pool4K.Put(p[:cap(p)])
			break loop
		case r.readCh <- p[:n]:
		}
	}

	r.mu.Lock()
	if r.conn == conn {
		r.conn = nil
	}
	r.mu.Unlock()

	_ = conn.Close()
}

func (r *UDPResolver) Addr() *net.UDPAddr {
	return r.udpAddr.Load()
}

func (r *UDPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

func (r *UDPResolver) Send(p []byte) {
	conn, addr, err := r.dial()
	if err != nil {
		return
	}
	_, _ = conn.WriteTo(p, addr)
}

func (r *UDPResolver) Close() {
	r.mu.Lock()
	if r.closed() {
		r.mu.Unlock()
		return
	}
	close(r.closeCh)
	conn := r.conn
	r.conn = nil
	r.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	r.wg.Wait()
	close(r.readCh)
}
