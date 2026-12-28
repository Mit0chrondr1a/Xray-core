package udphop

import (
	"context"
	"crypto/rand"
	goerrors "errors"
	"io"
	mrand "math/rand"
	stdnet "net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

var pool = sync.Pool{
	New: func() any {
		return make([]byte, finalmask.UDPSize)
	},
}

type packet struct {
	p    []byte
	addr net.Addr
}

type udpHopConn struct {
	dialer *finalmask.Dialer
	local  bool
	remote bool

	intervalMin int64
	intervalMax int64
	remoteIPs   []netip.Prefix
	remotePorts []uint32

	readDeadline  time.Time
	writeDeadline time.Time
	deadlineCh    chan struct{}

	pre       net.PacketConn
	cur       net.PacketConn
	addr      *net.UDPAddr
	readCh    chan packet
	closeCh   chan struct{}
	closeOnce sync.Once
	fatalCh   chan struct{}
	fatalOnce sync.Once
	fatalErr  error
	wg        sync.WaitGroup
	mu        sync.RWMutex
}

func NewUDPHopConn(c *Config, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	if c.IntervalMin < 5 || c.IntervalMax < 5 {
		return nil, errors.New("invalid interval")
	}
	remoteIPs := make([]netip.Prefix, 0, len(c.RemoteIPs))
	for _, ip := range c.RemoteIPs {
		remoteIPs = append(remoteIPs, netip.MustParsePrefix(ip))
	}
	remotePorts := c.RemotePorts
	if c.Remote || c.RemoteOnce {
		if len(remoteIPs) > 0 {
			dest.Address = net.IPAddress(randPrefix(remoteIPs[mrand.Intn(len(remoteIPs))]))
		}
		if len(remotePorts) > 0 {
			dest.Port = net.Port(remotePorts[mrand.Intn(len(remotePorts))])
		}
	}
	conn, err := dialer.DialUDP(*dest)
	if err != nil {
		return nil, err
	}
	cur := conn.(*net.PacketConnWrapper).PacketConn
	addr := conn.RemoteAddr().(*net.UDPAddr)
	client := &udpHopConn{
		dialer: dialer,
		local:  c.Local,
		remote: c.Remote,

		intervalMin: c.IntervalMin,
		intervalMax: c.IntervalMax,
		remoteIPs:   remoteIPs,
		remotePorts: remotePorts,

		cur:        cur,
		addr:       addr,
		deadlineCh: make(chan struct{}),
		readCh:     make(chan packet),
		closeCh:    make(chan struct{}),
		fatalCh:    make(chan struct{}),
	}
	go client.run()
	client.wg.Add(1)
	go client.recv(client.cur)
	return client, nil
}

func (c *udpHopConn) closed() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

func (c *udpHopConn) run() {
	ticker := time.NewTicker(time.Second * time.Duration(crypto.RandBetween(c.intervalMin, c.intervalMax+1)))
	defer ticker.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
			ticker.Reset(time.Second * time.Duration(crypto.RandBetween(c.intervalMin, c.intervalMax+1)))
			c.hop()
		}
	}
}

func (c *udpHopConn) getFatalErr() error {
	c.mu.RLock()
	err := c.fatalErr
	c.mu.RUnlock()
	if err == nil {
		return io.ErrClosedPipe
	}
	return err
}

func (c *udpHopConn) hop() {
	c.mu.RLock()
	if c.closed() {
		c.mu.RUnlock()
		return
	}
	targetIP := c.addr.IP
	targetPort := c.addr.Port
	c.mu.RUnlock()

	if c.remote {
		if len(c.remoteIPs) > 0 {
			targetIP = randPrefix(c.remoteIPs[mrand.Intn(len(c.remoteIPs))])
		}
		if len(c.remotePorts) > 0 {
			targetPort = int(c.remotePorts[mrand.Intn(len(c.remotePorts))])
		}
	}
	newAddr := &net.UDPAddr{IP: targetIP, Port: targetPort}

	if !c.local {
		c.mu.Lock()
		if !c.closed() {
			c.addr = newAddr
		}
		c.mu.Unlock()
		return
	}

	conn, err := c.dialer.DialUDP(net.UDPDestination(net.IPAddress(targetIP), net.Port(targetPort)))
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "hop err")
		return
	}

	c.mu.Lock()
	if c.closed() {
		c.mu.Unlock()
		_ = conn.Close()
		return
	}
	if !c.writeDeadline.IsZero() {
		_ = conn.SetWriteDeadline(c.writeDeadline)
	}
	c.addr = newAddr
	oldPre := c.pre
	c.pre = c.cur
	newCur := conn.(*net.PacketConnWrapper).PacketConn
	c.cur = newCur
	c.wg.Add(1)
	c.mu.Unlock()

	if oldPre != nil {
		_ = oldPre.Close()
	}
	go c.recv(newCur)
}

func (c *udpHopConn) recv(conn net.PacketConn) {
	var exitErr error
	defer func() {
		c.wg.Done()
		if !c.local && !c.closed() {
			c.mu.Lock()
			if c.fatalErr == nil {
				if exitErr != nil {
					c.fatalErr = exitErr
				} else {
					c.fatalErr = io.ErrClosedPipe
				}
			}
			c.mu.Unlock()
			c.fatalOnce.Do(func() { close(c.fatalCh) })
		}
	}()

	for {
		p := pool.Get().([]byte)
		n, addr, err := conn.ReadFrom(p)
		if err != nil {
			pool.Put(p[:cap(p)])
			if c.closed() {
				return
			}
			var netErr net.Error
			if goerrors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if c.local && goerrors.Is(err, stdnet.ErrClosed) {
				return
			}
			exitErr = err
			if !goerrors.Is(err, stdnet.ErrClosed) {
				errors.LogErrorInner(context.Background(), err, "recv err")
			}
			return
		}
		select {
		case c.readCh <- packet{p: p[:n], addr: addr}:
		case <-c.closeCh:
			pool.Put(p[:cap(p)])
			return
		}
	}
}

func (c *udpHopConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		c.mu.RLock()
		rd := c.readDeadline
		dCh := c.deadlineCh
		c.mu.RUnlock()

		if !rd.IsZero() {
			remaining := time.Until(rd)
			if remaining <= 0 {
				select {
				case pkt, ok := <-c.readCh:
					if !ok {
						return 0, nil, io.ErrClosedPipe
					}
					n = copy(p, pkt.p)
					pool.Put(pkt.p[:cap(pkt.p)])
					return n, pkt.addr, nil
				case <-c.fatalCh:
					return 0, nil, c.getFatalErr()
				default:
					return 0, nil, os.ErrDeadlineExceeded
				}
			}

			timer := time.NewTimer(remaining)
			select {
			case pkt, ok := <-c.readCh:
				timer.Stop()
				if !ok {
					return 0, nil, io.ErrClosedPipe
				}
				n = copy(p, pkt.p)
				pool.Put(pkt.p[:cap(pkt.p)])
				return n, pkt.addr, nil
			case <-c.fatalCh:
				timer.Stop()
				return 0, nil, c.getFatalErr()
			case <-dCh:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, nil, os.ErrDeadlineExceeded
			}
		}

		select {
		case pkt, ok := <-c.readCh:
			if !ok {
				return 0, nil, io.ErrClosedPipe
			}
			n = copy(p, pkt.p)
			pool.Put(pkt.p[:cap(pkt.p)])
			return n, pkt.addr, nil
		case <-c.fatalCh:
			return 0, nil, c.getFatalErr()
		case <-dCh:
			continue
		}
	}
}

func (c *udpHopConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.mu.RLock()
	if c.closed() {
		c.mu.RUnlock()
		return 0, io.ErrClosedPipe
	}
	cur := c.cur
	dst := c.addr
	c.mu.RUnlock()
	_, err = cur.WriteTo(p, dst)
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "send err")
		return 0, err
	}
	return len(p), nil
}

func (c *udpHopConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		close(c.closeCh)
		pre := c.pre
		cur := c.cur
		c.mu.Unlock()

		if pre != nil {
			_ = pre.Close()
		}
		if cur != nil {
			_ = cur.Close()
		}
		c.wg.Wait()
		close(c.readCh)
	})
	return nil
}

func (c *udpHopConn) LocalAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur.LocalAddr()
}

func (c *udpHopConn) bumpReadDeadlineLocked(t time.Time) {
	c.readDeadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
}

func (c *udpHopConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bumpReadDeadlineLocked(t)
	c.writeDeadline = t
	if c.pre != nil {
		_ = c.pre.SetWriteDeadline(t)
	}
	return c.cur.SetWriteDeadline(t)
}

func (c *udpHopConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bumpReadDeadlineLocked(t)
	return nil
}

func (c *udpHopConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	if c.pre != nil {
		_ = c.pre.SetWriteDeadline(t)
	}
	return c.cur.SetWriteDeadline(t)
}

func randPrefix(p netip.Prefix) []byte {
	if p.IsSingleIP() {
		return p.Addr().AsSlice()
	}
	b := p.Addr().AsSlice()
	prefix := p.Bits()
	var new [16]byte
	common.Must2(rand.Read(new[:len(b)]))
	i := prefix / 8
	j := prefix % 8
	if i+1 < len(b) {
		copy(b[i+1:], new[i+1:])
	}
	mask := byte(0xff << (8 - j))
	b[i] = (b[i] & mask) | (new[i] &^ mask)
	return b
}
