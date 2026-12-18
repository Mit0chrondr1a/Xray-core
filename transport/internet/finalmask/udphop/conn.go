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
	"sync/atomic"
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
	err  error
	ver  uint64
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
	deadlineVer   atomic.Uint64
	deadlineCh    chan struct{}

	pre       net.PacketConn
	cur       net.PacketConn
	addr      *net.UDPAddr
	readCh    chan packet
	closeCh   chan struct{}
	closeOnce sync.Once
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

func (c *udpHopConn) hop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed() {
		return
	}
	oldIP := c.addr.IP
	oldPort := c.addr.Port
	if c.remote {
		if len(c.remoteIPs) > 0 {
			c.addr.IP = randPrefix(c.remoteIPs[mrand.Intn(len(c.remoteIPs))])
		}
		if len(c.remotePorts) > 0 {
			c.addr.Port = int(c.remotePorts[mrand.Intn(len(c.remotePorts))])
		}
	}
	if c.local {
		conn, err := c.dialer.DialUDP(net.UDPDestination(net.IPAddress(c.addr.IP), net.Port(c.addr.Port)))
		if err != nil {
			c.addr.IP = oldIP
			c.addr.Port = oldPort
			errors.LogErrorInner(context.Background(), err, "hop err")
			return
		}
		if !c.readDeadline.IsZero() {
			_ = conn.SetReadDeadline(c.readDeadline)
		}
		if !c.writeDeadline.IsZero() {
			_ = conn.SetWriteDeadline(c.writeDeadline)
		}
		if c.pre != nil {
			_ = c.pre.Close()
		}
		c.pre = c.cur
		c.cur = conn.(*net.PacketConnWrapper).PacketConn
		c.wg.Add(1)
		go c.recv(c.cur)
	}
}

func (c *udpHopConn) recv(conn net.PacketConn) {
	defer c.wg.Done()

	for {
		p := pool.Get().([]byte)
		c.mu.RLock()
		ver := c.deadlineVer.Load()
		dCh := c.deadlineCh
		c.mu.RUnlock()
		n, addr, err := conn.ReadFrom(p)
		if err != nil {
			pool.Put(p[:cap(p)])
			if c.closed() || goerrors.Is(err, stdnet.ErrClosed) {
				return
			}
			var netErr net.Error
			if goerrors.As(err, &netErr) && netErr.Timeout() {
				if c.deadlineVer.Load() != ver {
					continue
				}
				select {
				case c.readCh <- packet{err: err, ver: ver}:
				case <-c.closeCh:
					return
				}
				if c.deadlineVer.Load() == ver {
					select {
					case <-dCh:
					case <-c.closeCh:
						return
					}
				}
				continue
			}
			errors.LogErrorInner(context.Background(), err, "recv err")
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
		c.mu.RUnlock()
		if !rd.IsZero() && !time.Now().Before(rd) {
			select {
			case pkt, ok := <-c.readCh:
				if !ok {
					return 0, nil, io.ErrClosedPipe
				}
				if pkt.p != nil {
					n = copy(p, pkt.p)
					pool.Put(pkt.p[:cap(pkt.p)])
					return n, pkt.addr, pkt.err
				}
				if pkt.ver != 0 && pkt.ver != c.deadlineVer.Load() {
					continue
				}
				return 0, pkt.addr, pkt.err
			default:
				return 0, nil, os.ErrDeadlineExceeded
			}
		}

		packet, ok := <-c.readCh
		if !ok {
			return 0, nil, io.ErrClosedPipe
		}
		if packet.p != nil {
			n = copy(p, packet.p)
			pool.Put(packet.p[:cap(packet.p)])
			return n, packet.addr, packet.err
		}
		if packet.ver != 0 && packet.ver != c.deadlineVer.Load() {
			continue
		}
		return 0, packet.addr, packet.err
	}
}

func (c *udpHopConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, err = c.cur.WriteTo(p, c.addr)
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
	c.deadlineVer.Add(1)
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
}

func (c *udpHopConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bumpReadDeadlineLocked(t)
	c.writeDeadline = t
	if c.pre != nil {
		_ = c.pre.SetDeadline(t)
	}
	return c.cur.SetDeadline(t)
}

func (c *udpHopConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bumpReadDeadlineLocked(t)
	if c.pre != nil {
		_ = c.pre.SetReadDeadline(t)
	}
	return c.cur.SetReadDeadline(t)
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
