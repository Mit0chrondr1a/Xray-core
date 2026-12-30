//go:build linux

package xicmp

import (
	"context"
	goerrors "errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func clientIDToAddr(clientID [8]byte) *net.UDPAddr {
	ip := make(net.IP, 16)

	ip[0] = 0xfd
	ip[1] = 0x00

	copy(ip[8:], clientID[:])

	return &net.UDPAddr{IP: ip}
}

const maxXICMPRecords = 8192

type record struct {
	id   int
	seq  int
	addr net.Addr
	dst  net.IP
	last time.Time
}

type xicmpConnServer struct {
	icmp4        *icmp.PacketConn
	icmp6        *icmp.PacketConn
	ipv4PC       *ipv4.PacketConn
	ipv6PC       *ipv6.PacketConn
	ips          map[netip.Addr]struct{}
	rec          map[string]record
	readDeadline readDeadline
	readCh       chan packet
	readDone     chan struct{}
	closeCh      chan struct{}
	closeOnce    sync.Once
	wg           sync.WaitGroup
	cleanWg      sync.WaitGroup
	mu           sync.Mutex
}

func (c *xicmpConnServer) upsertRecord(key string, rec record) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.rec[key]; !exists && len(c.rec) >= maxXICMPRecords {
		now := time.Now()
		for k, r := range c.rec {
			if now.Sub(r.last) > time.Minute {
				delete(c.rec, k)
			}
		}
		if len(c.rec) >= maxXICMPRecords {
			return false
		}
	}
	c.rec[key] = rec
	return true
}

func NewConnServer(c *Config) (net.PacketConn, error) {
	icmp4, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	icmp6, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		_ = icmp4.Close()
		return nil, err
	}

	ips := make(map[netip.Addr]struct{})
	for _, ip := range c.IPs {
		ips[netip.MustParseAddr(ip)] = struct{}{}
	}

	conn := &xicmpConnServer{
		icmp4:   icmp4,
		icmp6:   icmp6,
		ipv4PC:  icmp4.IPv4PacketConn(),
		ipv6PC:  icmp6.IPv6PacketConn(),
		ips:     ips,
		rec:     make(map[string]record),
		readCh:   make(chan packet),
		readDone: make(chan struct{}),
		closeCh:  make(chan struct{}),
	}

	if err := conn.ipv4PC.SetControlMessage(ipv4.FlagDst, true); err != nil {
		_ = icmp4.Close()
		_ = icmp6.Close()
		return nil, err
	}
	if err := conn.ipv6PC.SetControlMessage(ipv6.FlagDst, true); err != nil {
		_ = icmp4.Close()
		_ = icmp6.Close()
		return nil, err
	}

	conn.cleanWg.Add(1)
	go conn.clean()
	conn.wg.Add(2)
	go conn.recv4()
	go conn.recv6()
	go func() {
		conn.wg.Wait()
		close(conn.readCh)
		close(conn.readDone)
	}()

	return conn, nil
}

func (c *xicmpConnServer) closed() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

func (c *xicmpConnServer) clean() {
	defer c.cleanWg.Done()
	ticker := time.NewTicker(time.Minute / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			c.mu.Lock()
			for key, r := range c.rec {
				if now.Sub(r.last) > time.Minute {
					delete(c.rec, key)
				}
			}
			c.mu.Unlock()
		case <-c.closeCh:
			return
		}
	}
}

func (c *xicmpConnServer) recv4() {
	defer c.wg.Done()

	var b [finalmask.UDPSize]byte
	for {
		n, cm, addr, err := c.ipv4PC.ReadFrom(b[:])
		if err != nil {
			if c.closed() {
				return
			}
			var netErr net.Error
			if goerrors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			errors.LogErrorInner(context.Background(), err, "recv err 4")
			return
		}

		msg, err := icmp.ParseMessage(1, b[:n])
		if err != nil {
			continue
		}

		if msg.Type != ipv4.ICMPTypeEcho {
			continue
		}

		echo, ok := msg.Body.(*icmp.Echo)
		if !ok {
			continue
		}

		if len(echo.Data) <= 8 {
			continue
		}

		if len(c.ips) > 0 {
			netipAddr, ok := netip.AddrFromSlice(addr.(*net.IPAddr).IP)
			if !ok {
				continue
			}

			if _, ok := c.ips[netipAddr]; !ok {
				continue
			}
		}

		cAddr := clientIDToAddr([8]byte(echo.Data[:8]))

		if !c.upsertRecord(cAddr.String(), record{
			id:   echo.ID,
			seq:  echo.Seq,
			addr: addr,
			dst:  cm.Dst,
			last: time.Now(),
		}) {
			continue
		}

		p := pool.Get().([]byte)[:len(echo.Data[8:])]
		copy(p, echo.Data[8:])

		select {
		case c.readCh <- packet{
			p:    p,
			addr: cAddr,
		}:
		case <-c.closeCh:
			pool.Put(p[:cap(p)])
			return
		}
	}
}

func (c *xicmpConnServer) recv6() {
	defer c.wg.Done()

	var b [finalmask.UDPSize]byte
	for {
		n, cm, addr, err := c.ipv6PC.ReadFrom(b[:])
		if err != nil {
			if c.closed() {
				return
			}
			var netErr net.Error
			if goerrors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			errors.LogErrorInner(context.Background(), err, "recv err 6")
			return
		}

		msg, err := icmp.ParseMessage(58, b[:n])
		if err != nil {
			continue
		}

		if msg.Type != ipv6.ICMPTypeEchoRequest {
			continue
		}

		echo, ok := msg.Body.(*icmp.Echo)
		if !ok {
			continue
		}

		if len(echo.Data) <= 8 {
			continue
		}

		if len(c.ips) > 0 {
			netipAddr, ok := netip.AddrFromSlice(addr.(*net.IPAddr).IP)
			if !ok {
				continue
			}

			if _, ok := c.ips[netipAddr]; !ok {
				continue
			}
		}

		cAddr := clientIDToAddr([8]byte(echo.Data[:8]))

		if !c.upsertRecord(cAddr.String(), record{
			id:   echo.ID,
			seq:  echo.Seq,
			addr: addr,
			dst:  cm.Dst,
			last: time.Now(),
		}) {
			continue
		}

		p := pool.Get().([]byte)[:len(echo.Data[8:])]
		copy(p, echo.Data[8:])

		select {
		case c.readCh <- packet{
			p:    p,
			addr: cAddr,
		}:
		case <-c.closeCh:
			pool.Put(p[:cap(p)])
			return
		}
	}
}

func (c *xicmpConnServer) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	pkt, err := c.readDeadline.readPacket(c.readCh, c.readDone)
	if err != nil {
		return 0, nil, err
	}
	if pkt.p != nil {
		n = copy(p, pkt.p)
		pool.Put(pkt.p[:cap(pkt.p)])
	}
	return n, pkt.addr, nil
}

func (c *xicmpConnServer) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if len(p)+8 > finalmask.UDPSize {
		errors.LogError(context.Background(), "drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}

	c.mu.Lock()
	r, ok := c.rec[addr.String()]
	if !ok {
		errors.LogError(context.Background(), "drop packet to ", addr, " with size ", len(p))
		c.mu.Unlock()
		return 0, nil
	}
	r.last = time.Now()
	c.rec[addr.String()] = r
	c.mu.Unlock()

	// errors.LogDebug(context.Background(), "id ", r.id, " seq ", r.seq, " addr ", r.addr)

	b := pool.Get().([]byte)[:finalmask.UDPSize]
	defer pool.Put(b[:cap(b)])

	copy(b[8:], p)

	if r.addr.(*net.IPAddr).IP.To4() != nil {
		b = marshal(b, ipv4.ICMPTypeEchoReply, r.id, r.seq, len(p))
		_, err = c.ipv4PC.WriteTo(b, &ipv4.ControlMessage{Src: r.dst}, r.addr)
	} else {
		b = marshal(b, ipv6.ICMPTypeEchoReply, r.id, r.seq, len(p))
		_, err = c.ipv6PC.WriteTo(b, &ipv6.ControlMessage{Src: r.dst}, r.addr)
	}

	if err != nil {
		errors.LogErrorInner(context.Background(), err, "send err")
		return 0, err
	}
	return len(p), nil
}

func (c *xicmpConnServer) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		close(c.closeCh)
		c.mu.Unlock()
		if c.icmp4 != nil {
			_ = c.icmp4.Close()
		}
		if c.icmp6 != nil {
			_ = c.icmp6.Close()
		}
		if c.readDone != nil {
			<-c.readDone
		} else {
			c.wg.Wait()
		}
		c.cleanWg.Wait()
	})
	return nil
}

func (c *xicmpConnServer) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}

func (c *xicmpConnServer) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return c.SetWriteDeadline(t)
}

func (c *xicmpConnServer) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}

func (c *xicmpConnServer) SetWriteDeadline(t time.Time) error {
	if c.icmp4 != nil {
		_ = c.icmp4.SetWriteDeadline(t)
	}
	if c.icmp6 != nil {
		_ = c.icmp6.SetWriteDeadline(t)
	}
	return nil
}
