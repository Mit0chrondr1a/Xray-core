package custom

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
)

type tcpCustomClient struct {
	clients []*TCPSequence
	servers []*TCPSequence
	state   *stateStore
}

type tcpCustomClientConn struct {
	net.Conn
	header *tcpCustomClient

	auth     atomic.Bool
	once     sync.Once
	done     chan struct{}
	doneOnce sync.Once
	closed   atomic.Bool
}

func NewConnClientTCP(c *TCPConfig, raw net.Conn) (net.Conn, error) {
	conn := &tcpCustomClientConn{
		Conn: raw,
		header: &tcpCustomClient{
			clients: c.Clients,
			servers: c.Servers,
			state:   newStateStore(5 * time.Second),
		},
		done: make(chan struct{}),
	}

	return conn, nil
}

func (c *tcpCustomClientConn) finishHandshake() {
	c.doneOnce.Do(func() { close(c.done) })
}

func (c *tcpCustomClientConn) Close() error {
	c.closed.Store(true)
	c.finishHandshake()
	return c.Conn.Close()
}

func (c *tcpCustomClientConn) TcpMaskConn() {}

func (c *tcpCustomClientConn) RawConn() net.Conn {
	return c.Conn
}

func (c *tcpCustomClientConn) Splice() bool {
	return c.auth.Load()
}

func (c *tcpCustomClientConn) Read(p []byte) (n int, err error) {
	<-c.done

	if !c.auth.Load() {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, errors.New("header auth failed")
	}

	return c.Conn.Read(p)
}

func (c *tcpCustomClientConn) Write(p []byte) (n int, err error) {
	c.once.Do(func() {
		defer c.finishHandshake()
		if c.closed.Load() {
			return
		}
		ctx := newEvalContextWithAddrs(c.LocalAddr(), c.RemoteAddr())
		if vars, ok := c.header.state.get(tcpStateKey(c.LocalAddr(), c.RemoteAddr())); ok {
			ctx.vars = cloneVars(vars)
		}
		i := 0
		j := 0
		for i = range c.header.clients {
			if !writeSequenceWithContext(c.Conn, c.header.clients[i], ctx) {
				return
			}

			if j < len(c.header.servers) {
				if !readSequenceWithContext(c.Conn, c.header.servers[j], ctx) {
					return
				}
				j++
			}
		}

		for j < len(c.header.servers) {
			if !readSequenceWithContext(c.Conn, c.header.servers[j], ctx) {
				return
			}
			j++
		}

		c.header.state.set(tcpStateKey(c.LocalAddr(), c.RemoteAddr()), ctx.vars)
		c.auth.Store(true)
	})

	<-c.done

	if !c.auth.Load() {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, errors.New("header auth failed")
	}

	return c.Conn.Write(p)
}

type tcpCustomServer struct {
	clients []*TCPSequence
	servers []*TCPSequence
	errors  []*TCPSequence
	state   *stateStore
}

type tcpCustomServerConn struct {
	net.Conn
	header *tcpCustomServer

	auth     atomic.Bool
	once     sync.Once
	done     chan struct{}
	doneOnce sync.Once
	closed   atomic.Bool
}

func NewConnServerTCP(c *TCPConfig, raw net.Conn) (net.Conn, error) {
	conn := &tcpCustomServerConn{
		Conn: raw,
		header: &tcpCustomServer{
			clients: c.Clients,
			servers: c.Servers,
			errors:  c.Errors,
			state:   newStateStore(5 * time.Second),
		},
		done: make(chan struct{}),
	}

	return conn, nil
}

func (c *tcpCustomServerConn) finishHandshake() {
	c.doneOnce.Do(func() { close(c.done) })
}

func (c *tcpCustomServerConn) Close() error {
	c.closed.Store(true)
	c.finishHandshake()
	return c.Conn.Close()
}

func (c *tcpCustomServerConn) TcpMaskConn() {}

func (c *tcpCustomServerConn) RawConn() net.Conn {
	return c.Conn
}

func (c *tcpCustomServerConn) Splice() bool {
	return c.auth.Load()
}

func (c *tcpCustomServerConn) Read(p []byte) (n int, err error) {
	c.once.Do(func() {
		defer c.finishHandshake()
		if c.closed.Load() {
			return
		}
		ctx := newEvalContextWithAddrs(c.LocalAddr(), c.RemoteAddr())
		if vars, ok := c.header.state.get(tcpStateKey(c.LocalAddr(), c.RemoteAddr())); ok {
			ctx.vars = cloneVars(vars)
		}
		i := 0
		j := 0
		for i = range c.header.clients {
			if !readSequenceWithContext(c.Conn, c.header.clients[i], ctx) {
				if i < len(c.header.errors) {
					writeSequenceWithContext(c.Conn, c.header.errors[i], ctx)
				}
				return
			}

			if j < len(c.header.servers) {
				if !writeSequenceWithContext(c.Conn, c.header.servers[j], ctx) {
					return
				}
				j++
			}
		}

		for j < len(c.header.servers) {
			if !writeSequenceWithContext(c.Conn, c.header.servers[j], ctx) {
				return
			}
			j++
		}

		c.header.state.set(tcpStateKey(c.LocalAddr(), c.RemoteAddr()), ctx.vars)
		c.auth.Store(true)
	})

	<-c.done

	if !c.auth.Load() {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, errors.New("header auth failed")
	}

	return c.Conn.Read(p)
}

func (c *tcpCustomServerConn) Write(p []byte) (n int, err error) {
	<-c.done

	if !c.auth.Load() {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, errors.New("header auth failed")
	}

	return c.Conn.Write(p)
}

func readSequence(r io.Reader, sequence *TCPSequence) bool {
	return readSequenceWithContext(r, sequence, newEvalContext())
}

func readSequenceWithContext(r io.Reader, sequence *TCPSequence, ctx *evalContext) bool {
	for _, item := range sequence.Sequence {
		length, err := measureItem(item.Rand, item.Packet, item.Save, item.Var, item.Expr, sizeMapFromEvalContext(ctx))
		if err != nil {
			return false
		}
		buf := make([]byte, length)
		n, err := io.ReadFull(r, buf)
		if err != nil {
			return false
		}
		if n != length {
			return false
		}
		switch {
		case item.Rand > 0:
		case len(item.Packet) > 0:
			if !bytes.Equal(item.Packet, buf[:n]) {
				return false
			}
		case item.Var != "":
			saved, ok := ctx.vars[item.Var]
			if !ok || !bytes.Equal(saved, buf[:n]) {
				return false
			}
		case item.Expr != nil:
			evaluated, err := evaluateExpr(item.Expr, ctx)
			if err != nil {
				return false
			}
			expected, err := evaluated.asBytes()
			if err != nil || !bytes.Equal(expected, buf[:n]) {
				return false
			}
		}
		if item.Save != "" {
			ctx.vars[item.Save] = append([]byte(nil), buf[:n]...)
		}
	}
	return true
}

func writeSequence(w io.Writer, sequence *TCPSequence) bool {
	return writeSequenceWithContext(w, sequence, newEvalContext())
}

func writeSequenceWithContext(w io.Writer, sequence *TCPSequence, ctx *evalContext) bool {
	var merged []byte
	for _, item := range sequence.Sequence {
		if item.DelayMax > 0 {
			if len(merged) > 0 {
				_, err := w.Write(merged)
				if err != nil {
					return false
				}
				merged = nil
			}
			time.Sleep(time.Duration(crypto.RandBetween(item.DelayMin, item.DelayMax)) * time.Millisecond)
		}
		evaluated, err := evaluateItem(item.Rand, item.RandMin, item.RandMax, item.Packet, item.Save, item.Var, item.Expr, ctx)
		if err != nil {
			return false
		}
		merged = append(merged, evaluated...)
	}
	if len(merged) > 0 {
		_, err := w.Write(merged)
		if err != nil {
			return false
		}
		merged = nil
	}
	return true
}

func tcpStateKey(local, remote net.Addr) string {
	localKey := ""
	if local != nil {
		localKey = local.String()
	}
	remoteKey := ""
	if remote != nil {
		remoteKey = remote.String()
	}
	return localKey + "|" + remoteKey
}
