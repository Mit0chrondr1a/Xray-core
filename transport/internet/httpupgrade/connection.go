package httpupgrade

import (
	"io"
	"net"
	"sync"
)

type connection struct {
	net.Conn
	remoteAddr net.Addr
	mu         sync.Mutex
	leftover   []byte
}

func newConnection(conn net.Conn, remoteAddr net.Addr, leftover []byte) *connection {
	return &connection{
		Conn:       conn,
		remoteAddr: remoteAddr,
		leftover:   leftover,
	}
}

func (c *connection) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return c.Conn.Read(b)
	}
	c.mu.Lock()
	if len(c.leftover) > 0 {
		n := copy(b, c.leftover)
		c.leftover = c.leftover[n:]
		if len(c.leftover) == 0 {
			c.leftover = nil
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(b)
}

func (c *connection) WriteTo(w io.Writer) (int64, error) {
	var total int64
	c.mu.Lock()
	if len(c.leftover) > 0 {
		buf := c.leftover
		c.leftover = nil
		c.mu.Unlock()
		n, err := w.Write(buf)
		total += int64(n)
		if err != nil {
			return total, err
		}
	} else {
		c.mu.Unlock()
	}
	n, err := io.Copy(w, c.Conn)
	return total + n, err
}

func (c *connection) RemoteAddr() net.Addr {
	return c.remoteAddr
}
