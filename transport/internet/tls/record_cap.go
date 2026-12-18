package tls

import (
	"encoding/binary"
	"io"
	gonet "net"
	"sync/atomic"

	"github.com/pires/go-proxyproto"
)

const (
	tlsRecordHeaderLen     = 5
	maxTLSRecordCiphertext = 16384 + 256 // RFC 8446 §5.2
	maxCappedRecords       = 16
)

const (
	capStateIdle int32 = iota
	capStateActive
	capStateDisabled
)

// RecordCapConn caps TLS reads to exact 5-byte record header + payload
// boundaries once activated by SERVER_TRAFFIC_SECRET_0, preventing Go's TLS
// reader from reading ahead into subsequent pipelined records needed for kTLS
// promotion. While inactive (including unauthenticated REALITY probes), it
// delegates ReadFrom/WriteTo directly to preserve zero-copy kernel splice(2).
type RecordCapConn struct {
	gonet.Conn
	tcp           *gonet.TCPConn
	proxy         *proxyproto.Conn
	state         atomic.Int32
	hdr           [tlsRecordHeaderLen]byte
	hdrRead       int
	bodyRem       int
	cappedRecords int
	onAutoDisable func()
	capture       *KeyCapture
}

var (
	_ io.ReaderFrom                                           = (*RecordCapConn)(nil)
	_ io.WriterTo                                             = (*RecordCapConn)(nil)
	_ interface{ CloseWrite() error }                         = (*RecordCapConn)(nil)
	_ interface{ UnderlyingTCPConn() (*gonet.TCPConn, bool) } = (*RecordCapConn)(nil)
)

// NewRecordCapConn wraps a *net.TCPConn or *proxyproto.Conn backed by TCP for
// record-boundary read capping, or returns nil for other connection types.
func NewRecordCapConn(c gonet.Conn) *RecordCapConn {
	if c == nil {
		return nil
	}
	switch v := c.(type) {
	case *gonet.TCPConn:
		if v == nil {
			return nil
		}
		return &RecordCapConn{
			Conn: v,
			tcp:  v,
		}
	case *proxyproto.Conn:
		if v == nil {
			return nil
		}
		tc, ok := v.TCPConn()
		if !ok || tc == nil {
			return nil
		}
		return &RecordCapConn{
			Conn:  v,
			tcp:   tc,
			proxy: v,
		}
	default:
		return nil
	}
}

// SetOnAutoDisable registers a callback invoked once if capping auto-disables.
func (c *RecordCapConn) SetOnAutoDisable(fn func()) {
	if c != nil {
		c.onAutoDisable = fn
	}
}

// SetCapture associates a KeyCapture with this connection for GetConfigForClient hooks.
func (c *RecordCapConn) SetCapture(kc *KeyCapture) {
	if c != nil {
		c.capture = kc
	}
}

// State returns the current atomic capping state (0=idle, 1=active, 2=disabled).
func (c *RecordCapConn) State() int32 {
	if c == nil {
		return capStateDisabled
	}
	return c.state.Load()
}

// EnableCap arms record-boundary read capping unless already permanently disabled.
func (c *RecordCapConn) EnableCap() {
	if c == nil {
		return
	}
	c.state.CompareAndSwap(capStateIdle, capStateActive)
}

// DisableCap permanently disables record-boundary read capping.
func (c *RecordCapConn) DisableCap() {
	if c == nil {
		return
	}
	c.state.Store(capStateDisabled)
}

// IsCapped reports whether record-boundary read capping is currently active.
func (c *RecordCapConn) IsCapped() bool {
	return c != nil && c.state.Load() == capStateActive
}

func (c *RecordCapConn) autoDisable() {
	if c.state.Swap(capStateDisabled) != capStateDisabled && c.onAutoDisable != nil {
		c.onAutoDisable()
	}
}

func (c *RecordCapConn) Read(p []byte) (int, error) {
	if len(p) == 0 || c.state.Load() != capStateActive {
		return c.Conn.Read(p)
	}

	if c.bodyRem == 0 {
		want := min(len(p), tlsRecordHeaderLen-c.hdrRead)
		n, err := c.Conn.Read(p[:want])
		if n > 0 {
			copy(c.hdr[c.hdrRead:], p[:n])
			c.hdrRead += n
			if c.hdrRead == tlsRecordHeaderLen {
				ct := c.hdr[0]
				verMajor := c.hdr[1]
				verMinor := c.hdr[2]
				recLen := int(binary.BigEndian.Uint16(c.hdr[3:5]))
				c.hdrRead = 0
				if ct < 20 || ct > 23 || verMajor != 0x03 || verMinor != 0x03 || recLen > maxTLSRecordCiphertext {
					c.autoDisable()
					return n, err
				}
				if recLen > 0 {
					c.bodyRem = recLen
				} else {
					c.cappedRecords++
					if c.cappedRecords >= maxCappedRecords {
						c.autoDisable()
					}
				}
			}
		}
		return n, err
	}

	want := min(len(p), c.bodyRem)
	n, err := c.Conn.Read(p[:want])
	if n > 0 {
		c.bodyRem -= n
		if c.bodyRem == 0 {
			c.cappedRecords++
			if c.cappedRecords >= maxCappedRecords {
				c.autoDisable()
			}
		}
	}
	return n, err
}

// CloseWrite half-closes the write side of the underlying TCP socket.
func (c *RecordCapConn) CloseWrite() error {
	if c == nil || c.tcp == nil {
		return gonet.ErrClosed
	}
	return c.tcp.CloseWrite()
}

// ReadFrom forwards directly to the underlying socket/proxyproto wrapper to
// preserve zero-copy kernel splice(2) for unauthenticated fallback probes.
func (c *RecordCapConn) ReadFrom(r io.Reader) (int64, error) {
	if c.proxy != nil {
		return c.proxy.ReadFrom(r)
	}
	return c.tcp.ReadFrom(r)
}

// WriteTo preserves zero-copy kernel splice(2) when uncapped, and falls back to
// io.Copy through Read when capping is active so record framing is never bypassed.
func (c *RecordCapConn) WriteTo(w io.Writer) (int64, error) {
	if c.state.Load() == capStateActive {
		return io.Copy(w, struct{ io.Reader }{c})
	}
	if c.proxy != nil {
		return c.proxy.WriteTo(w)
	}
	if rf, ok := w.(io.ReaderFrom); ok {
		return rf.ReadFrom(c.tcp)
	}
	return c.tcp.WriteTo(w)
}

// UnderlyingTCPConn delegates to UnwrapTCPConn so unread proxyproto buffers
// still fail closed.
func (c *RecordCapConn) UnderlyingTCPConn() (*gonet.TCPConn, bool) {
	if c == nil {
		return nil, false
	}
	return UnwrapTCPConn(c.Conn)
}

// UnwrapConn returns the wrapped underlying connection.
func (c *RecordCapConn) UnwrapConn() gonet.Conn {
	if c == nil {
		return nil
	}
	return c.Conn
}

// UnwrapRecordCapConn peels any *RecordCapConn wrapper added by TLS/REALITY Server.
func UnwrapRecordCapConn(conn gonet.Conn) gonet.Conn {
	for range 8 {
		rc, ok := conn.(*RecordCapConn)
		if !ok || rc == nil {
			break
		}
		conn = rc.Conn
	}
	return conn
}
