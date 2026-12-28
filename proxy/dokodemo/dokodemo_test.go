package dokodemo

import (
	"errors"
	"io"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type stubPacketConn struct {
	gonet.PacketConn
	writeErr error
	closed   bool
}

func (c *stubPacketConn) WriteTo(p []byte, addr gonet.Addr) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *stubPacketConn) Close() error {
	c.closed = true
	return nil
}

func TestPacketWriterDropConnPreservesPrimaryAndPropagatesClosed(t *testing.T) {
	primary := &stubPacketConn{writeErr: errors.New("temp send error")}
	dest := net.UDPDestination(net.ParseAddress("1.2.3.4"), 53)
	back := &gonet.UDPAddr{IP: gonet.ParseIP("127.0.0.1"), Port: 12345}

	w := NewPacketWriter(primary, &dest, 0, back).(*PacketWriter)

	b := buf.New()
	_, _ = b.Write([]byte("pkt"))
	b.UDP = &dest
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if primary.closed {
		t.Fatal("dropConn must not close primary w.conn")
	}

	_ = w.Close()
	b1 := buf.New()
	_, _ = b1.Write([]byte("p1"))
	b1.UDP = &dest
	b2 := buf.New()
	_, _ = b2.Write([]byte("p2"))
	b2.UDP = &dest
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b1, b2}); err != io.ErrClosedPipe {
		t.Fatalf("WriteMultiBuffer after Close = %v, want io.ErrClosedPipe", err)
	}
}
