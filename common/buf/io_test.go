package buf_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	gonet "net"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type mockStatCounter struct {
	val atomic.Int64
}

func (c *mockStatCounter) Value() int64     { return c.val.Load() }
func (c *mockStatCounter) Set(v int64) int64  { return c.val.Swap(v) }
func (c *mockStatCounter) Add(v int64) int64  { return c.val.Add(v) }

type mockBatchConn struct {
	writeCalls      int
	multiCalls      int
	lastWriteBytes  []byte
	writeErr        error
	writeMultiErr   error
	writtenBuf      bytes.Buffer
}

func (c *mockBatchConn) Read(b []byte) (int, error)         { return 0, io.EOF }
func (c *mockBatchConn) Close() error                       { return nil }
func (c *mockBatchConn) LocalAddr() gonet.Addr              { return &gonet.TCPAddr{} }
func (c *mockBatchConn) RemoteAddr() gonet.Addr             { return &gonet.TCPAddr{} }
func (c *mockBatchConn) SetDeadline(time.Time) error        { return nil }
func (c *mockBatchConn) SetReadDeadline(time.Time) error    { return nil }
func (c *mockBatchConn) SetWriteDeadline(time.Time) error   { return nil }
func (c *mockBatchConn) Write(b []byte) (int, error) {
	c.writeCalls++
	c.lastWriteBytes = append(c.lastWriteBytes[:0], b...)
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.writtenBuf.Write(b)
}
func (c *mockBatchConn) WriteMultiBuffer(mb MultiBuffer) error {
	c.multiCalls++
	defer ReleaseMulti(mb)
	if c.writeMultiErr != nil {
		return c.writeMultiErr
	}
	for _, b := range mb {
		c.writtenBuf.Write(b.Bytes())
	}
	return nil
}

func TestWriterCreation(t *testing.T) {
	tcpServer := tcp.Server{}
	dest, err := tcpServer.Start()
	if err != nil {
		t.Fatal("failed to start tcp server: ", err)
	}
	defer tcpServer.Close()

	conn, err := net.Dial("tcp", dest.NetAddr())
	if err != nil {
		t.Fatal("failed to dial a TCP connection: ", err)
	}
	defer conn.Close()

	{
		writer := NewWriter(conn)
		if _, ok := writer.(*BufferToBytesWriter); !ok {
			t.Fatal("writer is not a BufferToBytesWriter")
		}

		writer2 := NewWriter(writer.(io.Writer))
		if writer2 != writer {
			t.Fatal("writer is not reused")
		}
	}

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()

	{
		writer := NewWriter(tlsConn)
		if _, ok := writer.(*SequentialWriter); !ok {
			t.Fatal("writer is not a SequentialWriter")
		}
	}
}

func TestNewWriterStatCounterConnectionDelegation(t *testing.T) {
	t.Run("nil write counter returns inner writer directly", func(t *testing.T) {
		inner := &mockBatchConn{}
		statConn := &stat.CounterConnection{
			Connection:   inner,
			WriteCounter: nil,
		}
		w := NewWriter(statConn)
		if w != inner {
			t.Fatalf("expected direct inner writer %T, got %T", inner, w)
		}
	})

	t.Run("non-nil write counter batches WriteMultiBuffer and tracks counts accurately", func(t *testing.T) {
		inner := &mockBatchConn{}
		counter := &mockStatCounter{}
		statConn := &stat.CounterConnection{
			Connection:   inner,
			WriteCounter: counter,
		}
		w := NewWriter(statConn)
		if _, ok := w.(*SequentialWriter); ok {
			t.Fatal("expected batch writer wrapper, got SequentialWriter")
		}

		// Idempotent reuse check
		if reused := NewWriter(w.(io.Writer)); reused != w {
			t.Fatal("expected NewWriter to reuse statMultiBufferWriter")
		}

		b1 := New()
		b1.WriteString("hello ")
		b2 := New()
		b2.WriteString("world")
		if err := w.WriteMultiBuffer(MultiBuffer{b1, b2}); err != nil {
			t.Fatalf("WriteMultiBuffer failed: %v", err)
		}
		if inner.multiCalls != 1 || inner.writeCalls != 0 {
			t.Fatalf("expected 1 WriteMultiBuffer and 0 Write calls, got multi=%d write=%d", inner.multiCalls, inner.writeCalls)
		}
		if counter.Value() != 11 {
			t.Fatalf("counter mismatch: got %d, want 11", counter.Value())
		}
		if inner.writtenBuf.String() != "hello world" {
			t.Fatalf("written data mismatch: got %q", inner.writtenBuf.String())
		}

		// Single Write via io.Writer counts once through statConn
		n, err := w.(io.Writer).Write([]byte("!"))
		if err != nil || n != 1 {
			t.Fatalf("io.Writer.Write returned (%d, %v)", n, err)
		}
		if counter.Value() != 12 {
			t.Fatalf("expected counter=12 after single Write, got %d", counter.Value())
		}

		// Error in WriteMultiBuffer must not increment counter
		inner.writeMultiErr = errors.New("boom")
		b3 := New()
		b3.WriteString("fail")
		if err := w.WriteMultiBuffer(MultiBuffer{b3}); err == nil {
			t.Fatal("expected error")
		}
		if counter.Value() != 12 {
			t.Fatalf("counter incremented on failed WriteMultiBuffer: got %d, want 12", counter.Value())
		}
	})
}
