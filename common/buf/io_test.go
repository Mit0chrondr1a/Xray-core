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

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type mockStatCounter struct {
	val atomic.Int64
}

func (c *mockStatCounter) Value() int64      { return c.val.Load() }
func (c *mockStatCounter) Set(v int64) int64 { return c.val.Swap(v) }
func (c *mockStatCounter) Add(v int64) int64 { return c.val.Add(v) }

type mockBatchConn struct {
	writeCalls      int
	multiCalls      int
	closeCalls      int
	releasedBuffers int
	lastWriteBytes  []byte
	writeErr        error
	writeMultiErr   error
	closeErr        error
	writtenBuf      bytes.Buffer
}

func (c *mockBatchConn) Read(b []byte) (int, error)       { return 0, io.EOF }
func (c *mockBatchConn) Close() error                     { c.closeCalls++; return c.closeErr }
func (c *mockBatchConn) LocalAddr() gonet.Addr            { return &gonet.TCPAddr{} }
func (c *mockBatchConn) RemoteAddr() gonet.Addr           { return &gonet.TCPAddr{} }
func (c *mockBatchConn) SetDeadline(time.Time) error      { return nil }
func (c *mockBatchConn) SetReadDeadline(time.Time) error  { return nil }
func (c *mockBatchConn) SetWriteDeadline(time.Time) error { return nil }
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
	c.releasedBuffers += len(mb)
	defer ReleaseMulti(mb)
	if c.writeMultiErr != nil {
		return c.writeMultiErr
	}
	for _, b := range mb {
		c.writtenBuf.Write(b.Bytes())
	}
	return nil
}

type mockInterruptibleBatchConn struct {
	mockBatchConn
	interruptCalls int
}

func (c *mockInterruptibleBatchConn) Interrupt() {
	c.interruptCalls++
}

type mockHalfCloseBatchConn struct {
	mockBatchConn
	closeWriteCalls int
	closeWriteErr   error
}

func (c *mockHalfCloseBatchConn) CloseWrite() error {
	c.closeWriteCalls++
	return c.closeWriteErr
}

type mockInterruptibleHalfCloseBatchConn struct {
	mockHalfCloseBatchConn
	interruptCalls int
}

func (c *mockInterruptibleHalfCloseBatchConn) Interrupt() {
	c.interruptCalls++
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

		// Multi-buffer batch (8 small buffers simulating a 4-frame XUDP batch)
		var batch MultiBuffer
		var wantBatch bytes.Buffer
		for i := range 4 {
			hdr := New()
			hdr.Write([]byte{byte(i), 0x01, 0x02, 0x03})
			wantBatch.Write(hdr.Bytes())
			payload := New()
			payload.WriteString("frame-payload")
			wantBatch.Write(payload.Bytes())
			batch = append(batch, hdr, payload)
		}
		if err := w.WriteMultiBuffer(batch); err != nil {
			t.Fatalf("8-buffer WriteMultiBuffer failed: %v", err)
		}
		if inner.multiCalls != 2 || inner.writeCalls != 1 {
			t.Fatalf("expected multi=2 write=1, got multi=%d write=%d", inner.multiCalls, inner.writeCalls)
		}
		wantTotal := int64(12 + wantBatch.Len())
		if counter.Value() != wantTotal {
			t.Fatalf("counter mismatch after 8-buffer batch: got %d, want %d", counter.Value(), wantTotal)
		}
		for i, b := range batch {
			if b != nil {
				t.Fatalf("batch[%d] was not released", i)
			}
		}

		// Error in WriteMultiBuffer must not increment counter and must release all buffers
		releasedBefore := inner.releasedBuffers
		inner.writeMultiErr = errors.New("boom")
		b3 := New()
		b3.WriteString("fail-1")
		b4 := New()
		b4.WriteString("fail-2")
		failMB := MultiBuffer{b3, b4}
		if err := w.WriteMultiBuffer(failMB); !errors.Is(err, inner.writeMultiErr) {
			t.Fatalf("expected error %v, got %v", inner.writeMultiErr, err)
		}
		if counter.Value() != wantTotal {
			t.Fatalf("counter incremented on failed WriteMultiBuffer: got %d, want %d", counter.Value(), wantTotal)
		}
		if inner.releasedBuffers != releasedBefore+2 {
			t.Fatalf("expected 2 released buffers on error, got %d", inner.releasedBuffers-releasedBefore)
		}
		for i, b := range failMB {
			if b != nil {
				t.Fatalf("failMB[%d] was not released on error", i)
			}
		}
	})
}

func TestStatMultiBufferWriterCloseAndInterruptSymmetry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		withCounter bool
	}{
		{name: "WriteCounter_nil", withCounter: false},
		{name: "WriteCounter_non_nil", withCounter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newStatConn := func(inner stat.Connection) (*stat.CounterConnection, *mockStatCounter) {
				var counter *mockStatCounter
				sc := &stat.CounterConnection{Connection: inner}
				if tc.withCounter {
					counter = &mockStatCounter{}
					sc.WriteCounter = counter
				}
				return sc, counter
			}

			t.Run("Close propagates and returns error", func(t *testing.T) {
				wantErr := errors.New("close failed")
				inner := &mockBatchConn{closeErr: wantErr}
				sc, _ := newStatConn(inner)
				w := NewWriter(sc)

				if err := common.Close(w); !errors.Is(err, wantErr) {
					t.Fatalf("common.Close error = %v, want %v", err, wantErr)
				}
				if inner.closeCalls != 1 {
					t.Fatalf("inner.closeCalls = %d, want 1", inner.closeCalls)
				}
			})

			t.Run("Interrupt falls back to Close on non-Interruptible conn", func(t *testing.T) {
				inner := &mockBatchConn{}
				sc, _ := newStatConn(inner)
				w := NewWriter(sc)

				_ = common.Interrupt(w)
				if inner.closeCalls != 1 {
					t.Fatalf("inner.closeCalls = %d, want 1", inner.closeCalls)
				}
			})

			t.Run("Interrupt delegates to Interrupt on Interruptible conn", func(t *testing.T) {
				inner := &mockInterruptibleBatchConn{}
				sc, _ := newStatConn(inner)
				w := NewWriter(sc)

				if err := common.Interrupt(w); err != nil {
					t.Fatalf("common.Interrupt error = %v, want nil", err)
				}
				if inner.interruptCalls != 1 || inner.closeCalls != 0 {
					t.Fatalf("got interrupt=%d close=%d, want interrupt=1 close=0", inner.interruptCalls, inner.closeCalls)
				}
			})

			t.Run("BufferedWriter.Close flushes counts and closes inner", func(t *testing.T) {
				wantErr := errors.New("buffered close err")
				inner := &mockBatchConn{closeErr: wantErr}
				sc, counter := newStatConn(inner)
				bw := NewBufferedWriter(NewWriter(sc))

				if _, err := bw.Write([]byte("pending")); err != nil {
					t.Fatalf("bw.Write failed: %v", err)
				}
				if err := bw.Close(); !errors.Is(err, wantErr) {
					t.Fatalf("bw.Close error = %v, want %v", err, wantErr)
				}
				if inner.writtenBuf.String() != "pending" {
					t.Fatalf("flushed bytes = %q, want %q", inner.writtenBuf.String(), "pending")
				}
				if inner.closeCalls != 1 {
					t.Fatalf("inner.closeCalls = %d, want 1", inner.closeCalls)
				}
				if counter != nil && counter.Value() != 7 {
					t.Fatalf("counter = %d, want 7 (no double-count)", counter.Value())
				}
			})

			t.Run("BufferedWriter.Interrupt on non-Interruptible conn closes without flushing", func(t *testing.T) {
				inner := &mockBatchConn{}
				sc, counter := newStatConn(inner)
				bw := NewBufferedWriter(NewWriter(sc))

				if _, err := bw.Write([]byte("drop-me")); err != nil {
					t.Fatalf("bw.Write failed: %v", err)
				}
				bw.Interrupt()
				if inner.closeCalls != 1 {
					t.Fatalf("inner.closeCalls = %d, want 1", inner.closeCalls)
				}
				if inner.writtenBuf.Len() != 0 {
					t.Fatalf("expected buffered bytes not flushed, got %q", inner.writtenBuf.String())
				}
				if counter != nil && counter.Value() != 0 {
					t.Fatalf("counter = %d, want 0", counter.Value())
				}
			})

			t.Run("BufferedWriter.Interrupt on Interruptible conn interrupts without closing or flushing", func(t *testing.T) {
				inner := &mockInterruptibleBatchConn{}
				sc, counter := newStatConn(inner)
				bw := NewBufferedWriter(NewWriter(sc))

				if _, err := bw.Write([]byte("drop-me")); err != nil {
					t.Fatalf("bw.Write failed: %v", err)
				}
				bw.Interrupt()
				if inner.interruptCalls != 1 || inner.closeCalls != 0 {
					t.Fatalf("got interrupt=%d close=%d, want interrupt=1 close=0", inner.interruptCalls, inner.closeCalls)
				}
				if inner.writtenBuf.Len() != 0 {
					t.Fatalf("expected buffered bytes not flushed, got %q", inner.writtenBuf.String())
				}
				if counter != nil && counter.Value() != 0 {
					t.Fatalf("counter = %d, want 0", counter.Value())
				}
			})
		})
	}
}

func TestNewWriterHalfCloseBatchConn(t *testing.T) {
	modes := []struct {
		name string
		wrap func(inner stat.Connection) (io.Writer, *mockStatCounter)
	}{
		{
			name: "direct_stats_off",
			wrap: func(inner stat.Connection) (io.Writer, *mockStatCounter) {
				return inner, nil
			},
		},
		{
			name: "stats_counter_nil",
			wrap: func(inner stat.Connection) (io.Writer, *mockStatCounter) {
				return &stat.CounterConnection{Connection: inner}, nil
			},
		},
		{
			name: "stats_counter_active",
			wrap: func(inner stat.Connection) (io.Writer, *mockStatCounter) {
				c := &mockStatCounter{}
				return &stat.CounterConnection{Connection: inner, WriteCounter: c}, c
			},
		},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Run("Close calls CloseWrite not Close and preserves batching/idempotency", func(t *testing.T) {
				wantErr := errors.New("close_write failed")
				inner := &mockHalfCloseBatchConn{closeWriteErr: wantErr}
				raw, counter := mode.wrap(inner)
				w := NewWriter(raw)

				// Idempotent reuse check
				if reused := NewWriter(w.(io.Writer)); reused != w {
					t.Fatal("expected NewWriter to reuse half-close wrapper")
				}

				b1 := New()
				b1.WriteString("hello ")
				b2 := New()
				b2.WriteString("ktls")
				if err := w.WriteMultiBuffer(MultiBuffer{b1, b2}); err != nil {
					t.Fatalf("WriteMultiBuffer failed: %v", err)
				}
				if inner.multiCalls != 1 || inner.writeCalls != 0 {
					t.Fatalf("got multi=%d write=%d, want multi=1 write=0", inner.multiCalls, inner.writeCalls)
				}
				if inner.writtenBuf.String() != "hello ktls" {
					t.Fatalf("written = %q, want %q", inner.writtenBuf.String(), "hello ktls")
				}
				if counter != nil && counter.Value() != 10 {
					t.Fatalf("counter = %d, want 10", counter.Value())
				}

				if err := common.Close(w); !errors.Is(err, wantErr) {
					t.Fatalf("common.Close error = %v, want %v", err, wantErr)
				}
				if inner.closeWriteCalls != 1 || inner.closeCalls != 0 {
					t.Fatalf("got closeWrite=%d close=%d, want closeWrite=1 close=0", inner.closeWriteCalls, inner.closeCalls)
				}
			})

			t.Run("Interrupt calls full Close on non-Interruptible half-close conn", func(t *testing.T) {
				inner := &mockHalfCloseBatchConn{}
				raw, _ := mode.wrap(inner)
				w := NewWriter(raw)

				_ = common.Interrupt(w)
				if inner.closeCalls != 1 || inner.closeWriteCalls != 0 {
					t.Fatalf("got close=%d closeWrite=%d, want close=1 closeWrite=0", inner.closeCalls, inner.closeWriteCalls)
				}
			})

			t.Run("Interrupt calls Interrupt on Interruptible half-close conn", func(t *testing.T) {
				inner := &mockInterruptibleHalfCloseBatchConn{}
				raw, _ := mode.wrap(inner)
				w := NewWriter(raw)

				if err := common.Interrupt(w); err != nil {
					t.Fatalf("common.Interrupt error = %v, want nil", err)
				}
				if inner.interruptCalls != 1 || inner.closeCalls != 0 || inner.closeWriteCalls != 0 {
					t.Fatalf("got interrupt=%d close=%d closeWrite=%d, want 1/0/0", inner.interruptCalls, inner.closeCalls, inner.closeWriteCalls)
				}
			})

			t.Run("BufferedWriter.Close flushes counts and calls CloseWrite not Close", func(t *testing.T) {
				wantErr := errors.New("buffered close_write err")
				inner := &mockHalfCloseBatchConn{closeWriteErr: wantErr}
				raw, counter := mode.wrap(inner)
				bw := NewBufferedWriter(NewWriter(raw))

				if _, err := bw.Write([]byte("pending")); err != nil {
					t.Fatalf("bw.Write failed: %v", err)
				}
				if err := bw.Close(); !errors.Is(err, wantErr) {
					t.Fatalf("bw.Close error = %v, want %v", err, wantErr)
				}
				if inner.writtenBuf.String() != "pending" {
					t.Fatalf("flushed = %q, want %q", inner.writtenBuf.String(), "pending")
				}
				if inner.closeWriteCalls != 1 || inner.closeCalls != 0 {
					t.Fatalf("got closeWrite=%d close=%d, want closeWrite=1 close=0", inner.closeWriteCalls, inner.closeCalls)
				}
				if counter != nil && counter.Value() != 7 {
					t.Fatalf("counter = %d, want 7 (no double-count)", counter.Value())
				}
			})

			t.Run("BufferedWriter.Interrupt drops buffer and calls full Close", func(t *testing.T) {
				inner := &mockHalfCloseBatchConn{}
				raw, counter := mode.wrap(inner)
				bw := NewBufferedWriter(NewWriter(raw))

				if _, err := bw.Write([]byte("drop-me")); err != nil {
					t.Fatalf("bw.Write failed: %v", err)
				}
				bw.Interrupt()
				if inner.closeCalls != 1 || inner.closeWriteCalls != 0 {
					t.Fatalf("got close=%d closeWrite=%d, want close=1 closeWrite=0", inner.closeCalls, inner.closeWriteCalls)
				}
				if inner.writtenBuf.Len() != 0 {
					t.Fatalf("expected buffered bytes not flushed, got %q", inner.writtenBuf.String())
				}
				if counter != nil && counter.Value() != 0 {
					t.Fatalf("counter = %d, want 0", counter.Value())
				}
			})

			t.Run("BufferedWriter.Interrupt delegates to Interrupt on Interruptible half-close conn", func(t *testing.T) {
				inner := &mockInterruptibleHalfCloseBatchConn{}
				raw, counter := mode.wrap(inner)
				bw := NewBufferedWriter(NewWriter(raw))

				if _, err := bw.Write([]byte("drop-me")); err != nil {
					t.Fatalf("bw.Write failed: %v", err)
				}
				bw.Interrupt()
				if inner.interruptCalls != 1 || inner.closeCalls != 0 || inner.closeWriteCalls != 0 {
					t.Fatalf("got interrupt=%d close=%d closeWrite=%d, want 1/0/0", inner.interruptCalls, inner.closeCalls, inner.closeWriteCalls)
				}
				if inner.writtenBuf.Len() != 0 {
					t.Fatalf("expected buffered bytes not flushed, got %q", inner.writtenBuf.String())
				}
				if counter != nil && counter.Value() != 0 {
					t.Fatalf("counter = %d, want 0", counter.Value())
				}
			})
		})
	}
}

func TestNewWriterAndReaderTypedNilCounterConnection(t *testing.T) {
	var nilStat *stat.CounterConnection

	w := NewWriter(nilStat)
	if _, ok := w.(*SequentialWriter); !ok {
		t.Fatalf("NewWriter(typed-nil *CounterConnection) = %T, want *SequentialWriter", w)
	}

	r := NewReader(nilStat)
	if _, ok := r.(*SingleReader); !ok {
		t.Fatalf("NewReader(typed-nil *CounterConnection) = %T, want *SingleReader", r)
	}
}
