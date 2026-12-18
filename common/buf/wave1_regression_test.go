package buf_test

import (
	"bytes"
	"errors"
	"io"
	gonet "net"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type eofWithDataReader struct {
	data []byte
	read bool
}

func (r *eofWithDataReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.read {
		return nil, io.EOF
	}
	r.read = true
	b := New()
	b.Write(r.data)
	return MultiBuffer{b}, io.EOF
}

func TestBufferedReaderReadPreservesDataOnEOF(t *testing.T) {
	br := &BufferedReader{Reader: &eofWithDataReader{data: []byte("hello")}}
	out := make([]byte, 3)
	n, err := br.Read(out)
	if err != nil {
		t.Fatalf("first Read err = %v, want nil with buffered remainder", err)
	}
	if string(out[:n]) != "hel" {
		t.Fatalf("first Read = %q, want %q", string(out[:n]), "hel")
	}
	n, err = br.Read(out)
	if err != nil || string(out[:n]) != "lo" {
		t.Fatalf("second Read = (%q, %v), want (%q, nil)", string(out[:n]), err, "lo")
	}
	n, err = br.Read(out)
	if !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("third Read = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestCompactSkipsEmptyBuffers(t *testing.T) {
	empty := New()
	nonEmpty := New()
	nonEmpty.WriteString("ok")
	mb := Compact(MultiBuffer{empty, nonEmpty, New()})
	defer ReleaseMulti(mb)
	if mb.String() != "ok" {
		t.Fatalf("Compact = %q, want %q", mb.String(), "ok")
	}
}

func TestNewReaderUnwrapsCounterConnectionForReadVAndMultiBuffer(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan gonet.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		done <- c
	}()

	cli, err := gonet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-done
	if srv != nil {
		defer srv.Close()
	}

	var rc mockStatCounter
	sc := &stat.CounterConnection{Connection: cli, ReadCounter: &rc}
	r := NewReader(sc)
	if _, ok := r.(*ReadVReader); !ok {
		t.Fatalf("NewReader(*stat.CounterConnection) = %T, want *ReadVReader", r)
	}

	// Also verify multi-buffer Reader unwrapping preserves stats counting.
	mbReader := &eofWithDataReader{data: []byte("abc")}
	type multiConn struct {
		gonet.Conn
		Reader
	}
	var rc2 mockStatCounter
	sc2 := &stat.CounterConnection{
		Connection:  &multiConn{Conn: cli, Reader: mbReader},
		ReadCounter: &rc2,
	}
	r2 := NewReader(sc2)
	mb, err := r2.ReadMultiBuffer()
	ReleaseMulti(mb)
	if !errors.Is(err, io.EOF) || rc2.Value() != 3 {
		t.Fatalf("statMultiBufferReader = (err=%v, count=%d), want (EOF, 3)", err, rc2.Value())
	}
}

type blockingTestReader struct {
	unblock chan struct{}
	called  atomic.Bool
}

func (r *blockingTestReader) ReadMultiBuffer() (MultiBuffer, error) {
	r.called.Store(true)
	<-r.unblock
	b := New()
	b.WriteString("late")
	return MultiBuffer{b}, nil
}

func (r *blockingTestReader) Interrupt() {
	select {
	case <-r.unblock:
	default:
		close(r.unblock)
	}
}

func TestTimeoutWrapperReaderInterruptAndCopyOnceEOF(t *testing.T) {
	br := &blockingTestReader{unblock: make(chan struct{})}
	tw := &TimeoutWrapperReader{Reader: br}

	if _, err := tw.ReadMultiBufferTimeout(10 * time.Millisecond); !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("ReadMultiBufferTimeout = %v, want ErrReadTimeout", err)
	}
	tw.Interrupt()
	time.Sleep(10 * time.Millisecond)

	var dst bytes.Buffer
	tr := &TimeoutWrapperReader{Reader: &eofWithDataReader{data: []byte("tail")}}
	if err := CopyOnceTimeout(tr, NewWriter(&dst), time.Second); !errors.Is(err, io.EOF) {
		t.Fatalf("CopyOnceTimeout = %v, want io.EOF", err)
	}
	if dst.String() != "tail" {
		t.Fatalf("CopyOnceTimeout wrote %q, want %q", dst.String(), "tail")
	}
}

func TestReadVReaderPropagatesResetErrno(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan gonet.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()

	cli, err := gonet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	// Warm ReadVReader past alloc.Current() == 1 so it uses readMulti/readv(2).
	srv.Write(bytes.Repeat([]byte("a"), Size))
	r := NewReader(cli)
	mb, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("warmup ReadMultiBuffer: %v", err)
	}
	ReleaseMulti(mb)

	// Force TCP RST via SO_LINGER{1, 0}.
	srv.(*gonet.TCPConn).SetLinger(0)
	srv.Close()

	mb, err = r.ReadMultiBuffer()
	ReleaseMulti(mb)
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("ReadMultiBuffer after TCP RST = %v, want non-EOF reset error", err)
	}
}

func TestTimeoutWrapperReaderAbandonedReturnsClosedError(t *testing.T) {
	br := &blockingTestReader{unblock: make(chan struct{})}
	tw := &TimeoutWrapperReader{Reader: br}

	if _, err := tw.ReadMultiBufferTimeout(10 * time.Millisecond); !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("ReadMultiBufferTimeout = %v, want ErrReadTimeout", err)
	}

	readErrCh := make(chan error, 1)
	go func() {
		mb, err := tw.ReadMultiBuffer()
		ReleaseMulti(mb)
		readErrCh <- err
	}()

	time.Sleep(10 * time.Millisecond)
	tw.Interrupt()

	select {
	case err := <-readErrCh:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("abandoned ReadMultiBuffer() err = %v, want io.ErrClosedPipe", err)
		}
	case <-time.After(time.Second):
		t.Fatal("abandoned ReadMultiBuffer() timed out")
	}

	if _, err := tw.ReadMultiBufferTimeout(10 * time.Millisecond); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("post-Interrupt ReadMultiBufferTimeout = %v, want io.ErrClosedPipe", err)
	}
}

func TestBufferedWriterLazyAllocAndInterrupt(t *testing.T) {
	bw := NewBufferedWriter(Discard)
	bw.Interrupt()
	if err := bw.SetBuffered(false); err != nil {
		t.Fatalf("SetBuffered(false) error = %v", err)
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}
