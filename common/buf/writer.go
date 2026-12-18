package buf

import (
	"io"
	"net"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/stats"
)

// BufferToBytesWriter is a Writer that writes alloc.Buffer into underlying writer.
type BufferToBytesWriter struct {
	io.Writer

	counter stats.Counter
	cache   [][]byte
}

// WriteMultiBuffer implements Writer. This method takes ownership of the given buffer.
func (w *BufferToBytesWriter) WriteMultiBuffer(mb MultiBuffer) error {
	defer ReleaseMulti(mb)

	size := mb.Len()
	if size == 0 {
		return nil
	}

	if len(mb) == 1 {
		return WriteAllBytes(w.Writer, mb[0].Bytes(), w.counter)
	}

	if cap(w.cache) < len(mb) {
		w.cache = make([][]byte, 0, len(mb))
	}

	bs := w.cache
	for _, b := range mb {
		bs = append(bs, b.Bytes())
	}

	defer func() {
		for idx := range bs {
			bs[idx] = nil
		}
	}()

	nb := net.Buffers(bs)
	wc := int64(0)
	defer func() {
		if w.counter != nil {
			w.counter.Add(wc)
		}
	}()
	for size > 0 {
		n, err := nb.WriteTo(w.Writer)
		wc += n
		if err != nil {
			return err
		}
		size -= int32(n)
	}

	return nil
}

// ReadFrom implements io.ReaderFrom.
func (w *BufferToBytesWriter) ReadFrom(reader io.Reader) (int64, error) {
	var sc SizeCounter
	err := Copy(NewReader(reader), w, CountSize(&sc))
	return sc.Size, err
}

// BufferedWriter is a Writer with internal buffer.
type BufferedWriter struct {
	sync.Mutex
	writer    Writer
	buffer    *Buffer
	buffered  bool
	flushNext bool
}

// NewBufferedWriter creates a new BufferedWriter.
func NewBufferedWriter(writer Writer) *BufferedWriter {
	return &BufferedWriter{
		writer:   writer,
		buffered: true,
	}
}

// WriteByte implements io.ByteWriter.
func (w *BufferedWriter) WriteByte(c byte) error {
	return common.Error2(w.Write([]byte{c}))
}

// Write implements io.Writer.
func (w *BufferedWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}

	w.Lock()
	defer w.Unlock()

	if !w.buffered {
		if writer, ok := w.writer.(io.Writer); ok {
			return writer.Write(b)
		}
	}

	totalBytes := 0
	for len(b) > 0 {
		if w.buffer == nil {
			w.buffer = New()
		}

		nBytes, err := w.buffer.Write(b)
		totalBytes += nBytes

		// ErrBufferFull means a partial write, so flush below and continue
		if err != nil && err != ErrBufferFull {
			return totalBytes, err
		}
		if !w.buffered || w.buffer.IsFull() {
			if err := w.flushInternal(); err != nil {
				return totalBytes, err
			}
		}
		b = b[nBytes:]
	}

	return totalBytes, nil
}

// WriteMultiBuffer implements Writer. It takes ownership of the given MultiBuffer.
func (w *BufferedWriter) WriteMultiBuffer(b MultiBuffer) error {
	if b.IsEmpty() {
		ReleaseMulti(b)
		return nil
	}

	w.Lock()
	defer w.Unlock()

	if !w.buffered {
		return w.writer.WriteMultiBuffer(b)
	}

	reader := MultiBufferContainer{
		MultiBuffer: b,
	}
	defer reader.Close()

	for !reader.MultiBuffer.IsEmpty() {
		if w.buffer == nil {
			w.buffer = New()
		}
		common.Must2(w.buffer.ReadFrom(&reader))
		if w.buffer.IsFull() {
			if err := w.flushInternal(); err != nil {
				return err
			}
		}
	}

	if w.flushNext {
		w.buffered = false
		w.flushNext = false
		return w.flushInternal()
	}

	return nil
}

// Flush flushes buffered content into underlying writer.
func (w *BufferedWriter) Flush() error {
	w.Lock()
	defer w.Unlock()

	return w.flushInternal()
}

func (w *BufferedWriter) flushInternal() error {
	if w.buffer.IsEmpty() {
		if w.buffer != nil {
			w.buffer.Release()
			w.buffer = nil
		}
		return nil
	}

	b := w.buffer
	w.buffer = nil

	if writer, ok := w.writer.(io.Writer); ok {
		err := WriteAllBytes(writer, b.Bytes(), nil)
		b.Release()
		return err
	}

	return w.writer.WriteMultiBuffer(MultiBuffer{b})
}

// SetBuffered sets whether the internal buffer is used. If set to false, Flush() will be called to clear the buffer.
func (w *BufferedWriter) SetBuffered(f bool) error {
	w.Lock()
	defer w.Unlock()

	w.buffered = f
	if !f {
		return w.flushInternal()
	}
	return nil
}

// SetFlushNext will wait the next WriteMultiBuffer to flush and set buffered = false
func (w *BufferedWriter) SetFlushNext() {
	w.Lock()
	defer w.Unlock()
	w.flushNext = true
}

// ReadFrom implements io.ReaderFrom.
func (w *BufferedWriter) ReadFrom(reader io.Reader) (int64, error) {
	if err := w.SetBuffered(false); err != nil {
		return 0, err
	}

	var sc SizeCounter
	err := Copy(NewReader(reader), w, CountSize(&sc))
	return sc.Size, err
}

// Close implements io.Closable.
func (w *BufferedWriter) Close() error {
	flushErr := w.Flush()
	w.Lock()
	if w.buffer != nil {
		w.buffer.Release()
		w.buffer = nil
	}
	w.Unlock()
	closeErr := common.Close(w.writer)
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

func (w *BufferedWriter) Interrupt() {
	w.Lock()
	if w.buffer != nil {
		w.buffer.Release()
		w.buffer = nil
	}
	w.Unlock()
	common.Interrupt(w.writer)
}

// SequentialWriter is a Writer that writes MultiBuffer sequentially into the underlying io.Writer.
type SequentialWriter struct {
	io.Writer
}

// WriteMultiBuffer implements Writer.
func (w *SequentialWriter) WriteMultiBuffer(mb MultiBuffer) error {
	mb, err := WriteMultiBuffer(w.Writer, mb)
	ReleaseMulti(mb)
	return err
}

type closeWriter interface {
	CloseWrite() error
}

func halfCloseConnWriter(w io.Writer) (closeWriter, bool) {
	if _, isConn := w.(net.Conn); !isConn {
		return nil, false
	}
	cw, ok := w.(closeWriter)
	return cw, ok
}

// statMultiBufferWriter delegates WriteMultiBuffer to an inner buf.Writer
// while optionally accounting written bytes to a *stat.CounterConnection's
// WriteCounter and preserving half-close semantics on net.Conn writers that
// support CloseWrite().
// Embedding the original io.Writer keeps single Write calls (e.g. from
// BufferedWriter) accurately counted without double-counting, while hiding
// net.Conn so repeated NewWriter calls remain idempotent.
// Per buf.Writer's (error)-only WriteMultiBuffer signature, WriteCounter is
// incremented only when err == nil; bytes written before a mid-batch failure
// are not accounted.
type statMultiBufferWriter struct {
	io.Writer
	writer      Writer
	counter     stats.Counter
	closeWriter closeWriter
}

func (w *statMultiBufferWriter) WriteMultiBuffer(mb MultiBuffer) error {
	size := int64(mb.Len())
	err := w.writer.WriteMultiBuffer(mb)
	if err == nil && w.counter != nil && size > 0 {
		w.counter.Add(size)
	}
	return err
}

// Close implements common.Closable. When wrapping a bidirectional net.Conn
// that supports write half-close (e.g. *reality.Conn, *tls.Conn), Close
// delegates to CloseWrite so the peer's read/uplink half stays open and
// Linux does not emit a TCP RST on unread receive-queue bytes.
func (w *statMultiBufferWriter) Close() error {
	if w.closeWriter != nil {
		return w.closeWriter.CloseWrite()
	}
	return common.Close(w.Writer)
}

// Interrupt implements common.Interruptible. Unlike Close, Interrupt aborts
// the underlying connection immediately via Interrupt() or full Close().
func (w *statMultiBufferWriter) Interrupt() {
	if i, ok := w.Writer.(common.Interruptible); ok {
		i.Interrupt()
		return
	}
	if i, ok := w.writer.(common.Interruptible); ok {
		i.Interrupt()
		return
	}
	_ = common.Close(w.Writer)
}

type noOpWriter byte

func (noOpWriter) WriteMultiBuffer(b MultiBuffer) error {
	ReleaseMulti(b)
	return nil
}

func (noOpWriter) Write(b []byte) (int, error) {
	return len(b), nil
}

func (noOpWriter) ReadFrom(reader io.Reader) (int64, error) {
	b := New()
	defer b.Release()

	totalBytes := int64(0)
	for {
		b.Clear()
		_, err := b.ReadFrom(reader)
		totalBytes += int64(b.Len())
		if err != nil {
			if errors.Cause(err) == io.EOF {
				return totalBytes, nil
			}
			return totalBytes, err
		}
	}
}

var (
	// Discard is a Writer that swallows all contents written in.
	Discard Writer = noOpWriter(0)

	// DiscardBytes is an io.Writer that swallows all contents written in.
	DiscardBytes io.Writer = noOpWriter(0)
)
