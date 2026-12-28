package buf

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Reader extends io.Reader with MultiBuffer.
type Reader interface {
	// ReadMultiBuffer reads content from underlying reader, and put it into a MultiBuffer.
	ReadMultiBuffer() (MultiBuffer, error)
}

// ErrReadTimeout is an error that happens with IO timeout.
var ErrReadTimeout = errors.New("IO timeout")

// TimeoutReader is a reader that returns error if Read() operation takes longer than the given timeout.
type TimeoutReader interface {
	Reader
	ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error)
}

type TimeoutWrapperReader struct {
	Reader
	stats.Counter
	mu        sync.Mutex
	mb        MultiBuffer
	err       error
	done      chan struct{}
	closedCh  chan struct{}
	abandoned bool
}

func (r *TimeoutWrapperReader) closedChanLocked() <-chan struct{} {
	if r.closedCh == nil {
		r.closedCh = make(chan struct{})
		if r.abandoned {
			close(r.closedCh)
		}
	}
	return r.closedCh
}

func (r *TimeoutWrapperReader) abandon() {
	r.mu.Lock()
	if !r.abandoned {
		r.abandoned = true
		if r.err == nil {
			r.err = io.ErrClosedPipe
		}
		if r.closedCh != nil {
			close(r.closedCh)
		}
	}
	mb := r.mb
	r.mb = nil
	r.mu.Unlock()
	ReleaseMulti(mb)
}

func (r *TimeoutWrapperReader) ReadMultiBuffer() (MultiBuffer, error) {
	r.mu.Lock()
	if r.abandoned {
		r.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	done := r.done
	var closedCh <-chan struct{}
	if done != nil {
		closedCh = r.closedChanLocked()
	}
	r.mu.Unlock()

	if done != nil {
		select {
		case <-done:
		case <-closedCh:
			return nil, io.ErrClosedPipe
		}
		r.mu.Lock()
		if r.abandoned {
			mb := r.mb
			r.mb = nil
			r.err = io.ErrClosedPipe
			if r.done == done {
				r.done = nil
			}
			r.mu.Unlock()
			ReleaseMulti(mb)
			return nil, io.ErrClosedPipe
		}
		mb, err := r.mb, r.err
		r.mb = nil
		r.err = nil
		if r.done == done {
			r.done = nil
		}
		r.mu.Unlock()
		if r.Counter != nil {
			if n := mb.Len(); n > 0 {
				r.Counter.Add(int64(n))
			}
		}
		return mb, err
	}
	mb, err := r.Reader.ReadMultiBuffer()
	if r.Counter != nil {
		if n := mb.Len(); n > 0 {
			r.Counter.Add(int64(n))
		}
	}
	return mb, err
}

func (r *TimeoutWrapperReader) ReadMultiBufferTimeout(duration time.Duration) (MultiBuffer, error) {
	var done chan struct{}
	var closedCh <-chan struct{}
	r.mu.Lock()
	if r.abandoned {
		r.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	if r.done == nil {
		if tr, ok := r.Reader.(TimeoutReader); ok {
			r.mu.Unlock()
			mb, err := tr.ReadMultiBufferTimeout(duration)
			if r.Counter != nil {
				if n := mb.Len(); n > 0 {
					r.Counter.Add(int64(n))
				}
			}
			return mb, err
		}
		done = make(chan struct{})
		r.done = done
		closedCh = r.closedChanLocked()
		r.mu.Unlock()
		go func() {
			mb, err := r.Reader.ReadMultiBuffer()
			r.mu.Lock()
			if r.abandoned {
				r.err = io.ErrClosedPipe
				if r.done == done {
					r.done = nil
				}
				r.mu.Unlock()
				ReleaseMulti(mb)
				close(done)
				return
			}
			r.mb = mb
			r.err = err
			r.mu.Unlock()
			close(done)
		}()
	} else {
		done = r.done
		closedCh = r.closedChanLocked()
		r.mu.Unlock()
	}

	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-done:
		r.mu.Lock()
		if r.abandoned {
			mb := r.mb
			r.mb = nil
			r.err = io.ErrClosedPipe
			if r.done == done {
				r.done = nil
			}
			r.mu.Unlock()
			ReleaseMulti(mb)
			return nil, io.ErrClosedPipe
		}
		mb, err := r.mb, r.err
		r.mb = nil
		r.err = nil
		if r.done == done {
			r.done = nil
		}
		r.mu.Unlock()
		if r.Counter != nil {
			if n := mb.Len(); n > 0 {
				r.Counter.Add(int64(n))
			}
		}
		return mb, err
	case <-closedCh:
		return nil, io.ErrClosedPipe
	case <-timer.C:
		return nil, ErrReadTimeout
	}
}

// Interrupt implements common.Interruptible.
func (r *TimeoutWrapperReader) Interrupt() {
	r.abandon()
	common.Interrupt(r.Reader)
}

// Close implements common.Closable.
func (r *TimeoutWrapperReader) Close() error {
	r.abandon()
	return common.Close(r.Reader)
}

// Writer extends io.Writer with MultiBuffer.
type Writer interface {
	// WriteMultiBuffer writes a MultiBuffer into underlying writer.
	WriteMultiBuffer(MultiBuffer) error
}

// WriteAllBytes ensures all bytes are written into the given writer.
func WriteAllBytes(writer io.Writer, payload []byte, c stats.Counter) error {
	wc := 0
	defer func() {
		if c != nil {
			c.Add(int64(wc))
		}
	}()

	for len(payload) > 0 {
		n, err := writer.Write(payload)
		wc += n
		if err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

func isPacketReader(reader io.Reader) bool {
	_, ok := reader.(net.PacketConn)
	return ok
}

type statMultiBufferReader struct {
	Reader
	counter stats.Counter
}

func (r *statMultiBufferReader) ReadMultiBuffer() (MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if r.counter != nil {
		if n := mb.Len(); n > 0 {
			r.counter.Add(int64(n))
		}
	}
	return mb, err
}

func (r *statMultiBufferReader) Close() error {
	return common.Close(r.Reader)
}

func (r *statMultiBufferReader) Interrupt() {
	common.Interrupt(r.Reader)
}

// NewReader creates a new Reader.
// The Reader instance doesn't take the ownership of reader.
func NewReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}

	iConn := reader
	var counter stats.Counter
	if statConn, ok := reader.(*stat.CounterConnection); ok {
		if statConn == nil || statConn.Connection == nil {
			return &SingleReader{
				Reader: reader,
			}
		}
		iConn = statConn.Connection
		counter = statConn.ReadCounter
		if mr, ok := iConn.(Reader); ok {
			if counter == nil {
				return mr
			}
			return &statMultiBufferReader{
				Reader:  mr,
				counter: counter,
			}
		}
	}

	if isPacketReader(iConn) {
		return &PacketReader{
			Reader: reader,
		}
	}

	_, isFile := iConn.(*os.File)
	if !isFile && useReadV() {
		if sc, ok := iConn.(syscall.Conn); ok {
			rawConn, err := sc.SyscallConn()
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to get sysconn")
			} else {
				return NewReadVReader(iConn, rawConn, counter)
			}
		}
	}

	return &SingleReader{
		Reader: reader,
	}
}

// NewPacketReader creates a new PacketReader based on the given reader.
func NewPacketReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}

	return &PacketReader{
		Reader: reader,
	}
}

func isPacketWriter(writer io.Writer) bool {
	if _, ok := writer.(net.PacketConn); ok {
		return true
	}

	// If the writer doesn't implement syscall.Conn, it is probably not a TCP connection.
	if _, ok := writer.(syscall.Conn); !ok {
		return true
	}
	return false
}

// NewWriter creates a new Writer.
func NewWriter(writer io.Writer) Writer {
	if mw, ok := writer.(Writer); ok {
		if cw, ok := halfCloseConnWriter(writer); ok {
			return &statMultiBufferWriter{
				Writer:      writer,
				writer:      mw,
				closeWriter: cw,
			}
		}
		return mw
	}

	iConn := writer
	var counter stats.Counter
	if statConn, ok := writer.(*stat.CounterConnection); ok && statConn != nil {
		iConn = statConn.Connection
		counter = statConn.WriteCounter
		if mw, ok := iConn.(Writer); ok {
			cw, hasCloseWrite := halfCloseConnWriter(iConn)
			if counter == nil && !hasCloseWrite {
				return mw
			}
			return &statMultiBufferWriter{
				Writer:      statConn,
				writer:      mw,
				counter:     counter,
				closeWriter: cw,
			}
		}
	}

	if isPacketWriter(iConn) {
		return &SequentialWriter{
			Writer: writer,
		}
	}

	return &BufferToBytesWriter{
		Writer:  iConn,
		counter: counter,
	}
}
