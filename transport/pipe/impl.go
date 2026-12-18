package pipe

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/signal/done"
)

type state byte

const (
	open state = iota
	closed
	errord
)

type pipeOption struct {
	limit           int32 // maximum buffer size in bytes
	discardOverflow bool
}

func (o *pipeOption) isFull(curSize int32) bool {
	return o.limit >= 0 && curSize > o.limit
}

type pipe struct {
	sync.Mutex
	data        buf.MultiBuffer
	dataLen     atomic.Int32
	waitWriters int32
	readSignal  signal.Notifier
	writeSignal signal.Notifier
	done        done.Instance
	errChan     chan error
	option      pipeOption
	state       state
	reader      Reader
	writer      Writer
}

var (
	errBufferFull = errors.New("buffer full")
	errSlowDown   = errors.New("slow down")
)

func (p *pipe) Len() int32 {
	return p.dataLen.Load()
}

func (p *pipe) getState(forRead bool) error {
	switch p.state {
	case open:
		if !forRead && p.option.isFull(p.dataLen.Load()) {
			return errBufferFull
		}
		return nil
	case closed:
		if !forRead {
			return io.ErrClosedPipe
		}
		if !p.data.IsEmpty() {
			return nil
		}
		return io.EOF
	case errord:
		return io.ErrClosedPipe
	default:
		panic("impossible case")
	}
}

func (p *pipe) readMultiBufferInternal() (buf.MultiBuffer, error, bool) {
	p.Lock()
	defer p.Unlock()

	notifyWrite := p.waitWriters > 0
	if err := p.getState(true); err != nil {
		return nil, err, notifyWrite
	}

	data := p.data
	p.data = nil
	p.dataLen.Store(0)
	return data, nil, notifyWrite
}

func (p *pipe) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		data, err, notifyWrite := p.readMultiBufferInternal()
		if notifyWrite {
			p.writeSignal.Signal()
		}
		if data != nil || err != nil {
			return data, err
		}

		select {
		case <-p.readSignal.Wait():
		case <-p.done.Wait():
		case err = <-p.errChan:
			return nil, err
		}
	}
}

func (p *pipe) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	data, err, notifyWrite := p.readMultiBufferInternal()
	if notifyWrite {
		p.writeSignal.Signal()
	}
	if data != nil || err != nil {
		return data, err
	}

	timer := time.NewTimer(d)
	defer timer.Stop()

	for {
		select {
		case <-p.readSignal.Wait():
		case <-p.done.Wait():
		case err = <-p.errChan:
			return nil, err
		case <-timer.C:
			return nil, buf.ErrReadTimeout
		}

		data, err, notifyWrite = p.readMultiBufferInternal()
		if notifyWrite {
			p.writeSignal.Signal()
		}
		if data != nil || err != nil {
			return data, err
		}
	}
}

func (p *pipe) writeMultiBufferInternal(mb buf.MultiBuffer, wasWaiting bool) (error, bool, bool) {
	p.Lock()
	defer p.Unlock()

	if wasWaiting {
		p.waitWriters--
	}
	if err := p.getState(false); err != nil {
		if err == errBufferFull && !p.option.discardOverflow {
			p.waitWriters++
		}
		return err, false, false
	}

	wasEmpty := p.data == nil
	if wasEmpty {
		p.data = mb
	} else {
		p.data, _ = buf.MergeMulti(p.data, mb)
	}
	newLen := p.data.Len()
	p.dataLen.Store(newLen)
	return nil, wasEmpty, p.waitWriters > 0 && !p.option.isFull(newLen)
}

func (p *pipe) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		buf.ReleaseMulti(mb)
		return nil
	}

	waiting := false
	for {
		err, notifyRead, notifyNextWriter := p.writeMultiBufferInternal(mb, waiting)
		waiting = false
		if err == nil {
			if notifyRead {
				p.readSignal.Signal()
			}
			if notifyNextWriter {
				p.writeSignal.Signal()
			}
			return nil
		}

		if err == errBufferFull {
			if p.option.discardOverflow {
				buf.ReleaseMulti(mb)
				return nil
			}
			waiting = true
			select {
			case <-p.writeSignal.Wait():
				continue
			case <-p.done.Wait():
				p.Lock()
				p.waitWriters--
				p.Unlock()
				buf.ReleaseMulti(mb)
				return io.ErrClosedPipe
			}
		}

		buf.ReleaseMulti(mb)
		p.readSignal.Signal()
		return err
	}
}

func (p *pipe) Close() error {
	p.Lock()
	defer p.Unlock()

	if p.state == closed || p.state == errord {
		return nil
	}

	p.state = closed
	common.Must(p.done.Close())
	return nil
}

// Interrupt implements common.Interruptible.
func (p *pipe) Interrupt() {
	p.Lock()
	defer p.Unlock()

	if !p.data.IsEmpty() {
		buf.ReleaseMulti(p.data)
		p.data = nil
		p.dataLen.Store(0)
		if p.state == closed {
			p.state = errord
		}
	}

	if p.state == closed || p.state == errord {
		return
	}

	p.state = errord

	common.Must(p.done.Close())
}
