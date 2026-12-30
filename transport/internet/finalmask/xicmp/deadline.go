package xicmp

import (
	"io"
	"os"
	"sync"
	"time"
)

type readDeadline struct {
	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{}
}

func (d *readDeadline) initLocked() {
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
}

func (d *readDeadline) set(t time.Time) {
	d.mu.Lock()
	d.initLocked()
	d.deadline = t
	close(d.changed)
	d.changed = make(chan struct{})
	d.mu.Unlock()
}

func (d *readDeadline) readPacket(readCh <-chan packet, readDone <-chan struct{}) (packet, error) {
	for {
		d.mu.Lock()
		d.initLocked()
		rd := d.deadline
		ch := d.changed
		d.mu.Unlock()

		if !rd.IsZero() {
			remaining := time.Until(rd)
			if remaining <= 0 {
				if readDone != nil {
					select {
					case <-readDone:
						return packet{}, io.EOF
					default:
					}
				}
				return packet{}, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(remaining)
			select {
			case pkt, ok := <-readCh:
				timer.Stop()
				if !ok {
					return packet{}, io.EOF
				}
				return pkt, nil
			case <-ch:
				timer.Stop()
				continue
			case <-timer.C:
				return packet{}, os.ErrDeadlineExceeded
			}
		}

		select {
		case pkt, ok := <-readCh:
			if !ok {
				return packet{}, io.EOF
			}
			return pkt, nil
		case <-ch:
			continue
		}
	}
}
