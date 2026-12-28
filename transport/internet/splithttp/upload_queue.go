package splithttp

// upload_queue is a specialized priorityqueue with condvar-based blocking
// to reorder generic packets by a sequence number.
//
// Uses sync.Mutex + sync.Cond + closed flag + Broadcast() on close to avoid
// the channel-based deadlock/panic/drop pathologies of the previous design.

import (
	"container/heap"
	"context"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const maxUploadQueueBytes = 32 << 20

type Packet struct {
	Reader  io.ReadCloser
	Payload []byte
	Seq     uint64
}

type uploadQueueMode uint8

const (
	uploadQueueUnbound uploadQueueMode = iota
	uploadQueuePacket
	uploadQueueStream
)

type uploadQueue struct {
	mu            sync.Mutex
	readCond      *sync.Cond
	writeCond     *sync.Cond
	reader        io.ReadCloser
	mode          uploadQueueMode
	heap          uploadHeap
	nextSeq       uint64
	closed        bool
	maxPackets    int
	maxBytes      int
	bufferedBytes int
	readDeadline  time.Time
}

func NewUploadQueue(maxPackets int) *uploadQueue {
	maxBytes := maxUploadQueueBytes
	if maxPackets > 0 && maxPackets < maxUploadQueueBytes/(1<<20) {
		maxBytes = maxPackets * (1 << 20)
	}
	q := &uploadQueue{
		heap:       uploadHeap{},
		maxPackets: maxPackets,
		maxBytes:   maxBytes,
	}
	q.readCond = sync.NewCond(&q.mu)
	q.writeCond = sync.NewCond(&q.mu)
	return q
}

func (h *uploadQueue) Push(p Packet) error {
	return h.PushContext(context.Background(), p)
}

func (h *uploadQueue) PushContext(ctx context.Context, p Packet) error {
	if ctx != nil && ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			h.mu.Lock()
			h.writeCond.Broadcast()
			h.mu.Unlock()
		})
		defer stop()
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	for {
		if h.closed {
			return errors.New("packet queue closed")
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if h.mode == uploadQueueStream {
			return errors.New("h.reader already exists")
		}
		if p.Reader != nil {
			if h.mode == uploadQueuePacket || h.nextSeq > 0 || h.heap.Len() > 0 {
				return errors.New("upload queue already in packet mode")
			}
			if !h.readDeadline.IsZero() {
				_ = setSplitReadDeadline(p.Reader, h.readDeadline)
			}
			h.mode = uploadQueueStream
			h.reader = p.Reader
			h.readCond.Broadcast()
			h.writeCond.Broadcast()
			return nil
		}
		if h.heap.Len() < h.maxPackets && (p.Seq == h.nextSeq || h.bufferedBytes == 0 || h.bufferedBytes+len(p.Payload) <= h.maxBytes) {
			h.mode = uploadQueuePacket
			h.bufferedBytes += len(p.Payload)
			heap.Push(&h.heap, p)
			h.readCond.Signal()
			return nil
		}
		// Heap full — block until reader drains, queue closes, or ctx cancels
		h.writeCond.Wait()
	}
}

func (h *uploadQueue) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.heap = nil
	h.bufferedBytes = 0
	reader := h.reader
	h.reader = nil
	h.readCond.Broadcast()
	h.writeCond.Broadcast()
	h.mu.Unlock()

	if reader != nil {
		return reader.Close()
	}
	return nil
}

// Read reassembles packets in sequence order. It is NOT goroutine-safe:
// exactly one goroutine (the GET handler) must call Read for a given session.
// This single-reader invariant is guaranteed by the XHTTP protocol design.
func (h *uploadQueue) Read(b []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	for {
		// Closed queue must not touch stream-up reader after ServeHTTP unblocks.
		if h.closed {
			return 0, io.EOF
		}

		// Stream-up mode: delegate to HTTP body reader
		if h.reader != nil {
			reader := h.reader
			h.mu.Unlock()
			n, err := reader.Read(b)
			h.mu.Lock()
			return n, err
		}

		// Deliver next in-order packet
		if h.heap.Len() > 0 && h.heap[0].Seq == h.nextSeq {
			pkt := heap.Pop(&h.heap).(Packet)
			n := copy(b, pkt.Payload)
			h.bufferedBytes -= n
			if n < len(pkt.Payload) {
				// Partial read: re-push remainder with same Seq
				pkt.Payload = pkt.Payload[n:]
				heap.Push(&h.heap, pkt)
				if n > 0 {
					h.writeCond.Broadcast()
				}
			} else {
				// Fully consumed: advance sequence and free a slot
				h.nextSeq++
				h.writeCond.Broadcast()
			}
			return n, nil
		}

		// Discard stale packets (Seq < nextSeq)
		if h.heap.Len() > 0 && h.heap[0].Seq < h.nextSeq {
			stale := heap.Pop(&h.heap).(Packet)
			h.bufferedBytes -= len(stale.Payload)
			h.writeCond.Broadcast()
			continue
		}

		// Heap full of out-of-order packets with a sequence gap.
		// The pusher holding the needed sequence can't push because
		// all slots are occupied. Tear down rather than deadlock.
		if h.heap.Len() >= h.maxPackets {
			return 0, errors.New("packet queue is too large")
		}

		if !h.readDeadline.IsZero() && !time.Now().Before(h.readDeadline) {
			return 0, errSplitDeadlineExceeded
		}

		// Block waiting for new packets or close
		var timer *time.Timer
		if !h.readDeadline.IsZero() {
			timer = time.AfterFunc(time.Until(h.readDeadline), func() {
				h.mu.Lock()
				h.readCond.Broadcast()
				h.mu.Unlock()
			})
		}
		h.readCond.Wait()
		if timer != nil {
			timer.Stop()
		}
	}
}

func (h *uploadQueue) SetDeadline(t time.Time) error {
	return h.SetReadDeadline(t)
}

func (h *uploadQueue) SetReadDeadline(t time.Time) error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	reader := h.reader
	h.readDeadline = t
	h.readCond.Broadcast()
	h.mu.Unlock()
	if reader != nil {
		return setSplitReadDeadline(reader, t)
	}
	return nil
}

// heap code directly taken from https://pkg.go.dev/container/heap
type uploadHeap []Packet

func (h uploadHeap) Len() int           { return len(h) }
func (h uploadHeap) Less(i, j int) bool { return h[i].Seq < h[j].Seq }
func (h uploadHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *uploadHeap) Push(x any) {
	// Push and Pop use pointer receivers because they modify the slice's length,
	// not just its contents.
	*h = append(*h, x.(Packet))
}

func (h *uploadHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[0 : n-1]
	return x
}
