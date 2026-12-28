package splithttp

import (
	"bytes"
	stderrors "errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestUploadQueueReadHonorsDeadline(t *testing.T) {
	q := NewUploadQueue(1)
	if err := q.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}

	start := time.Now()
	_, err := q.Read(make([]byte, 1))
	if !stderrors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read error = %v, want deadline exceeded", err)
	}
	if time.Since(start) < 15*time.Millisecond {
		t.Fatal("Read returned before deadline elapsed")
	}
}

type deadlineTrackingReader struct {
	io.Reader
	deadline time.Time
	reads    int
	closed   bool
}

func (r *deadlineTrackingReader) Read(b []byte) (int, error) {
	r.reads++
	return r.Reader.Read(b)
}

func (r *deadlineTrackingReader) Close() error {
	r.closed = true
	return nil
}

func (r *deadlineTrackingReader) SetReadDeadline(t time.Time) error {
	r.deadline = t
	return nil
}

func TestUploadQueueStreamUpPropagatesDeadlineAndStopsAfterClose(t *testing.T) {
	q := NewUploadQueue(4)
	want := time.Now().Add(time.Minute)
	if err := q.SetReadDeadline(want); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}

	r := &deadlineTrackingReader{Reader: bytes.NewReader([]byte("hello"))}
	if err := q.Push(Packet{Reader: r}); err != nil {
		t.Fatalf("Push(Reader) failed: %v", err)
	}
	if !r.deadline.Equal(want) {
		t.Fatalf("reader deadline = %v, want %v", r.deadline, want)
	}

	if err := q.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if !r.closed {
		t.Fatal("expected stream reader to be closed")
	}

	_, err := q.Read(make([]byte, 8))
	if !stderrors.Is(err, io.EOF) {
		t.Fatalf("Read after Close = %v, want io.EOF", err)
	}
	if r.reads != 0 {
		t.Fatalf("Read after Close touched reader %d times, want 0", r.reads)
	}
}

func TestUploadQueueRejectsStreamAfterPacketMode(t *testing.T) {
	q := NewUploadQueue(4)
	if err := q.Push(Packet{Payload: []byte("pkt"), Seq: 0}); err != nil {
		t.Fatalf("Push(packet) failed: %v", err)
	}
	r := &deadlineTrackingReader{Reader: bytes.NewReader([]byte("stream"))}
	if err := q.Push(Packet{Reader: r}); err == nil {
		t.Fatal("expected error pushing stream reader after packet-up data")
	}

	buf := make([]byte, 8)
	n, err := q.Read(buf)
	if err != nil || string(buf[:n]) != "pkt" {
		t.Fatalf("Read = (%q, %v), want (\"pkt\", nil)", string(buf[:n]), err)
	}
}
