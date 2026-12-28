package encoding

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

type fakeHunkClientStream struct {
	data       []byte
	closeSends atomic.Int32
	sends      atomic.Int32
	recvs      atomic.Int32
}

func (f *fakeHunkClientStream) Context() context.Context { return context.Background() }
func (f *fakeHunkClientStream) Send(*Hunk) error {
	f.sends.Add(1)
	return nil
}
func (f *fakeHunkClientStream) Recv() (*Hunk, error) {
	f.recvs.Add(1)
	return &Hunk{Data: f.data}, nil
}
func (f *fakeHunkClientStream) SendMsg(interface{}) error { return nil }
func (f *fakeHunkClientStream) RecvMsg(interface{}) error { return nil }
func (f *fakeHunkClientStream) CloseSend() error {
	f.closeSends.Add(1)
	return nil
}

type fakeMultiHunkClientStream struct {
	closeSends atomic.Int32
	sends      atomic.Int32
	recvs      atomic.Int32
}

func (f *fakeMultiHunkClientStream) Context() context.Context { return context.Background() }
func (f *fakeMultiHunkClientStream) Send(*MultiHunk) error {
	f.sends.Add(1)
	return nil
}
func (f *fakeMultiHunkClientStream) Recv() (*MultiHunk, error) {
	f.recvs.Add(1)
	return &MultiHunk{}, nil
}
func (f *fakeMultiHunkClientStream) SendMsg(interface{}) error { return nil }
func (f *fakeMultiHunkClientStream) RecvMsg(interface{}) error { return nil }
func (f *fakeMultiHunkClientStream) CloseSend() error {
	f.closeSends.Add(1)
	return nil
}

func TestHunkAndMultiHunkCloseOrderingAndOnce(t *testing.T) {
	t.Run("HunkReaderWriter", func(t *testing.T) {
		fs := &fakeHunkClientStream{}
		var cancelSawClosed bool
		var w *HunkReaderWriter
		w = NewHunkReadWriter(fs, func() {
			_, rerr := w.Read(make([]byte, 1))
			_, werr := w.Write([]byte("x"))
			cancelSawClosed = errors.Is(rerr, io.EOF) && errors.Is(werr, io.ErrClosedPipe)
		})

		_ = w.Close()
		_ = w.Close()
		if !cancelSawClosed {
			t.Fatal("expected done closed before cancel callback ran")
		}
		if fs.closeSends.Load() != 1 {
			t.Fatalf("CloseSend calls = %d, want 1", fs.closeSends.Load())
		}
		if fs.recvs.Load() != 0 || fs.sends.Load() != 0 {
			t.Fatalf("stream touched after Close: recvs=%d sends=%d", fs.recvs.Load(), fs.sends.Load())
		}
	})

	t.Run("MultiHunkReaderWriter", func(t *testing.T) {
		fs := &fakeMultiHunkClientStream{}
		var cancelSawClosed bool
		var w *MultiHunkReaderWriter
		w = NewMultiHunkReadWriter(fs, func() {
			_, rerr := w.ReadMultiBuffer()
			werr := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("x"))})
			cancelSawClosed = errors.Is(rerr, io.EOF) && errors.Is(werr, io.ErrClosedPipe)
		})

		_ = w.Close()
		_ = w.Close()
		if !cancelSawClosed {
			t.Fatal("expected done closed before cancel callback ran")
		}
		if fs.closeSends.Load() != 1 {
			t.Fatalf("CloseSend calls = %d, want 1", fs.closeSends.Load())
		}
		if fs.recvs.Load() != 0 || fs.sends.Load() != 0 {
			t.Fatalf("stream touched after Close: recvs=%d sends=%d", fs.recvs.Load(), fs.sends.Load())
		}
	})
}

func TestHunkReaderWriterReadMultiBufferAfterPartialRead(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), buf.Size)
	copy(payload[:5], "HELLO")
	copy(payload[5:10], "WORLD")

	w := NewHunkReadWriter(&fakeHunkClientStream{data: payload}, nil)
	head := make([]byte, 5)
	if n, err := w.Read(head); err != nil || string(head[:n]) != "HELLO" {
		t.Fatalf("Read = (%q, %v), want HELLO", string(head[:n]), err)
	}

	mb, err := w.ReadMultiBuffer()
	defer buf.ReleaseMulti(mb)
	if err != nil {
		t.Fatalf("ReadMultiBuffer err = %v", err)
	}
	if got := mb.Len(); got != buf.Size-5 {
		t.Fatalf("ReadMultiBuffer len = %d, want %d (no duplicated prefix)", got, buf.Size-5)
	}
	if got := string(mb[0].Bytes()[:5]); got != "WORLD" {
		t.Fatalf("ReadMultiBuffer prefix = %q, want WORLD", got)
	}
}
