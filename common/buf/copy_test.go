package buf_test

import (
	"crypto/rand"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/testing/mocks"
	"go.uber.org/mock/gomock"
)

func TestReadError(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockReader := mocks.NewReader(mockCtl)
	mockReader.EXPECT().Read(gomock.Any()).Return(0, errors.New("error"))

	err := buf.Copy(buf.NewReader(mockReader), buf.Discard)
	if err == nil {
		t.Fatal("expected error, but nil")
	}

	if !buf.IsReadError(err) {
		t.Error("expected to be ReadError, but not")
	}

	if err.Error() != "common/buf_test: error" {
		t.Fatal("unexpected error message: ", err.Error())
	}
}

func TestWriteError(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockWriter := mocks.NewWriter(mockCtl)
	mockWriter.EXPECT().Write(gomock.Any()).Return(0, errors.New("error"))

	err := buf.Copy(buf.NewReader(rand.Reader), buf.NewWriter(mockWriter))
	if err == nil {
		t.Fatal("expected error, but nil")
	}

	if !buf.IsWriteError(err) {
		t.Error("expected to be WriteError, but not")
	}

	if err.Error() != "common/buf_test: error" {
		t.Fatal("unexpected error message: ", err.Error())
	}
}

type testCounter struct {
	value    int64
	addCalls int
}

func (c *testCounter) Value() int64 {
	return c.value
}

func (c *testCounter) Set(v int64) int64 {
	prev := c.value
	c.value = v
	return prev
}

func (c *testCounter) Add(v int64) int64 {
	prev := c.value
	c.value += v
	c.addCalls++
	return prev
}

func TestAddToStatCounterFlushOnEOF(t *testing.T) {
	const payloadSize = int64(10 * 1024)

	reader := buf.NewReader(io.LimitReader(TestReader{}, payloadSize))
	writer := buf.Discard
	counter := &testCounter{}

	if err := buf.Copy(reader, writer, buf.AddToStatCounter(counter)); err != nil {
		t.Fatal("unexpected error:", err)
	}

	if counter.Value() != payloadSize {
		t.Fatalf("unexpected counter value: got %d, want %d", counter.Value(), payloadSize)
	}
	if counter.addCalls != 1 {
		t.Fatalf("unexpected add calls: got %d, want 1", counter.addCalls)
	}
}

type eofReader struct{}

func (eofReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return nil, io.EOF
}

type errorAfterNReader struct {
	remaining int64
	err       error
}

func (r *errorAfterNReader) Read(b []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, r.err
	}
	n := int64(len(b))
	if n > r.remaining {
		n = r.remaining
	}
	r.remaining -= n
	return int(n), nil
}

func TestAddToStatCounterNil(t *testing.T) {
	reader := buf.NewReader(io.LimitReader(TestReader{}, 128*1024))
	if err := buf.Copy(reader, buf.Discard, buf.AddToStatCounter(nil)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var optSink buf.CopyOption
	if allocs := testing.AllocsPerRun(100, func() {
		optSink = buf.AddToStatCounter(nil)
	}); allocs != 0 {
		t.Fatalf("AddToStatCounter(nil) allocs = %v, want 0", allocs)
	}
	_ = optSink

	var r eofReader
	counter := &testCounter{}
	nilAllocs := testing.AllocsPerRun(100, func() {
		_ = buf.Copy(r, buf.Discard, buf.AddToStatCounter(nil))
	})
	activeAllocs := testing.AllocsPerRun(100, func() {
		_ = buf.Copy(r, buf.Discard, buf.AddToStatCounter(counter))
	})
	if nilAllocs >= activeAllocs {
		t.Fatalf("Copy with AddToStatCounter(nil) allocs = %v, expected < active (%v)", nilAllocs, activeAllocs)
	}
	noOptAllocs := testing.AllocsPerRun(100, func() {
		_ = buf.Copy(r, buf.Discard)
	})
	if nilAllocs > noOptAllocs+1 {
		t.Fatalf("Copy with AddToStatCounter(nil) allocs = %v, want <= %v (no-option baseline %v + copyHandler)", nilAllocs, noOptAllocs+1, noOptAllocs)
	}
}

func TestAddToStatCounterThresholdAndErrorFlush(t *testing.T) {
	t.Run("flushes_at_64kib_threshold", func(t *testing.T) {
		const payloadSize = int64(140 * 1024)
		reader := buf.NewReader(io.LimitReader(TestReader{}, payloadSize))
		counter := &testCounter{}

		if err := buf.Copy(reader, buf.Discard, buf.AddToStatCounter(counter)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if counter.Value() != payloadSize {
			t.Fatalf("counter value = %d, want %d", counter.Value(), payloadSize)
		}
		if counter.addCalls != 3 {
			t.Fatalf("addCalls = %d, want 3 (2x64KiB + 12KiB tail)", counter.addCalls)
		}
	})

	t.Run("flushes_on_read_error", func(t *testing.T) {
		const payloadSize = int64(10 * 1024)
		sentinel := errors.New("read failed")
		reader := buf.NewReader(&errorAfterNReader{remaining: payloadSize, err: sentinel})
		counter := &testCounter{}

		err := buf.Copy(reader, buf.Discard, buf.AddToStatCounter(counter))
		if err == nil || !buf.IsReadError(err) {
			t.Fatalf("err = %v, want read error", err)
		}
		if counter.Value() != payloadSize {
			t.Fatalf("counter value = %d, want %d", counter.Value(), payloadSize)
		}
		if counter.addCalls != 1 {
			t.Fatalf("addCalls = %d, want 1", counter.addCalls)
		}
	})
}

type TestReader struct{}

func (TestReader) Read(b []byte) (int, error) {
	return len(b), nil
}

func BenchmarkCopy(b *testing.B) {
	reader := buf.NewReader(io.LimitReader(TestReader{}, 10240))
	writer := buf.Discard

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = buf.Copy(reader, writer)
	}
}
