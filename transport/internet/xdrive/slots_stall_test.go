package xdrive

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// badBodySlots serves a media frame whose body never matches its checksum.
type badBodySlots struct{}

func (badBodySlots) makeSlot(ctx context.Context, name string) (string, error) { return name, nil }
func (badBodySlots) setSlot(ctx context.Context, id, description string, body []byte) error {
	return nil
}

func (badBodySlots) readDescription(ctx context.Context, id string) (string, error) {
	return newSlotFrame(0, slotMedia, make([]byte, 64)).encode(), nil
}

func (badBodySlots) readBody(ctx context.Context, id string) ([]byte, error) {
	return bytes.Repeat([]byte{1}, 64), nil
}

// emptySlots serves an empty description: an idle slot, not a failure.
type emptySlots struct{}

func (emptySlots) makeSlot(ctx context.Context, name string) (string, error) { return name, nil }
func (emptySlots) setSlot(ctx context.Context, id, description string, body []byte) error {
	return nil
}
func (emptySlots) readDescription(ctx context.Context, id string) (string, error) { return "", nil }
func (emptySlots) readBody(ctx context.Context, id string) ([]byte, error)        { return nil, nil }

func shrinkStallClocks(t *testing.T) {
	t.Helper()
	// Only the stall timeout is shrunk; readers snapshot it at construction,
	// so lingering goroutines from other tests never read a mutated global.
	oldStall := slotStallTimeout
	slotStallTimeout = 100 * time.Millisecond
	t.Cleanup(func() { slotStallTimeout = oldStall })
}

func TestHeadBodyChecksumMismatchFails(t *testing.T) {
	shrinkStallClocks(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newSlotReader(ctx, badBodySlots{}, slotTable{Slots: []string{"id"}, Watermark: "w"},
		params{concurrency: 1, eagerWindow: 50 * time.Millisecond, maxPollInterval: 5 * time.Millisecond}, nil)
	select {
	case _, ok := <-r.chunks():
		if ok {
			t.Fatal("a mismatched body was delivered")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a persistent checksum mismatch retried forever")
	}
	if err := r.Err(); err == nil || !strings.Contains(err.Error(), "no usable body") {
		t.Fatalf("reader ended with %v, want a clear body error", err)
	}
}

func TestEmptySlotStaysIdle(t *testing.T) {
	shrinkStallClocks(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newSlotReader(ctx, emptySlots{}, slotTable{Slots: []string{"id"}, Watermark: "w"},
		params{concurrency: 1, eagerWindow: 50 * time.Millisecond, maxPollInterval: 5 * time.Millisecond}, nil)
	select {
	case <-r.chunks():
		t.Fatal("an empty slot failed the reader instead of staying idle")
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
}

type corruptHeadSlots struct{}

func (corruptHeadSlots) makeSlot(ctx context.Context, name string) (string, error) { return name, nil }
func (corruptHeadSlots) setSlot(ctx context.Context, id, description string, body []byte) error {
	return nil
}
func (corruptHeadSlots) readDescription(ctx context.Context, id string) (string, error) {
	return "not-a-valid-slot-frame", nil
}
func (corruptHeadSlots) readBody(ctx context.Context, id string) ([]byte, error) { return nil, nil }

func TestHotHeadCorruptDescriptionTriggersStallTimeout(t *testing.T) {
	shrinkStallClocks(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newSlotReader(ctx, corruptHeadSlots{}, slotTable{Slots: []string{"id"}, Watermark: "w"},
		params{concurrency: 1, eagerWindow: 500 * time.Millisecond, maxPollInterval: 5 * time.Millisecond}, nil)

	// Continuously wake the reader like Conn.Write does so activeAt stays hot.
	stopWake := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopWake:
				return
			case <-ticker.C:
				r.Wake()
			}
		}
	}()
	defer func() {
		close(stopWake)
		wg.Wait()
	}()

	select {
	case _, ok := <-r.chunks():
		if ok {
			t.Fatal("a corrupt slot description was delivered as data")
		}
	case <-time.After(time.Second):
		t.Fatal("hot readHead spun forever on corrupt description despite stallTimeout")
	}
	if err := r.Err(); err == nil || !strings.Contains(err.Error(), "holds an invalid frame") {
		t.Fatalf("reader ended with %v, want invalid frame error", err)
	}
}

type promotionGraceSlots struct {
	slot1Ready  atomic.Bool
	slot2Ready  atomic.Bool
	slot2Polled chan struct{}
	pollOnce    sync.Once
}

func (s *promotionGraceSlots) makeSlot(ctx context.Context, name string) (string, error) {
	return name, nil
}
func (s *promotionGraceSlots) setSlot(ctx context.Context, id, description string, body []byte) error {
	return nil
}
func (s *promotionGraceSlots) readDescription(ctx context.Context, id string) (string, error) {
	switch id {
	case "slot1":
		if s.slot1Ready.Load() {
			return newSlotFrame(1, slotInline, []byte("one")).encode(), nil
		}
		return "", nil
	case "slot2":
		s.pollOnce.Do(func() { close(s.slot2Polled) })
		if s.slot2Ready.Load() {
			return newSlotFrame(2, slotInline, []byte("two")).encode(), nil
		}
		return "", errNotFound
	default:
		return "", errNotFound
	}
}
func (s *promotionGraceSlots) readBody(ctx context.Context, id string) ([]byte, error) {
	return nil, nil
}

func TestTailNotFoundGetsFreshGoneGraceAfterHeadPromotion(t *testing.T) {
	oldGone := slotGoneTimeout
	slotGoneTimeout = 80 * time.Millisecond
	t.Cleanup(func() { slotGoneTimeout = oldGone })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := &promotionGraceSlots{slot2Polled: make(chan struct{})}
	// Pass non-empty first chunk so started=true and tail slot2 is prefetched while slot1 is head.
	r := newSlotReader(ctx, store, slotTable{Slots: []string{"slot0", "slot1", "slot2"}, Watermark: "w"},
		params{concurrency: 3, eagerWindow: 500 * time.Millisecond, maxPollInterval: 10 * time.Millisecond}, []byte("init"))

	select {
	case got, ok := <-r.chunks():
		if !ok || string(got) != "init" {
			t.Fatalf("initial chunk = (%q, %v), want (init, true)", string(got), ok)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial chunk")
	}

	// Let slot2 observe errNotFound while still a tail slot for longer than slotGoneTimeout.
	select {
	case <-store.slot2Polled:
	case <-time.After(time.Second):
		t.Fatal("tail slot2 was never polled")
	}
	time.Sleep(150 * time.Millisecond)

	// Promote slot2 to head by delivering slot1, then deliver slot2 within the fresh head grace window.
	store.slot1Ready.Store(true)
	r.Wake()

	select {
	case got, ok := <-r.chunks():
		if !ok || string(got) != "one" {
			t.Fatalf("segment 1 = (%q, %v), err=%v; want (one, true)", string(got), ok, r.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for segment 1")
	}

	time.Sleep(30 * time.Millisecond)
	store.slot2Ready.Store(true)
	r.Wake()

	select {
	case got, ok := <-r.chunks():
		if !ok || string(got) != "two" {
			t.Fatalf("segment 2 = (%q, %v), err=%v; want (two, true)", string(got), ok, r.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for segment 2")
	}
}
