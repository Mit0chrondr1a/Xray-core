package multiplex

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

func makeTestXUDPFlow(gid [8]byte, phase byte, bound bool, createdAt time.Time, expire time.Time) *inboundFlow {
	x := newInboundFlow(context.Background(), gid)
	x.CreatedAt = createdAt
	x.Expire = expire
	if bound {
		x.binding = &Session{phase: phase}
	}
	return x
}

func clearXUDPMap() {
	for id := range XUDPManager.Map {
		delete(XUDPManager.Map, id)
	}
}

func TestXudpEvictLockedEmpty(t *testing.T) {
	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	clearXUDPMap()

	if evicted, ok := xudpEvictLocked(); ok || evicted != nil {
		t.Fatal("xudpEvictLocked should return false on empty map")
	}
}

func TestXudpEvictLockedEvictsOldestExpiring(t *testing.T) {
	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	clearXUDPMap()

	now := time.Now()
	id1 := [8]byte{1}
	id2 := [8]byte{2}
	id3 := [8]byte{3}

	XUDPManager.Map[id1] = makeTestXUDPFlow(id1, outputDone, false, now, now.Add(-2*time.Minute))
	XUDPManager.Map[id2] = makeTestXUDPFlow(id2, outputDone, false, now, now.Add(-1*time.Minute))
	XUDPManager.Map[id3] = makeTestXUDPFlow(id3, outputOpen, true, now, time.Time{})

	evicted, ok := xudpEvictLocked()
	if !ok || evicted == nil {
		t.Fatal("xudpEvictLocked should return true when expiring entries exist")
	}
	if evicted.GlobalID != id1 {
		t.Fatalf("evicted=%v, want %v", evicted.GlobalID, id1)
	}
	if _, exists := XUDPManager.Map[id1]; exists {
		t.Fatal("oldest expiring entry (id1) should have been evicted")
	}
	if _, exists := XUDPManager.Map[id2]; !exists {
		t.Fatal("newer expiring entry (id2) should still exist")
	}
	if _, exists := XUDPManager.Map[id3]; !exists {
		t.Fatal("active entry (id3) should still exist")
	}
}

func TestXudpEvictLockedFallsBackToOldestActive(t *testing.T) {
	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	clearXUDPMap()

	now := time.Now()
	id1 := [8]byte{10}
	id2 := [8]byte{20}

	XUDPManager.Map[id1] = makeTestXUDPFlow(id1, outputOpen, true, now.Add(-10*time.Minute), time.Time{})
	XUDPManager.Map[id2] = makeTestXUDPFlow(id2, outputOpen, true, now.Add(-1*time.Minute), time.Time{})

	evicted, ok := xudpEvictLocked()
	if !ok || evicted == nil {
		t.Fatal("xudpEvictLocked should fall back to active entries")
	}
	if evicted.GlobalID != id1 {
		t.Fatalf("evicted=%v, want %v", evicted.GlobalID, id1)
	}
	if _, exists := XUDPManager.Map[id2]; !exists {
		t.Fatal("newer active entry (id2) should still exist")
	}
}

func TestXudpEvictLockedSkipsStartingOnly(t *testing.T) {
	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	clearXUDPMap()

	now := time.Now()
	id1 := [8]byte{30}
	XUDPManager.Map[id1] = makeTestXUDPFlow(id1, outputStarting, true, now, time.Time{})

	if evicted, ok := xudpEvictLocked(); ok || evicted != nil {
		t.Fatal("xudpEvictLocked should not evict outputStarting entries")
	}
	if len(XUDPManager.Map) != 1 {
		t.Fatal("outputStarting entry should remain in map")
	}
}

func TestBindXUDPRejectedDoesNotEvict(t *testing.T) {
	XUDPManager.Lock()
	clearXUDPMap()
	now := time.Now()
	oldestID := [8]byte{1, 2, 3, 4}
	for i := range maxXUDPSessions {
		var gid [8]byte
		binary.BigEndian.PutUint64(gid[:], uint64(i+1))
		if i == 0 {
			gid = oldestID
		}
		expire := now.Add(time.Duration(i+1) * time.Second)
		XUDPManager.Map[gid] = makeTestXUDPFlow(gid, outputDone, false, now, expire)
	}
	XUDPManager.Unlock()
	defer func() {
		XUDPManager.Lock()
		clearXUDPMap()
		XUDPManager.Unlock()
	}()

	// Construct a closed carrier so bindXUDP's w.Closed() check rejects admission.
	pr, pw := io.Pipe()
	_ = pw.Close()
	w := NewServerWorker(context.Background(), func(context.Context, net.Destination, *transport.Link) error {
		return nil
	}, &transport.Link{Reader: buf.NewReader(pr), Writer: buf.Discard})
	w.cancel(nil)
	_ = pr.Close()

	// Encode a valid 1-byte UDP packet for readPacket.
	var pkt bytes.Buffer
	pkt.Write([]byte{0x00, 0x01, 'a'})
	br := &buf.BufferedReader{Reader: buf.NewReader(&pkt)}

	meta := &FrameMetadata{
		SessionID:     7,
		SessionStatus: SessionStatusNew,
		GlobalID:      [8]byte{0xff, 0xfe, 0xfd, 0xfc},
		Target:        net.UDPDestination(net.LocalHostIP, 53),
	}

	err := w.bindXUDP(context.Background(), meta, br)
	if err == nil {
		t.Fatal("bindXUDP() error = nil, want rejection on closed worker")
	}

	XUDPManager.Lock()
	victim := XUDPManager.Map[oldestID]
	mapLen := len(XUDPManager.Map)
	XUDPManager.Unlock()

	if mapLen != maxXUDPSessions {
		t.Fatalf("XUDPManager.Map len = %d, want %d (no eviction on rejected bind)", mapLen, maxXUDPSessions)
	}
	if victim == nil {
		t.Fatal("innocent flow was evicted despite rejected bindXUDP")
	}
	victim.access.Lock()
	reqErr, respErr := victim.requestErr, victim.responseErr
	victim.access.Unlock()
	if reqErr != nil || respErr != nil {
		t.Fatalf("innocent flow was expired: requestErr=%v responseErr=%v", reqErr, respErr)
	}
}

func TestInboundFlowAcceptRejectedDoesNotCountStats(t *testing.T) {
	x := newInboundFlow(context.Background(), [8]byte{9, 9, 9})
	parent := NewServerWorker(context.Background(), func(context.Context, net.Destination, *transport.Link) error {
		return nil
	}, &transport.Link{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: buf.Discard})
	defer parent.cancel(nil)

	active := &Session{parent: parent.carrier}
	stale := &Session{parent: parent.carrier}
	x.binding = active

	b := buf.New()
	_, _ = b.Write([]byte("hello"))
	if err := x.accept(buf.MultiBuffer{b}, stale); err != io.ErrClosedPipe {
		t.Fatalf("accept(stale) err = %v, want io.ErrClosedPipe", err)
	}
	b.Release()

	x.access.Lock()
	pending := x.uplinkPending
	x.access.Unlock()
	if pending != 0 {
		t.Fatalf("uplinkPending = %d after rejected accept, want 0", pending)
	}

	b2 := buf.New()
	_, _ = b2.Write([]byte("hello"))
	if err := x.accept(buf.MultiBuffer{b2}, active); err != nil {
		t.Fatalf("accept(active) err = %v", err)
	}
	x.access.Lock()
	pending = x.uplinkPending
	x.access.Unlock()
	if pending != 5 {
		t.Fatalf("uplinkPending = %d after accepted accept, want 5", pending)
	}
}

