package multiplex

import (
	"context"
	"testing"
	"time"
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
