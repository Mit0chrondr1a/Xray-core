package wireguard

import (
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestDNSCacheNoGoroutineLeakAndLazyEviction(t *testing.T) {
	before := runtime.NumGoroutine()

	// Cache() before LookupHost() must work on a zero-value cache.
	var c cache
	c.Cache("a.example", []string{"1.2.3.4"}, 60)
	if got := c.LookupHost("a.example"); !slices.Equal(got, []string{"1.2.3.4"}) {
		t.Fatalf("LookupHost(a.example) = %v, want [1.2.3.4]", got)
	}

	// TTL=0 must remove any existing entry without leaving stale data.
	c.Cache("a.example", []string{"5.6.7.8"}, 0)
	if got := c.LookupHost("a.example"); got != nil {
		t.Fatalf("LookupHost(a.example) after ttl=0 = %v, want nil", got)
	}

	// Lazy eviction in LookupHost and opportunistic sweep in Cache.
	c.mu.Lock()
	c.m["expired-lookup.example"] = entry{saddr: []string{"1.1.1.1"}, deadline: time.Now().Add(-time.Second)}
	c.m["expired-sweep.example"] = entry{saddr: []string{"2.2.2.2"}, deadline: time.Now().Add(-time.Second)}
	c.mu.Unlock()

	if got := c.LookupHost("expired-lookup.example"); got != nil {
		t.Fatalf("expired lookup returned %v, want nil", got)
	}
	c.mu.Lock()
	_, stillPresent := c.m["expired-lookup.example"]
	c.mu.Unlock()
	if stillPresent {
		t.Fatal("expired-lookup.example was not deleted on LookupHost")
	}

	c.Cache("fresh.example", []string{"9.9.9.9"}, 60)
	c.mu.Lock()
	_, sweptPresent := c.m["expired-sweep.example"]
	c.mu.Unlock()
	if sweptPresent {
		t.Fatal("expired-sweep.example was not swept opportunistically on Cache")
	}

	// Repeated cache creations/lookups must not spawn background GC goroutines.
	for range 32 {
		var tmp cache
		_ = tmp.LookupHost("miss.example")
		tmp.Cache("hit.example", []string{"127.0.0.1"}, 60)
		_ = tmp.LookupHost("hit.example")
	}
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("goroutine count grew from %d to %d after cache operations", before, after)
	}

	// Concurrent LookupHost / Cache must be race-free.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 50 {
				if id%2 == 0 {
					c.Cache("concurrent.example", []string{"10.0.0.1"}, 30)
				} else {
					_ = c.LookupHost("concurrent.example")
				}
			}
		}(i)
	}
	wg.Wait()
}
