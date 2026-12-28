package utils

import (
	"sync"
	"testing"
	"time"
)

func TestCheckRoutesGUICacheNoRace(t *testing.T) {
	origGUI := isGUIPlatform
	isGUIPlatform = true
	t.Cleanup(func() {
		isGUIPlatform = origGUI
	})

	routeCache.RWMutex.Lock()
	routeCache.expire = time.Time{}
	routeCache.RWMutex.Unlock()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = CheckRoutes()
				}
			}
		}()
	}

	// Repeatedly expire the cache to force concurrent RLock reads vs Lock writes.
	for i := 0; i < 40; i++ {
		routeCache.RWMutex.Lock()
		routeCache.expire = time.Time{}
		routeCache.RWMutex.Unlock()
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
}
