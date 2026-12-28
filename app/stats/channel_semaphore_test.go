package stats_test

import (
	"context"
	"sync"
	"testing"
	"time"

	. "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/features/stats"
)

// TestChannelPublishSemaphoreLimit verifies that the non-blocking publish
// path limits the number of goroutines spawned via the publishSemaphore.
// The semaphore is hardcoded to cap(64) in NewChannel.
func TestChannelPublishSemaphoreLimit(t *testing.T) {
	// Non-blocking channel with zero buffer to force goroutine spawning
	c := NewChannel(&ChannelConfig{BufferSize: 0, Blocking: false})
	common.Must(c.Start())
	defer c.Close()

	sub, err := c.Subscribe()
	common.Must(err)
	defer c.Unsubscribe(sub)

	// Publish many messages without reading. The semaphore (cap 64) should
	// prevent unbounded goroutine growth and silently drop messages.
	for i := 0; i < 200; i++ {
		c.Publish(context.Background(), i)
	}

	// Give goroutines time to attempt delivery
	time.Sleep(50 * time.Millisecond)

	// Drain whatever made it through
	drained := 0
	for {
		select {
		case <-sub:
			drained++
		default:
			goto done
		}
	}
done:
	// The exact number is non-deterministic, but it must be less than 200
	// because we had zero buffer + semaphore limit of 64 + slow consumer.
	if drained >= 200 {
		t.Fatalf("semaphore limit ineffective: drained all %d messages (expected <200)", drained)
	}
	if drained == 0 {
		t.Fatal("no messages delivered — channel publish may be broken")
	}
}

func TestChannelSubscriberLimit(t *testing.T) {
	c := NewChannel(&ChannelConfig{SubscriberLimit: 3, Blocking: true})
	common.Must(c.Start())
	defer c.Close()

	subs := make([]chan interface{}, 0, 3)
	for i := 0; i < 3; i++ {
		s, err := c.Subscribe()
		if err != nil {
			t.Fatalf("Subscribe %d: %v", i+1, err)
		}
		subs = append(subs, s)
	}

	// Fourth should fail
	_, err := c.Subscribe()
	if err == nil {
		t.Fatal("expected error when subscriber limit reached")
	}

	// Unsubscribe one, then subscribe again should work
	common.Must(c.Unsubscribe(subs[0]))
	s, err := c.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe after unsubscribe: %v", err)
	}
	defer c.Unsubscribe(s)
}

func TestChannelRunningState(t *testing.T) {
	c := NewChannel(&ChannelConfig{Blocking: true})

	if c.Running() {
		t.Fatal("channel should not be running before Start")
	}

	common.Must(c.Start())
	if !c.Running() {
		t.Fatal("channel should be running after Start")
	}

	c.Close()
	// Give the goroutine time to exit
	time.Sleep(50 * time.Millisecond)
	if c.Running() {
		t.Fatal("channel should not be running after Close")
	}
}

func TestChannelDoubleStart(t *testing.T) {
	c := NewChannel(&ChannelConfig{Blocking: true})

	common.Must(c.Start())
	// Double start should be a no-op
	common.Must(c.Start())

	if !c.Running() {
		t.Fatal("channel should still be running after double start")
	}

	c.Close()
}

func TestChannelDoubleClose(t *testing.T) {
	c := NewChannel(&ChannelConfig{Blocking: true})
	common.Must(c.Start())

	if err := c.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestChannelSubscribersSnapshot(t *testing.T) {
	c := NewChannel(&ChannelConfig{Blocking: true})
	common.Must(c.Start())
	defer c.Close()

	s1, _ := c.Subscribe()
	s2, _ := c.Subscribe()
	defer c.Unsubscribe(s1)
	defer c.Unsubscribe(s2)

	subs := c.Subscribers()
	if len(subs) != 2 {
		t.Fatalf("Subscribers() returned %d, want 2", len(subs))
	}
}

func TestChannelUnsubscribeNonexistent(t *testing.T) {
	c := NewChannel(&ChannelConfig{Blocking: true})
	common.Must(c.Start())
	defer c.Close()

	phantom := make(chan interface{})
	// Unsubscribing a channel that was never subscribed should not error
	if err := c.Unsubscribe(phantom); err != nil {
		t.Fatalf("Unsubscribe non-existent: %v", err)
	}
}

func TestChannelPublishAfterClose(t *testing.T) {
	c := NewChannel(&ChannelConfig{Blocking: true})
	common.Must(c.Start())
	c.Close()

	// Publishing after close should be a no-op (not panic)
	time.Sleep(10 * time.Millisecond)
	c.Publish(context.Background(), "should be ignored")
}

func TestChannelPublishWithCancelledContext(t *testing.T) {
	c := NewChannel(&ChannelConfig{BufferSize: 0, Blocking: true})
	common.Must(c.Start())
	defer c.Close()

	_, err := c.Subscribe()
	common.Must(err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Already cancelled

	// Should not block because context is cancelled
	done := make(chan struct{})
	go func() {
		c.Publish(ctx, "msg")
		close(done)
	}()

	select {
	case <-done:
		// Success
	case <-time.After(1 * time.Second):
		t.Fatal("Publish with cancelled context should not block")
	}
}

func TestChannelCloseUnblocksAndRestartsCleanly(t *testing.T) {
	c := NewChannel(&ChannelConfig{BufferSize: 0, Blocking: false})
	common.Must(c.Start())

	sub, err := c.Subscribe()
	common.Must(err)

	// Flood without reading so publishNonBlocking / broadcastNonBlocking park on semaphore.
	for i := 0; i < 150; i++ {
		c.Publish(context.Background(), i)
	}
	time.Sleep(10 * time.Millisecond)

	if err := c.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// Subscriber channel must be closed once in-flight broadcasts unwind, without send-on-closed panic.
	drainDeadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-sub:
			if !ok {
				goto closedOK
			}
		case <-drainDeadline:
			t.Fatal("timed out waiting for subscriber channel to close after Channel.Close()")
		}
	}
closedOK:

	// Restarting after Close() must work without races and without semaphore exhaustion.
	common.Must(c.Start())
	sub2, err := c.Subscribe()
	common.Must(err)

	// Retry briefly in case a previously-parked goroutine is still executing its defer <-semaphore.
	delivered := false
	for i := 0; i < 20 && !delivered; i++ {
		c.Publish(context.Background(), "after-restart")
		select {
		case v, ok := <-sub2:
			if !ok {
				t.Fatal("new subscriber closed unexpectedly")
			}
			if v == "after-restart" {
				delivered = true
			}
		case <-time.After(25 * time.Millisecond):
		}
	}
	if !delivered {
		t.Fatal("did not deliver message after Start -> Close -> Start restart")
	}
	_ = c.Close()
}

func TestChannelConcurrentPublishStartCloseRace(t *testing.T) {
	c := NewChannel(&ChannelConfig{BufferSize: 1, Blocking: false})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = c.Running()
				c.Publish(context.Background(), id*100+i)
				if i%10 == 0 {
					_ = c.Start()
				}
				if i%15 == 0 {
					_ = c.Close()
				}
			}
		}(g)
	}
	wg.Wait()
	_ = c.Close()
}

func TestChannelSubscribeAfterCloseRejected(t *testing.T) {
	c := NewChannel(&ChannelConfig{BufferSize: 1, Blocking: false})
	common.Must(c.Start())
	common.Must(c.Close())
	if _, err := c.Subscribe(); err == nil {
		t.Fatal("expected Subscribe after Close to return an error")
	}
}

func TestChannelAtomicSubscribeStartAndUnsubscribeClose(t *testing.T) {
	c := NewChannel(&ChannelConfig{BufferSize: 4, Blocking: false})
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				sub, err := stats.SubscribeRunnableChannel(c)
				if err != nil {
					t.Errorf("SubscribeRunnableChannel err = %v", err)
					return
				}
				c.Publish(context.Background(), id*100+i)
				if err := stats.UnsubscribeClosableChannel(c, sub); err != nil {
					t.Errorf("UnsubscribeClosableChannel err = %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	// After all subscribers leave, channel must stop.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !c.Running() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("expected Channel to stop after last subscriber unsubscribed")
}
