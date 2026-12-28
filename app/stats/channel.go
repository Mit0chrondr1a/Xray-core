package stats

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/errors"
)

// Channel is an implementation of stats.Channel.
type Channel struct {
	channel     chan channelMessage
	subscribers []chan interface{}

	// Synchronization components
	access           sync.RWMutex
	closed           chan struct{}
	done             chan struct{}
	publishSemaphore chan struct{} // Limits goroutines spawned by non-blocking publish/broadcast

	// Channel options
	blocking   bool // Set blocking state if channel buffer reaches limit
	bufferSize int  // Set to 0 as no buffering
	subsLimit  int  // Set to 0 as no subscriber limit
}

// NewChannel creates an instance of Statistics Channel.
func NewChannel(config *ChannelConfig) *Channel {
	return &Channel{
		channel:          make(chan channelMessage, config.BufferSize),
		subsLimit:        int(config.SubscriberLimit),
		bufferSize:       int(config.BufferSize),
		blocking:         config.Blocking,
		publishSemaphore: make(chan struct{}, 64),
	}
}

// Subscribers implements stats.Channel.
func (c *Channel) Subscribers() []chan interface{} {
	c.access.RLock()
	defer c.access.RUnlock()
	result := make([]chan interface{}, len(c.subscribers))
	copy(result, c.subscribers)
	return result
}

// Subscribe implements stats.Channel.
func (c *Channel) Subscribe() (chan interface{}, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed != nil && !c.runningLocked() {
		return nil, errors.New("channel is closed")
	}
	if c.subsLimit > 0 && len(c.subscribers) >= c.subsLimit {
		return nil, errors.New("Number of subscribers has reached limit")
	}
	subscriber := make(chan interface{}, c.bufferSize)
	c.subscribers = append(c.subscribers, subscriber)
	return subscriber, nil
}

// SubscribeAndStart atomically starts the channel if stopped and subscribes a new listener.
func (c *Channel) SubscribeAndStart() (chan interface{}, error) {
	c.access.Lock()
	defer c.access.Unlock()
	for !c.runningLocked() && c.done != nil {
		prevDone := c.done
		c.access.Unlock()
		<-prevDone
		c.access.Lock()
		if c.done == prevDone {
			c.done = nil
		}
	}
	if c.subsLimit > 0 && len(c.subscribers) >= c.subsLimit {
		return nil, errors.New("Number of subscribers has reached limit")
	}
	if !c.runningLocked() {
		c.startLocked()
	}
	subscriber := make(chan interface{}, c.bufferSize)
	c.subscribers = append(c.subscribers, subscriber)
	return subscriber, nil
}

func (c *Channel) unsubscribeLocked(subscriber chan interface{}) {
	for i, s := range c.subscribers {
		if s == subscriber {
			// Copy to new memory block to prevent modifying original data
			subscribers := make([]chan interface{}, len(c.subscribers)-1)
			copy(subscribers[:i], c.subscribers[:i])
			copy(subscribers[i:], c.subscribers[i+1:])
			c.subscribers = subscribers
			return
		}
	}
}

// Unsubscribe implements stats.Channel.
func (c *Channel) Unsubscribe(subscriber chan interface{}) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.unsubscribeLocked(subscriber)
	return nil
}

// UnsubscribeAndCloseIfEmpty atomically unsubscribes and closes the channel when the last subscriber leaves.
func (c *Channel) UnsubscribeAndCloseIfEmpty(subscriber chan interface{}) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.unsubscribeLocked(subscriber)
	if len(c.subscribers) == 0 && c.runningLocked() {
		close(c.closed)
	}
	return nil
}

// Publish implements stats.Channel.
func (c *Channel) Publish(ctx context.Context, msg interface{}) {
	c.access.RLock()
	closed := c.closed
	c.access.RUnlock()
	if closed == nil {
		return
	}
	select { // Early exit if channel closed
	case <-closed:
		return
	default:
	}
	pub := channelMessage{context: ctx, message: msg}
	if c.blocking {
		pub.publish(c.channel, closed)
	} else {
		pub.publishNonBlocking(c.channel, c.publishSemaphore, closed)
	}
}

func (c *Channel) runningLocked() bool {
	if c.closed == nil {
		return false
	}
	select {
	case <-c.closed: // Channel closed
		return false
	default:
		return true
	}
}

// Running returns whether the channel is running.
func (c *Channel) Running() bool {
	c.access.RLock()
	defer c.access.RUnlock()
	return c.runningLocked()
}

func (c *Channel) startLocked() {
	closed := make(chan struct{}) // Reset close signal
	done := make(chan struct{})
	c.closed = closed
	c.done = done

	go func() {
		defer close(done)
		var broadcastWG sync.WaitGroup
		for {
			select {
			case pub := <-c.channel: // Published message received
				for _, sub := range c.Subscribers() { // Concurrency-safe subscribers retrievement
					if c.blocking {
						pub.broadcast(sub, closed)
					} else {
						pub.broadcastNonBlocking(sub, c.publishSemaphore, closed, &broadcastWG)
					}
				}
			case <-closed: // Channel closed
				broadcastWG.Wait()
				for {
					select {
					case <-c.channel:
					default:
						goto drained
					}
				}
			drained:
				c.access.Lock()
				subs := c.subscribers
				c.subscribers = nil
				c.access.Unlock()
				for _, sub := range subs {
					close(sub)
				}
				return
			}
		}
	}()
}

// Start implements common.Runnable.
func (c *Channel) Start() error {
	c.access.Lock()
	defer c.access.Unlock()
	for !c.runningLocked() && c.done != nil {
		prevDone := c.done
		c.access.Unlock()
		<-prevDone
		c.access.Lock()
		if c.done == prevDone {
			c.done = nil
		}
	}
	if c.runningLocked() {
		return nil
	}
	c.startLocked()
	return nil
}

// Close implements common.Closable.
func (c *Channel) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.runningLocked() {
		close(c.closed) // Send closed signal
	}
	return nil
}

// channelMessage is a published message; delivery is best-effort when non-blocking
// (messages may be dropped when publishSemaphore is saturated, context is cancelled,
// or the channel is closed).
type channelMessage struct {
	context context.Context
	message interface{}
}

func (c channelMessage) publish(publisher chan channelMessage, closed <-chan struct{}) {
	select {
	case publisher <- c:
	case <-c.context.Done():
	case <-closed:
	}
}

func (c channelMessage) publishNonBlocking(publisher chan channelMessage, semaphore chan struct{}, closed <-chan struct{}) {
	select {
	case publisher <- c:
	case <-closed:
	default: // Create another goroutine to keep sending message, bounded by semaphore
		select {
		case semaphore <- struct{}{}:
			go func() {
				defer func() { <-semaphore }()
				c.publish(publisher, closed)
			}()
		case <-closed:
		default:
			errors.LogWarning(c.context, "dropping stats message, publish goroutine limit reached")
		}
	}
}

func (c channelMessage) broadcast(subscriber chan interface{}, closed <-chan struct{}) {
	select {
	case subscriber <- c.message:
	case <-c.context.Done():
	case <-closed:
	}
}

func (c channelMessage) broadcastNonBlocking(subscriber chan interface{}, semaphore chan struct{}, closed <-chan struct{}, wg *sync.WaitGroup) {
	select {
	case subscriber <- c.message:
	case <-closed:
	default: // Create another goroutine to keep sending message, bounded by semaphore
		select {
		case semaphore <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-semaphore }()
				c.broadcast(subscriber, closed)
			}()
		case <-closed:
		default:
			errors.LogWarning(c.context, "dropping stats message, broadcast goroutine limit reached")
		}
	}
}
