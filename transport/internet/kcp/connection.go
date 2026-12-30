package kcp

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal"
)

var (
	ErrIOTimeout        = errors.New("Read/Write timeout")
	ErrClosedListener   = errors.New("Listener closed.")
	ErrClosedConnection = errors.New("Connection closed.")
)

// State of the connection
type State int32

// Is returns true if current State is one of the candidates.
func (s State) Is(states ...State) bool {
	for _, state := range states {
		if s == state {
			return true
		}
	}
	return false
}

const (
	StateActive          State = 0 // Connection is active
	StateReadyToClose    State = 1 // Connection is closed locally
	StatePeerClosed      State = 2 // Connection is closed on remote
	StateTerminating     State = 3 // Connection is ready to be destroyed locally
	StatePeerTerminating State = 4 // Connection is ready to be destroyed on remote
	StateTerminated      State = 5 // Connection is destroyed.
)

func nowMillisec() int64 {
	now := time.Now()
	return now.Unix()*1000 + int64(now.Nanosecond()/1000000)
}

type RoundTripInfo struct {
	sync.RWMutex
	variation        uint32
	srtt             uint32
	rto              uint32
	minRtt           uint32
	updatedTimestamp uint32
}

func (info *RoundTripInfo) UpdatePeerRTO(rto uint32, current uint32) {
	info.Lock()
	defer info.Unlock()

	if current-info.updatedTimestamp < 3000 {
		return
	}

	info.updatedTimestamp = current
	info.rto = rto
}

func (info *RoundTripInfo) Update(rtt uint32, current uint32) {
	if rtt > 0x7FFFFFFF {
		return
	}
	info.Lock()
	defer info.Unlock()

	// https://tools.ietf.org/html/rfc6298
	if info.srtt == 0 {
		info.srtt = rtt
		info.variation = rtt / 2
	} else {
		delta := rtt - info.srtt
		if info.srtt > rtt {
			delta = info.srtt - rtt
		}
		info.variation = (3*info.variation + delta) / 4
		info.srtt = (7*info.srtt + rtt) / 8
		if info.srtt < info.minRtt {
			info.srtt = info.minRtt
		}
	}
	var rto uint32
	if info.minRtt < 4*info.variation {
		rto = info.srtt + 4*info.variation
	} else {
		rto = info.srtt + info.variation
	}

	if rto > 10000 {
		rto = 10000
	}
	info.rto = rto * 5 / 4
	info.updatedTimestamp = current
}

func (info *RoundTripInfo) Timeout() uint32 {
	info.RLock()
	defer info.RUnlock()

	return info.rto
}

func (info *RoundTripInfo) SmoothedTime() uint32 {
	info.RLock()
	defer info.RUnlock()

	return info.srtt
}

type Updater struct {
	mu              sync.Mutex
	running         bool
	woken           bool
	interval        time.Duration
	wakeCh          chan struct{}
	shouldContinue  func() bool
	shouldTerminate func() bool
	updateFunc      func()
}

func NewUpdater(interval uint32, shouldContinue func() bool, shouldTerminate func() bool, updateFunc func()) *Updater {
	d := time.Duration(interval) * time.Millisecond
	if d <= 0 {
		d = time.Millisecond
	}
	return &Updater{
		interval:        d,
		wakeCh:          make(chan struct{}, 1),
		shouldContinue:  shouldContinue,
		shouldTerminate: shouldTerminate,
		updateFunc:      updateFunc,
	}
}

func (u *Updater) signalWake() {
	select {
	case u.wakeCh <- struct{}{}:
	default:
	}
}

func (u *Updater) WakeUp() {
	u.mu.Lock()
	if u.running {
		u.woken = true
		if u.shouldTerminate() {
			u.signalWake()
		}
		u.mu.Unlock()
		return
	}
	if u.shouldTerminate() {
		u.mu.Unlock()
		return
	}
	u.running = true
	u.woken = false
	u.mu.Unlock()
	go u.run()
}

func (u *Updater) run() {
	curInterval := u.Interval()
	ticker := time.NewTicker(curInterval)
	defer ticker.Stop()

	for {
		if u.shouldTerminate() {
			u.mu.Lock()
			u.running = false
			u.mu.Unlock()
			return
		}
		if !u.shouldContinue() {
			u.mu.Lock()
			if u.woken {
				u.woken = false
				u.mu.Unlock()
				continue
			}
			u.running = false
			u.mu.Unlock()
			return
		}
		u.updateFunc()
		if next := u.Interval(); next != curInterval && next > 0 {
			curInterval = next
			ticker.Reset(curInterval)
		}
		select {
		case <-ticker.C:
		case <-u.wakeCh:
			if next := u.Interval(); next != curInterval && next > 0 {
				curInterval = next
				ticker.Reset(curInterval)
			}
			if u.shouldTerminate() {
				u.mu.Lock()
				u.running = false
				u.mu.Unlock()
				return
			}
		}
	}
}

func (u *Updater) Interval() time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.interval
}

func (u *Updater) SetInterval(d time.Duration) {
	if d <= 0 {
		d = time.Millisecond
	}
	u.mu.Lock()
	changed := u.interval != d
	u.interval = d
	if changed {
		u.signalWake()
	}
	u.mu.Unlock()
}

type ConnMetadata struct {
	LocalAddr    net.Addr
	RemoteAddr   net.Addr
	Conversation uint16
}

// Connection is a KCP connection over UDP.
type Connection struct {
	meta       ConnMetadata
	closer     io.Closer
	rd         atomic.Int64
	wd         atomic.Int64 // write deadline
	since      int64
	dataInput  *signal.Notifier
	dataOutput *signal.Notifier
	Config     *Config

	stateMu          sync.Mutex
	curState         State
	state            atomic.Int32
	stateBeginTime   uint32
	flushMu          sync.Mutex
	lastIncomingTime uint32
	lastPingTime     uint32

	mss       uint32
	roundTrip *RoundTripInfo

	receivingWorker *ReceivingWorker
	sendingWorker   *SendingWorker

	output SegmentWriter

	dataUpdater   *Updater
	pingUpdater   *Updater
	terminateOnce sync.Once
}

func storeDeadline(dst *atomic.Int64, t time.Time) {
	if t.IsZero() {
		dst.Store(0)
		return
	}
	ns := t.UnixNano()
	if ns == 0 {
		ns = 1
	}
	dst.Store(ns)
}

func loadDeadline(src *atomic.Int64) (time.Time, bool) {
	ns := src.Load()
	if ns == 0 {
		return time.Time{}, false
	}
	return time.Unix(0, ns), true
}

// NewConnection create a new KCP connection between local and remote.
func NewConnection(meta ConnMetadata, writer io.Writer, closer io.Closer, config *Config) *Connection {
	errors.LogInfo(context.Background(), "#", meta.Conversation, " creating connection to ", meta.RemoteAddr)

	conn := &Connection{
		meta:       meta,
		closer:     closer,
		since:      nowMillisec(),
		dataInput:  signal.NewNotifier(),
		dataOutput: signal.NewNotifier(),
		Config:     config,
		output:     NewRetryableWriter(NewSegmentWriter(writer)),
		mss:        config.Mtu - DataSegmentOverhead,
		roundTrip: &RoundTripInfo{
			rto:    100,
			minRtt: config.Tti,
		},
	}

	conn.receivingWorker = NewReceivingWorker(conn)
	conn.sendingWorker = NewSendingWorker(conn)

	isTerminating := func() bool {
		return conn.State().Is(StateTerminating, StateTerminated)
	}
	isTerminated := func() bool {
		return conn.State() == StateTerminated
	}
	conn.dataUpdater = NewUpdater(
		config.Tti,
		func() bool {
			return !isTerminating() && (conn.sendingWorker.UpdateNecessary() || conn.receivingWorker.UpdateNecessary())
		},
		isTerminating,
		conn.updateTask,
	)
	conn.pingUpdater = NewUpdater(
		5000, // 5 seconds
		func() bool { return !isTerminated() },
		isTerminated,
		conn.updateTask,
	)
	conn.pingUpdater.WakeUp()

	return conn
}

func (c *Connection) Elapsed() uint32 {
	return uint32(nowMillisec() - c.since)
}

// ReadMultiBuffer implements buf.Reader.
func (c *Connection) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if c == nil {
		return nil, io.EOF
	}

	for {
		if c.State().Is(StateReadyToClose, StateTerminating, StateTerminated) {
			return nil, io.EOF
		}
		mb := c.receivingWorker.ReadMultiBuffer()
		if !mb.IsEmpty() {
			c.dataUpdater.WakeUp()
			return mb, nil
		}

		if c.State() == StatePeerTerminating {
			return nil, io.EOF
		}

		if err := c.waitForDataInput(); err != nil {
			return nil, err
		}
	}
}

func (c *Connection) waitForDataInput() error {
	for i := 0; i < 16; i++ {
		select {
		case <-c.dataInput.Wait():
			return nil
		default:
			runtime.Gosched()
		}
	}

	duration := time.Second * 16
	if rd, ok := loadDeadline(&c.rd); ok {
		duration = time.Until(rd)
		if duration <= 0 {
			return ErrIOTimeout
		}
	}

	timeout := time.NewTimer(duration)
	defer timeout.Stop()

	select {
	case <-c.dataInput.Wait():
	case <-timeout.C:
		if rd, ok := loadDeadline(&c.rd); ok && !time.Now().Before(rd) {
			return ErrIOTimeout
		}
	}

	return nil
}

// Read implements the Conn Read method.
func (c *Connection) Read(b []byte) (int, error) {
	if c == nil {
		return 0, io.EOF
	}

	for {
		if c.State().Is(StateReadyToClose, StateTerminating, StateTerminated) {
			return 0, io.EOF
		}
		nBytes := c.receivingWorker.Read(b)
		if nBytes > 0 {
			c.dataUpdater.WakeUp()
			return nBytes, nil
		}

		if c.State() == StatePeerTerminating {
			return 0, io.EOF
		}

		if err := c.waitForDataInput(); err != nil {
			return 0, err
		}
	}
}

func (c *Connection) waitForDataOutput() error {
	for i := 0; i < 16; i++ {
		select {
		case <-c.dataOutput.Wait():
			return nil
		default:
			runtime.Gosched()
		}
	}

	duration := time.Second * 16
	if wd, ok := loadDeadline(&c.wd); ok {
		duration = time.Until(wd)
		if duration <= 0 {
			return ErrIOTimeout
		}
	}

	timeout := time.NewTimer(duration)
	defer timeout.Stop()

	select {
	case <-c.dataOutput.Wait():
	case <-timeout.C:
		if wd, ok := loadDeadline(&c.wd); ok && !time.Now().Before(wd) {
			return ErrIOTimeout
		}
	}

	return nil
}

// Write implements io.Writer.
func (c *Connection) Write(b []byte) (int, error) {
	reader := bytes.NewReader(b)
	if err := c.writeMultiBufferInternal(reader); err != nil {
		return 0, err
	}
	return len(b), nil
}

// WriteMultiBuffer implements buf.Writer.
func (c *Connection) WriteMultiBuffer(mb buf.MultiBuffer) error {
	reader := &buf.MultiBufferContainer{
		MultiBuffer: mb,
	}
	defer reader.Close()

	return c.writeMultiBufferInternal(reader)
}

func (c *Connection) writeMultiBufferInternal(reader io.Reader) error {
	updatePending := false
	defer func() {
		if updatePending {
			c.dataUpdater.WakeUp()
		}
	}()

	var b *buf.Buffer
	defer func() {
		b.Release()
	}()

	for {
		for {
			if c == nil || c.State() != StateActive {
				return io.ErrClosedPipe
			}

			if b == nil {
				b = buf.New()
				_, err := b.ReadFrom(io.LimitReader(reader, int64(c.mss)))
				if err != nil {
					return nil
				}
			}

			if !c.sendingWorker.Push(b) {
				break
			}
			updatePending = true
			b = nil
		}

		if updatePending {
			c.dataUpdater.WakeUp()
			updatePending = false
		}

		if err := c.waitForDataOutput(); err != nil {
			return err
		}
	}
}

func (c *Connection) stateSnapshot() (State, uint32) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.curState, c.stateBeginTime
}

func (c *Connection) transition(fn func(cur State, begin uint32) (State, bool)) (prev, next State, changed bool) {
	c.stateMu.Lock()
	prev = c.curState
	if prev == StateTerminated {
		c.stateMu.Unlock()
		return prev, prev, false
	}
	candidate, ok := fn(prev, c.stateBeginTime)
	if !ok || candidate == prev {
		c.stateMu.Unlock()
		return prev, prev, false
	}
	current := c.Elapsed()
	c.curState = candidate
	c.state.Store(int32(candidate))
	c.stateBeginTime = current
	c.stateMu.Unlock()

	errors.LogDebug(context.Background(), "#", c.meta.Conversation, " entering state ", candidate, " at ", current)
	c.onStateEntered(candidate, true)
	return prev, candidate, true
}

func (c *Connection) onStateEntered(state State, spawnTerminate bool) {
	switch state {
	case StateReadyToClose:
		c.receivingWorker.CloseRead()
	case StatePeerClosed:
		c.sendingWorker.CloseWrite()
	case StateTerminating:
		c.receivingWorker.CloseRead()
		c.sendingWorker.CloseWrite()
		c.pingUpdater.SetInterval(time.Second)
	case StatePeerTerminating:
		c.sendingWorker.CloseWrite()
		c.pingUpdater.SetInterval(time.Second)
	case StateTerminated:
		c.receivingWorker.CloseRead()
		c.sendingWorker.CloseWrite()
		c.pingUpdater.SetInterval(time.Second)
		c.dataUpdater.WakeUp()
		c.pingUpdater.WakeUp()
		if spawnTerminate {
			go c.Terminate()
		}
	}
}

func (c *Connection) SetState(state State) {
	c.transition(func(cur State, _ uint32) (State, bool) {
		return state, cur != StateTerminated && cur != state
	})
}

// Close closes the connection.
func (c *Connection) Close() error {
	if c == nil {
		return ErrClosedConnection
	}

	_, _, changed := c.transition(func(cur State, _ uint32) (State, bool) {
		switch cur {
		case StateActive:
			return StateReadyToClose, true
		case StatePeerClosed:
			return StateTerminating, true
		case StatePeerTerminating:
			return StateTerminated, true
		default:
			return cur, false
		}
	})
	c.dataInput.Signal()
	c.dataOutput.Signal()
	if !changed {
		return ErrClosedConnection
	}

	errors.LogInfo(context.Background(), "#", c.meta.Conversation, " closing connection to ", c.meta.RemoteAddr)

	return nil
}

// LocalAddr returns the local network address. The Addr returned is shared by all invocations of LocalAddr, so do not modify it.
func (c *Connection) LocalAddr() net.Addr {
	if c == nil {
		return nil
	}
	return c.meta.LocalAddr
}

// RemoteAddr returns the remote network address. The Addr returned is shared by all invocations of RemoteAddr, so do not modify it.
func (c *Connection) RemoteAddr() net.Addr {
	if c == nil {
		return nil
	}
	return c.meta.RemoteAddr
}

// SetDeadline sets the deadline associated with the listener. A zero time value disables the deadline.
func (c *Connection) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements the Conn SetReadDeadline method.
func (c *Connection) SetReadDeadline(t time.Time) error {
	if c == nil || c.State() != StateActive {
		return ErrClosedConnection
	}
	storeDeadline(&c.rd, t)
	c.dataInput.Signal()
	return nil
}

// SetWriteDeadline implements the Conn SetWriteDeadline method.
func (c *Connection) SetWriteDeadline(t time.Time) error {
	if c == nil || c.State() != StateActive {
		return ErrClosedConnection
	}
	storeDeadline(&c.wd, t)
	c.dataOutput.Signal()
	return nil
}

// kcp update, input loop
func (c *Connection) updateTask() {
	c.flush()
}

func (c *Connection) Terminate() {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	entered := c.curState != StateTerminated
	if entered {
		c.curState = StateTerminated
		c.state.Store(int32(StateTerminated))
		c.stateBeginTime = c.Elapsed()
	}
	c.stateMu.Unlock()
	if entered {
		c.onStateEntered(StateTerminated, false)
	}
	c.terminateOnce.Do(func() {
		errors.LogInfo(context.Background(), "#", c.meta.Conversation, " terminating connection to ", c.RemoteAddr())

		c.dataInput.Signal()
		c.dataOutput.Signal()
		c.dataUpdater.WakeUp()
		c.pingUpdater.WakeUp()

		c.closer.Close()
		if closer, ok := c.output.(io.Closer); ok {
			_ = closer.Close()
		}
		c.sendingWorker.Release()
		c.receivingWorker.Release()
	})
}

func (c *Connection) HandleOption(opt SegmentOption) {
	if (opt & SegmentOptionClose) == SegmentOptionClose {
		c.OnPeerClosed()
	}
}

func (c *Connection) OnPeerClosed() {
	c.transition(func(cur State, _ uint32) (State, bool) {
		switch cur {
		case StateReadyToClose:
			return StateTerminating, true
		case StateActive:
			return StatePeerClosed, true
		default:
			return cur, false
		}
	})
}

// Input when you received a low level packet (eg. UDP packet), call it
func (c *Connection) Input(segments []Segment) {
	current := c.Elapsed()
	atomic.StoreUint32(&c.lastIncomingTime, current)

	for i, seg := range segments {
		if seg.Conversation() != c.meta.Conversation {
			for _, rem := range segments[i:] {
				rem.Release()
			}
			break
		}

		switch seg := seg.(type) {
		case *DataSegment:
			c.HandleOption(seg.Option)
			c.receivingWorker.ProcessSegment(seg)
			if c.receivingWorker.IsDataAvailable() {
				c.dataInput.Signal()
			}
			c.dataUpdater.WakeUp()
		case *AckSegment:
			c.HandleOption(seg.Option)
			c.sendingWorker.ProcessSegment(current, seg, c.roundTrip.Timeout())
			c.dataOutput.Signal()
			c.dataUpdater.WakeUp()
		case *CmdOnlySegment:
			c.HandleOption(seg.Option)
			if seg.Command() == CommandTerminate {
				c.transition(func(cur State, _ uint32) (State, bool) {
					switch cur {
					case StateActive, StatePeerClosed:
						return StatePeerTerminating, true
					case StateReadyToClose:
						return StateTerminating, true
					case StateTerminating:
						return StateTerminated, true
					default:
						return cur, false
					}
				})
			}
			if seg.Option == SegmentOptionClose || seg.Command() == CommandTerminate {
				c.dataInput.Signal()
				c.dataOutput.Signal()
			}
			c.sendingWorker.ProcessReceivingNext(seg.ReceivingNext)
			c.receivingWorker.ProcessSendingNext(seg.SendingNext)
			c.roundTrip.UpdatePeerRTO(seg.PeerRTO, current)
			seg.Release()
		default:
		}
	}
}

func (c *Connection) flush() {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()

	current := c.Elapsed()
	state, begin := c.stateSnapshot()
	if state == StateTerminated {
		return
	}
	if state == StateActive && int32(current-atomic.LoadUint32(&c.lastIncomingTime)) >= 30000 {
		c.Close()
		current = c.Elapsed()
		state, begin = c.stateSnapshot()
	}
	if state == StateReadyToClose && c.sendingWorker.IsEmpty() {
		c.transition(func(cur State, _ uint32) (State, bool) {
			return StateTerminating, cur == StateReadyToClose
		})
		current = c.Elapsed()
		state, begin = c.stateSnapshot()
	}

	if state == StateTerminating {
		errors.LogDebug(context.Background(), "#", c.meta.Conversation, " sending terminating cmd.")
		c.Ping(current, CommandTerminate)

		if int32(current-begin) > 8000 {
			c.transition(func(cur State, _ uint32) (State, bool) {
				return StateTerminated, cur == StateTerminating
			})
		}
		return
	}
	if state == StatePeerTerminating && int32(current-begin) > 4000 {
		c.transition(func(cur State, _ uint32) (State, bool) {
			return StateTerminating, cur == StatePeerTerminating
		})
		current = c.Elapsed()
		state, begin = c.stateSnapshot()
	}

	if state == StateReadyToClose && int32(current-begin) > 15000 {
		c.transition(func(cur State, _ uint32) (State, bool) {
			return StateTerminating, cur == StateReadyToClose
		})
	}

	// flush acknowledges
	c.receivingWorker.Flush(current)
	c.sendingWorker.Flush(current)

	if int32(current-atomic.LoadUint32(&c.lastPingTime)) >= 3000 {
		c.Ping(current, CommandPing)
	}
}

func (c *Connection) State() State {
	return State(c.state.Load())
}

func (c *Connection) Ping(current uint32, cmd Command) {
	seg := NewCmdOnlySegment()
	seg.Conv = c.meta.Conversation
	seg.Cmd = cmd
	seg.ReceivingNext = c.receivingWorker.NextNumber()
	seg.SendingNext = c.sendingWorker.FirstUnacknowledged()
	seg.PeerRTO = c.roundTrip.Timeout()
	if c.State() == StateReadyToClose {
		seg.Option = SegmentOptionClose
	}
	c.output.Write(seg)
	atomic.StoreUint32(&c.lastPingTime, current)
	seg.Release()
}
