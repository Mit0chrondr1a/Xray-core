package outbound_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestInterfaces(t *testing.T) {
	_ = outbound.Handler(new(Handler))
	_ = outbound.Manager(new(Manager))
}

const xrayKey core.XrayKey = 1

func TestOutboundWithoutStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						InboundUplink: true,
					},
				},
			}),
		},
	}

	v, _ := core.New(config)
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	h, _ := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	})
	conn, _ := h.(*Handler).Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), 13146))
	_, ok := conn.(*stat.CounterConnection)
	if ok {
		t.Errorf("Expected conn to not be CounterConnection")
	}
}

func TestOutboundWithStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						OutboundUplink:   true,
						OutboundDownlink: true,
					},
				},
			}),
		},
	}

	v, _ := core.New(config)
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	h, _ := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	})
	conn, _ := h.(*Handler).Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), 13146))
	_, ok := conn.(*stat.CounterConnection)
	if !ok {
		t.Errorf("Expected conn to be CounterConnection")
	}
}

func TestTagsCache(t *testing.T) {
	testDuration := 800 * time.Millisecond
	threadsNum := 32
	delay := 2 * time.Millisecond
	tagsPrefix := "node"

	tags := sync.Map{}
	counter := atomic.Uint64{}

	ohm, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Error("failed to create outbound handler manager")
	}
	config := &core.Config{
		App: []*serial.TypedMessage{},
	}
	v, _ := core.New(config)
	v.AddFeature(ohm)
	ctx := context.WithValue(context.Background(), xrayKey, v)
	runCtx, cancel := context.WithTimeout(context.Background(), testDuration)
	defer cancel()

	wgAddRm := sync.WaitGroup{}
	addHandlers := func() {
		defer wgAddRm.Done()
		for runCtx.Err() == nil {
			time.Sleep(delay)
			idx := counter.Add(1)
			tag := fmt.Sprintf("%s%d", tagsPrefix, idx)
			cfg := &core.OutboundHandlerConfig{
				Tag:           tag,
				ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
			}
			if h, err := NewHandler(ctx, cfg); err == nil {
				if err := ohm.AddHandler(ctx, h); err == nil {
					// t.Log("add handler:", tag)
					tags.Store(tag, nil)
				} else {
					t.Error("failed to add handler:", tag)
				}
			} else {
				t.Error("failed to create handler:", tag)
			}
		}
	}

	rmHandlers := func() {
		defer wgAddRm.Done()
		for runCtx.Err() == nil {
			time.Sleep(delay)
			tags.Range(func(key interface{}, value interface{}) bool {
				if _, ok := tags.LoadAndDelete(key); ok {
					// t.Log("remove handler:", key)
					ohm.RemoveHandler(ctx, key.(string))
					return false
				}
				return true
			})
		}
	}

	selectors := []string{tagsPrefix}
	wgGet := sync.WaitGroup{}
	getTags := func() {
		defer wgGet.Done()
		for runCtx.Err() == nil {
			time.Sleep(delay)
			_ = ohm.Select(selectors)
			// t.Logf("get tags: %v", tag)
		}
	}

	for i := 0; i < threadsNum; i++ {
		wgAddRm.Add(2)
		go rmHandlers()
		go addHandlers()
		wgGet.Add(1)
		go getTags()
	}

	<-runCtx.Done()
	wgAddRm.Wait()
	wgGet.Wait()

	if counter.Load() == 0 {
		t.Fatal("expected at least one handler add attempt")
	}
}

type lifecycleStubHandler struct {
	tag      string
	startFn  func() error
	starts   atomic.Int32
	closes   atomic.Int32
	startErr error
}

func (h *lifecycleStubHandler) Tag() string                                 { return h.tag }
func (h *lifecycleStubHandler) Dispatch(context.Context, *transport.Link)   {}
func (h *lifecycleStubHandler) SenderSettings() *serial.TypedMessage        { return nil }
func (h *lifecycleStubHandler) ProxySettings() *serial.TypedMessage         { return nil }
func (h *lifecycleStubHandler) Start() error {
	h.starts.Add(1)
	if h.startFn != nil {
		return h.startFn()
	}
	return h.startErr
}
func (h *lifecycleStubHandler) Close() error {
	h.closes.Add(1)
	return nil
}

func TestManagerAddHandlerStartsBeforePublishAndRejectsCloseRace(t *testing.T) {
	m, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	h1 := &lifecycleStubHandler{
		tag: "dyn",
		startFn: func() error {
			close(entered)
			<-release
			return nil
		},
	}

	addErr := make(chan error, 1)
	go func() {
		addErr <- m.AddHandler(context.Background(), h1)
	}()

	<-entered
	if got := m.GetHandler("dyn"); got != nil {
		t.Fatal("handler exposed via GetHandler before Start returned")
	}
	if err := m.AddHandler(context.Background(), &lifecycleStubHandler{tag: "dyn"}); err == nil {
		t.Fatal("expected duplicate tag rejection while first handler is starting")
	}

	// Close manager while handler is still starting.
	_ = m.Close()
	close(release)

	if err := <-addErr; err == nil {
		t.Fatal("expected AddHandler error after manager Close")
	}
	if h1.closes.Load() != 1 {
		t.Fatalf("h1.Close calls = %d, want 1", h1.closes.Load())
	}
}

func TestManagerStartRollbackLeavesNotRunning(t *testing.T) {
	m, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// Tagged handlers start before untagged handlers, making rollback deterministic.
	h1 := &lifecycleStubHandler{tag: "a"}
	h2 := &lifecycleStubHandler{tag: "", startErr: errors.New("boom")}
	if err := m.AddHandler(context.Background(), h1); err != nil {
		t.Fatal(err)
	}
	if err := m.AddHandler(context.Background(), h2); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err == nil {
		t.Fatal("expected Start failure")
	}
	if h1.starts.Load() != 1 || h1.closes.Load() != 1 {
		t.Fatalf("started handler h1 rollback = (starts=%d, closes=%d), want (1, 1)", h1.starts.Load(), h1.closes.Load())
	}
	// Manager must remain not-running so a newly added handler is not started immediately.
	h3 := &lifecycleStubHandler{tag: "c"}
	if err := m.AddHandler(context.Background(), h3); err != nil {
		t.Fatalf("AddHandler after failed Start error = %v", err)
	}
	if h3.starts.Load() != 0 {
		t.Fatalf("expected manager to remain stopped after failed Start, h3.starts=%d", h3.starts.Load())
	}
}

type panickingStartHandler struct {
	lifecycleStubHandler
}

func (p *panickingStartHandler) Start() error {
	panic("boom")
}

func TestManagerAddHandlerPanicCleansStartingTag(t *testing.T) {
	m, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}

	func() {
		defer func() { _ = recover() }()
		_ = m.AddHandler(context.Background(), &panickingStartHandler{lifecycleStubHandler: lifecycleStubHandler{tag: "panic-tag"}})
	}()

	replacement := &lifecycleStubHandler{tag: "panic-tag"}
	if err := m.AddHandler(context.Background(), replacement); err != nil {
		t.Fatalf("tag remained poisoned in starting map after panic: %v", err)
	}
	if replacement.starts.Load() != 1 {
		t.Fatalf("replacement.starts = %d, want 1", replacement.starts.Load())
	}
}
