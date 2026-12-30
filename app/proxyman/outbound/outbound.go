package outbound

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// Manager is to manage all outbound handlers.
type Manager struct {
	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	starting         map[string]struct{}
	running          bool
	closed           bool
	tagsCache        *sync.Map
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandler: make(map[string]outbound.Handler),
		starting:      make(map[string]struct{}),
		tagsCache:     &sync.Map{},
	}
	return m, nil
}

// Type implements common.HasType.
func (m *Manager) Type() interface{} {
	return outbound.ManagerType()
}

// Start implements core.Feature
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	if m.closed {
		return errors.New("outbound manager is closed")
	}
	if m.running {
		return nil
	}

	started := make([]outbound.Handler, 0, len(m.taggedHandler)+len(m.untaggedHandlers))
	rollback := func() {
		for i := len(started) - 1; i >= 0; i-- {
			_ = started[i].Close()
		}
	}

	for _, h := range m.taggedHandler {
		if err := h.Start(); err != nil {
			rollback()
			return err
		}
		started = append(started, h)
	}

	for _, h := range m.untaggedHandlers {
		if err := h.Start(); err != nil {
			rollback()
			return err
		}
		started = append(started, h)
	}

	m.running = true
	return nil
}

// Close implements core.Feature
func (m *Manager) Close() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.closed = true
	m.running = false

	var errs []error
	for _, h := range m.taggedHandler {
		errs = append(errs, h.Close())
	}

	for _, h := range m.untaggedHandlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

// GetDefaultHandler implements outbound.Manager.
func (m *Manager) GetDefaultHandler() outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	if m.defaultHandler == nil {
		return nil
	}
	return m.defaultHandler
}

// GetHandler implements outbound.Manager.
func (m *Manager) GetHandler(tag string) outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()
	if handler, found := m.taggedHandler[tag]; found {
		return handler
	}
	return nil
}

// AddHandler implements outbound.Manager.
func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		return errors.New("outbound manager is closed")
	}

	tag := handler.Tag()
	if len(tag) > 0 {
		if _, found := m.taggedHandler[tag]; found {
			m.access.Unlock()
			return errors.New("existing tag found: " + tag)
		}
		if _, starting := m.starting[tag]; starting {
			m.access.Unlock()
			return errors.New("existing tag found: " + tag)
		}
	}

	if !m.running {
		if len(tag) > 0 {
			m.taggedHandler[tag] = handler
		} else {
			m.untaggedHandlers = append(m.untaggedHandlers, handler)
		}
		if m.defaultHandler == nil {
			m.defaultHandler = handler
		}
		m.tagsCache.Clear()
		m.access.Unlock()
		return nil
	}

	startingReserved := false
	if len(tag) > 0 {
		if m.starting == nil {
			m.starting = make(map[string]struct{})
		}
		m.starting[tag] = struct{}{}
		startingReserved = true
	}
	m.access.Unlock()

	defer func() {
		if startingReserved {
			m.access.Lock()
			delete(m.starting, tag)
			m.access.Unlock()
		}
	}()

	startErr := handler.Start()

	m.access.Lock()
	if startingReserved {
		delete(m.starting, tag)
		startingReserved = false
	}
	if startErr != nil {
		m.access.Unlock()
		_ = common.Close(handler)
		return startErr
	}
	if m.closed || !m.running {
		m.access.Unlock()
		_ = common.Close(handler)
		return errors.New("outbound manager is closed")
	}
	if len(tag) > 0 {
		if _, found := m.taggedHandler[tag]; found {
			m.access.Unlock()
			_ = common.Close(handler)
			return errors.New("existing tag found: " + tag)
		}
		m.taggedHandler[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}
	if m.defaultHandler == nil {
		m.defaultHandler = handler
	}
	m.tagsCache.Clear()
	m.access.Unlock()
	return nil
}

// RemoveHandler implements outbound.Manager.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}
	m.access.Lock()
	handler, found := m.taggedHandler[tag]
	if found {
		delete(m.taggedHandler, tag)
		m.tagsCache.Clear()
	}
	if m.defaultHandler != nil && m.defaultHandler.Tag() == tag {
		m.defaultHandler = nil
	}
	m.access.Unlock()

	if found {
		if err := handler.Close(); err != nil {
			errors.LogWarningInner(ctx, err, "failed to close removed outbound handler: ", tag)
		}
	}

	return nil
}

// ListHandlers implements outbound.Manager.
func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response
}

// Select implements outbound.HandlerSelector.
func (m *Manager) Select(selectors []string) []string {
	key := strings.Join(selectors, ",")

	m.access.RLock()
	defer m.access.RUnlock()

	if cache, ok := m.tagsCache.Load(key); ok {
		return cache.([]string)
	}

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			if strings.HasPrefix(tag, selector) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	m.tagsCache.Store(key, tags)

	return tags
}

func init() {
	common.Must(common.RegisterConfig((*proxyman.OutboundConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*proxyman.OutboundConfig))
	}))
	common.Must(common.RegisterConfig((*core.OutboundHandlerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewHandler(ctx, config.(*core.OutboundHandlerConfig))
	}))
}
