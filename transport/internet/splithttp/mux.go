package splithttp

import (
	"context"
	"crypto/rand"
	"math"
	"math/big"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
)

type XmuxConn interface {
	IsClosed() bool
}

type XmuxClient struct {
	XmuxConn     XmuxConn
	Running      atomic.Int32
	leftUsage    int32
	LeftRequests atomic.Int32
	UnreusableAt time.Time
	NotUsed      atomic.Bool
	closed       atomic.Bool
}

func (c *XmuxClient) AddRunning() {
	c.Running.Add(1)
}

func (c *XmuxClient) DoneRunning() {
	c.Running.Add(-1)
	c.maybeClose()
}

// close the XmuxConn if it is not used and has no running requests
func (c *XmuxClient) maybeClose() {
	if c.NotUsed.Load() && c.Running.Load() <= 0 {
		if c.closed.CompareAndSwap(false, true) {
			common.Close(c.XmuxConn)
		}
	}
}

type XmuxManager struct {
	xmuxConfig  *XmuxConfig
	concurrency int32
	connections int32
	newConnFunc func() XmuxConn
	xmuxClients []*XmuxClient
}

func NewXmuxManager(xmuxConfig *XmuxConfig, newConnFunc func() XmuxConn) *XmuxManager {
	if xmuxConfig == nil {
		xmuxConfig = &XmuxConfig{}
	}
	return &XmuxManager{
		xmuxConfig:  xmuxConfig,
		concurrency: xmuxConfig.GetNormalizedMaxConcurrency().rand(),
		connections: xmuxConfig.GetNormalizedMaxConnections().rand(),
		newConnFunc: newConnFunc,
		xmuxClients: make([]*XmuxClient, 0),
	}
}

func (m *XmuxManager) CloseAll() {
	for _, c := range m.xmuxClients {
		c.NotUsed.Store(true)
		c.maybeClose()
	}
	m.xmuxClients = nil
}

// AddXmuxClient wraps conn in an XmuxClient, initializes its reuse limits, and adds it to the pool.
func (m *XmuxManager) AddXmuxClient(conn XmuxConn) *XmuxClient {
	xmuxClient := &XmuxClient{
		XmuxConn:  conn,
		leftUsage: -1,
	}
	if x := m.xmuxConfig.GetNormalizedCMaxReuseTimes().rand(); x > 0 {
		xmuxClient.leftUsage = x - 1
	}
	xmuxClient.LeftRequests.Store(math.MaxInt32)
	if x := m.xmuxConfig.GetNormalizedHMaxRequestTimes().rand(); x > 0 {
		xmuxClient.LeftRequests.Store(x)
	}
	if x := m.xmuxConfig.GetNormalizedHMaxReusableSecs().rand(); x > 0 {
		xmuxClient.UnreusableAt = time.Now().Add(time.Duration(x) * time.Second)
	}
	m.xmuxClients = append(m.xmuxClients, xmuxClient)
	return xmuxClient
}

func (m *XmuxManager) newXmuxClient() *XmuxClient {
	return m.AddXmuxClient(m.newConnFunc())
}

// AcquireXmuxClient selects or creates an XmuxClient and increments Running before returning.
// Caller must hold the lock protecting XmuxManager.
func (m *XmuxManager) AcquireXmuxClient(ctx context.Context) *XmuxClient {
	c := m.getXmuxClient(ctx, true)
	c.AddRunning()
	return c
}

func (m *XmuxManager) GetXmuxClient(ctx context.Context) *XmuxClient { // when locking
	return m.getXmuxClient(ctx, true)
}

func (m *XmuxManager) GetExistingXmuxClient(ctx context.Context) *XmuxClient {
	return m.getXmuxClient(ctx, false)
}

// SelectXmuxClient chooses a reusable XmuxClient or reports needCreate when a new connection should be added.
func (m *XmuxManager) SelectXmuxClient(ctx context.Context) (*XmuxClient, bool) {
	m.prune(ctx)
	if len(m.xmuxClients) == 0 {
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because xmuxClients is empty")
		return nil, true
	}
	if m.connections > 0 && len(m.xmuxClients) < int(m.connections) {
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because maxConnections was not hit, xmuxClients = ", len(m.xmuxClients))
		return nil, true
	}
	c, needCreate := m.pickExisting()
	if needCreate {
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = ", len(m.xmuxClients))
	}
	return c, needCreate
}

func (m *XmuxManager) getXmuxClient(ctx context.Context, create bool) *XmuxClient {
	if create {
		c, needCreate := m.SelectXmuxClient(ctx)
		if needCreate {
			return m.newXmuxClient()
		}
		return c
	}
	m.prune(ctx)
	if len(m.xmuxClients) == 0 {
		return nil
	}
	c, _ := m.pickExisting()
	return c
}

func (m *XmuxManager) prune(ctx context.Context) {
	for i := 0; i < len(m.xmuxClients); {
		xmuxClient := m.xmuxClients[i]
		if xmuxClient.XmuxConn.IsClosed() ||
			xmuxClient.leftUsage == 0 ||
			xmuxClient.LeftRequests.Load() <= 0 ||
			(xmuxClient.UnreusableAt != time.Time{} && time.Now().After(xmuxClient.UnreusableAt)) {
			errors.LogDebug(ctx, "XMUX: removing xmuxClient, IsClosed() = ", xmuxClient.XmuxConn.IsClosed(),
				", Running = ", xmuxClient.Running.Load(),
				", leftUsage = ", xmuxClient.leftUsage,
				", LeftRequests = ", xmuxClient.LeftRequests.Load(),
				", UnreusableAt = ", xmuxClient.UnreusableAt)
			xmuxClient.NotUsed.Store(true)
			xmuxClient.maybeClose()
			m.xmuxClients = append(m.xmuxClients[:i], m.xmuxClients[i+1:]...)
		} else {
			i++
		}
	}
}

func (m *XmuxManager) pickExisting() (*XmuxClient, bool) {
	xmuxClients := make([]*XmuxClient, 0)
	if m.concurrency > 0 {
		for _, xmuxClient := range m.xmuxClients {
			if xmuxClient.Running.Load() < m.concurrency {
				xmuxClients = append(xmuxClients, xmuxClient)
			}
		}
	} else {
		xmuxClients = m.xmuxClients
	}

	if len(xmuxClients) == 0 {
		return nil, true
	}

	i, _ := rand.Int(rand.Reader, big.NewInt(int64(len(xmuxClients))))
	xmuxClient := xmuxClients[i.Int64()]
	if xmuxClient.leftUsage > 0 {
		xmuxClient.leftUsage -= 1
	}
	return xmuxClient, false
}
