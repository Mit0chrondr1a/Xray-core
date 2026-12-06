package freedom

import (
	"context"
	stderrors "errors"
	stdnet "net"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type errReader struct {
	err error
}

func (r *errReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return nil, r.err
}

type pipeDialer struct {
	conn stat.Connection
}

func (d pipeDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return d.conn, nil
}

func (d pipeDialer) DestIpAddress() net.IP { return nil }

func (d pipeDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

type slowDownlinkPolicyManager struct {
	policy.DefaultManager
}

func (slowDownlinkPolicyManager) ForLevel(uint32) policy.Session {
	p := policy.SessionDefault()
	p.Timeouts.DownlinkOnly = 5 * time.Second
	p.Timeouts.ConnectionIdle = 5 * time.Second
	return p
}

func TestProcessPropagatesAbnormalUplinkReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "EIO", err: syscall.EIO},
		{name: "ECONNRESET", err: syscall.ECONNRESET},
		{name: "EPIPE", err: syscall.EPIPE},
		{name: "context.Canceled", err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, peerConn := stdnet.Pipe()
			defer peerConn.Close()

			h := new(Handler)
			if err := h.Init(&Config{}, slowDownlinkPolicyManager{}); err != nil {
				t.Fatalf("Init() error = %v", err)
			}

			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.TCPDestination(net.LocalHostIP, 8080),
			}})
			link := &transport.Link{
				Reader: &errReader{err: tc.err},
				Writer: buf.Discard,
			}

			start := time.Now()
			err := h.Process(ctx, link, pipeDialer{conn: clientConn})
			elapsed := time.Since(start)
			if err == nil {
				t.Fatalf("Process() returned nil for uplink %s; want propagated error", tc.name)
			}
			if !stderrors.Is(errors.Cause(err), tc.err) {
				t.Fatalf("Process() cause = %v, want %v (full: %v)", errors.Cause(err), tc.err, err)
			}
			if elapsed >= time.Second {
				t.Fatalf("Process() took %v; expected prompt cancellation of sibling response reader", elapsed)
			}
		})
	}
}
