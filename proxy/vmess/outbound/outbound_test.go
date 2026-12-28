package outbound

import (
	"context"
	"io"
	gonet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type stubVMessPolicyManager struct {
	sess policy.Session
}

func (m stubVMessPolicyManager) Type() interface{}              { return policy.ManagerType() }
func (m stubVMessPolicyManager) Start() error                   { return nil }
func (m stubVMessPolicyManager) Close() error                   { return nil }
func (m stubVMessPolicyManager) ForLevel(uint32) policy.Session { return m.sess }
func (m stubVMessPolicyManager) ForSystem() policy.System       { return policy.System{} }

type pipeDialer struct {
	conn stat.Connection
}

func (d pipeDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return d.conn, nil
}

func (d pipeDialer) DestIpAddress() net.IP                                    { return nil }
func (d pipeDialer) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {}

type closeNotifyConn struct {
	gonet.Conn
	closed atomic.Int32
}

func (c *closeNotifyConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

type failWriteConn struct {
	gonet.Conn
	closed atomic.Int32
}

func (c *failWriteConn) Write(p []byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func (c *failWriteConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func newTestVMessHandler(t *testing.T, idle, up, down time.Duration) (*Handler, *vmess.TimedUserValidator, *protocol.MemoryUser) {
	t.Helper()
	id := uuid.New()
	account := &vmess.Account{Id: id.String(), SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM}}
	memAcc, err := account.AsAccount()
	common.Must(err)
	user := &protocol.MemoryUser{Account: memAcc}

	validator := vmess.NewTimedUserValidator()
	common.Must(validator.Add(user))

	p := policy.SessionDefault()
	p.Timeouts.ConnectionIdle = idle
	p.Timeouts.UplinkOnly = up
	p.Timeouts.DownlinkOnly = down

	h := &Handler{
		server:        protocol.NewServerSpec(net.TCPDestination(net.LocalHostIP, 12345), user),
		policyManager: stubVMessPolicyManager{sess: p},
	}
	return h, validator, user
}

func TestProcessDirectClosesConnAndStopsTimerOnCleanReturn(t *testing.T) {
	h, validator, _ := newTestVMessHandler(t, time.Second, 50*time.Millisecond, 50*time.Millisecond)

	cliRaw, srvRaw := gonet.Pipe()
	cli := &closeNotifyConn{Conn: cliRaw}
	defer srvRaw.Close()

	// Minimal VMess server side responding cleanly to request header with empty body EOF.
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		defer srvRaw.Close()
		history := encoding.NewSessionHistory()
		defer history.Close()
		ss := encoding.NewServerSession(validator, history)
		req, err := ss.DecodeRequestHeader(srvRaw, false)
		if err != nil {
			return
		}
		reqR, err := ss.DecodeRequestBody(req, &buf.BufferedReader{Reader: buf.NewReader(srvRaw)})
		if err != nil {
			return
		}
		for {
			mb, rerr := reqR.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if rerr != nil {
				break
			}
		}
		resp := &protocol.ResponseHeader{Command: nil}
		bw := buf.NewBufferedWriter(buf.NewWriter(srvRaw))
		ss.EncodeResponseHeader(resp, bw)
		respW, err := ss.EncodeResponseBody(req, bw)
		if err != nil {
			return
		}
		_ = bw.SetBuffered(false)
		_ = respW.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("pong"))})
		_ = respW.WriteMultiBuffer(buf.MultiBuffer{})
	}()

	inR, inW := pipe.New()
	outR, outW := pipe.New()
	if err := inW.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("ping"))}); err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()
	go func() {
		for {
			mb, rerr := outR.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if rerr != nil {
				return
			}
		}
	}()

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	err := h.processDirect(ctx, &transport.Link{Reader: inR, Writer: outW}, pipeDialer{conn: cli})
	if err != nil {
		t.Fatalf("processDirect err = %v", err)
	}
	<-srvDone

	if cli.closed.Load() != 1 {
		t.Fatalf("cli.Close calls = %d, want 1", cli.closed.Load())
	}
}

func TestOpenMuxLinkClosesConnOnFlushFailure(t *testing.T) {
	h, _, _ := newTestVMessHandler(t, time.Second, time.Second, time.Second)

	cliRaw, srvRaw := gonet.Pipe()
	defer srvRaw.Close()
	cli := &failWriteConn{Conn: cliRaw}

	_, _, err := h.openMuxLink(context.Background(), pipeDialer{conn: cli})
	if err == nil {
		t.Fatal("expected error when writer flush fails")
	}
	if cli.closed.Load() != 1 {
		t.Fatalf("cli.Close calls = %d, want 1", cli.closed.Load())
	}
}
