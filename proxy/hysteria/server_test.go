package hysteria

import (
	"context"
	stderrors "errors"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
)

type failingDeadlineConn struct {
	gonet.Conn
	err error
}

func (c *failingDeadlineConn) SetReadDeadline(time.Time) error {
	return c.err
}

func TestServerProcessReturnsSetReadDeadlineErrorWithoutPanic(t *testing.T) {
	p1, p2 := gonet.Pipe()
	defer p1.Close()
	defer p2.Close()

	wantErr := stderrors.New("deadline failed")
	srv := &Server{policyManager: policy.DefaultManager{}}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{})

	err := srv.Process(ctx, net.Network_TCP, &failingDeadlineConn{Conn: p2, err: wantErr}, nil)
	if !stderrors.Is(err, wantErr) {
		t.Fatalf("Process() err = %v, want %v", err, wantErr)
	}
}
