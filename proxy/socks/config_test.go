package socks

import (
	"context"
	"io"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
)

func TestHasAccount(t *testing.T) {
	sc := &ServerConfig{
		Accounts: map[string]string{
			"admin": "secret123",
			"empty": "",
		},
	}
	if !sc.HasAccount("admin", "secret123") {
		t.Fatal("expected valid credentials to match")
	}
	if !sc.HasAccount("empty", "") {
		t.Fatal("expected empty password to match")
	}
	if sc.HasAccount("admin", "wrong") {
		t.Fatal("expected different-length wrong password to fail")
	}
	if sc.HasAccount("unknown", "secret123") {
		t.Fatal("expected unknown user to fail")
	}
	if (&ServerConfig{}).HasAccount("any", "any") {
		t.Fatal("expected nil accounts map to fail")
	}
}

type socksDeadlineConn struct {
	gonet.Conn
	sawDeadlineBeforeRead bool
	deadlineSet           bool
}

func (c *socksDeadlineConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		c.deadlineSet = true
	}
	return nil
}

func (c *socksDeadlineConn) Read([]byte) (int, error) {
	c.sawDeadlineBeforeRead = c.deadlineSet
	return 0, io.EOF
}

func TestServerProcessSetsHandshakeDeadlineBeforeFirstByteRead(t *testing.T) {
	p1, p2 := gonet.Pipe()
	_ = p1.Close()
	defer p2.Close()

	conn := &socksDeadlineConn{Conn: p2}
	srv := &Server{
		config:        &ServerConfig{},
		policyManager: policy.DefaultManager{},
	}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{})

	if err := srv.Process(ctx, net.Network_TCP, conn, nil); err != nil {
		t.Fatalf("Process() err = %v, want nil on immediate EOF", err)
	}
	if !conn.sawDeadlineBeforeRead {
		t.Fatal("expected handshake read deadline to be armed before firstbyte Read")
	}
}
