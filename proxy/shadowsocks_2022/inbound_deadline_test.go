package shadowsocks_2022_test

import (
	"context"
	stderrors "errors"
	"io"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

type deadlineErrConn struct {
	gonet.Conn
	setErr error
}

func (c *deadlineErrConn) SetReadDeadline(time.Time) error {
	return c.setErr
}

func (c *deadlineErrConn) Read([]byte) (int, error) {
	return 0, io.EOF
}

func TestInboundsUseSetHandshakeReadDeadline(t *testing.T) {
	ctx := newTestContext()
	key := generateRandomKey(16)

	single, err := shadowsocks_2022.NewServer(ctx, &shadowsocks_2022.ServerConfig{
		Method: "2022-blake3-aes-128-gcm",
		Key:    key,
		Network: []net.Network{
			net.Network_TCP,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	multi, err := shadowsocks_2022.NewMultiServer(ctx, &shadowsocks_2022.MultiUserServerConfig{
		Method: "2022-blake3-aes-128-gcm",
		Key:    key,
		Network: []net.Network{
			net.Network_TCP,
		},
	})
	if err != nil {
		t.Fatalf("NewMultiServer: %v", err)
	}

	relay, err := shadowsocks_2022.NewRelayServer(ctx, &shadowsocks_2022.RelayServerConfig{
		Method: "2022-blake3-aes-128-gcm",
		Key:    key,
		Network: []net.Network{
			net.Network_TCP,
		},
	})
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}

	processAll := []struct {
		name string
		fn   func(context.Context, net.Network, *deadlineErrConn) error
	}{
		{
			name: "single",
			fn: func(c context.Context, n net.Network, conn *deadlineErrConn) error {
				return single.Process(c, n, conn, nil)
			},
		},
		{
			name: "multi",
			fn: func(c context.Context, n net.Network, conn *deadlineErrConn) error {
				return multi.Process(c, n, conn, nil)
			},
		},
		{
			name: "relay",
			fn: func(c context.Context, n net.Network, conn *deadlineErrConn) error {
				return relay.Process(c, n, conn, nil)
			},
		},
	}

	otherErr := stderrors.New("deadline error")
	for _, tc := range processAll {
		t.Run(tc.name+"/splithttp_unsupported_proceeds_to_read", func(t *testing.T) {
			p1, p2 := gonet.Pipe()
			defer p1.Close()
			defer p2.Close()

			procCtx := session.ContextWithInbound(context.Background(), &session.Inbound{})
			err := tc.fn(procCtx, net.Network_TCP, &deadlineErrConn{Conn: p2, setErr: splithttp.ErrDeadlineUnsupported()})
			if err == nil || stderrors.Is(err, splithttp.ErrDeadlineUnsupported()) {
				t.Fatalf("expected handshake read failure after ignoring splithttp unsupported deadline, got %v", err)
			}
		})

		t.Run(tc.name+"/other_deadline_error_propagates", func(t *testing.T) {
			p1, p2 := gonet.Pipe()
			defer p1.Close()
			defer p2.Close()

			procCtx := session.ContextWithInbound(context.Background(), &session.Inbound{})
			err := tc.fn(procCtx, net.Network_TCP, &deadlineErrConn{Conn: p2, setErr: otherErr})
			if !stderrors.Is(err, otherErr) {
				t.Fatalf("err = %v, want %v", err, otherErr)
			}
		})
	}
}
