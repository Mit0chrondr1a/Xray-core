package outbound

import (
	"context"
	stdnet "net"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestShouldRewriteUDPToMux(t *testing.T) {
	tests := []struct {
		name string
		cmd  protocol.RequestCommand
		flow string
		cone bool
		port net.Port
		want bool
	}{
		{
			name: "vision udp dns still rewrites to mux",
			cmd:  protocol.RequestCommandUDP,
			flow: vless.XRV,
			port: net.Port(53),
			want: true,
		},
		{
			name: "vision udp 443 rewrites to mux",
			cmd:  protocol.RequestCommandUDP,
			flow: vless.XRV,
			port: net.Port(443),
			want: true,
		},
		{
			name: "cone udp non-dns rewrites to mux",
			cmd:  protocol.RequestCommandUDP,
			flow: "",
			cone: true,
			port: net.Port(1234),
			want: true,
		},
		{
			name: "cone udp dns does not rewrite",
			cmd:  protocol.RequestCommandUDP,
			flow: "",
			cone: true,
			port: net.Port(53),
			want: false,
		},
		{
			name: "cone udp doq rewrites like main",
			cmd:  protocol.RequestCommandUDP,
			flow: "",
			cone: true,
			port: net.Port(853),
			want: true,
		},
		{
			name: "tcp never rewrites",
			cmd:  protocol.RequestCommandTCP,
			flow: vless.XRV,
			port: net.Port(443),
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldRewriteUDPToMux(tc.cmd, tc.flow, tc.cone, tc.port)
			if got != tc.want {
				t.Fatalf("shouldRewriteUDPToMux() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsVisionSharedParentCommand(t *testing.T) {
	tests := []struct {
		name string
		cmd  protocol.RequestCommand
		want bool
	}{
		{name: "mux", cmd: protocol.RequestCommandMux, want: true},
		{name: "reverse", cmd: protocol.RequestCommandRvs, want: true},
		{name: "tcp", cmd: protocol.RequestCommandTCP, want: false},
		{name: "udp", cmd: protocol.RequestCommandUDP, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isVisionSharedParentCommand(tc.cmd); got != tc.want {
				t.Fatalf("isVisionSharedParentCommand()=%v, want %v", got, tc.want)
			}
		})
	}
}

type plainConnDialer struct{}

func (plainConnDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	c1, c2 := stdnet.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (plainConnDialer) DestIpAddress() net.IP { return nil }

func (plainConnDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func TestProcessVisionSingleXUDPChecksOuterTransport(t *testing.T) {
	id := uuid.New()
	server := &protocol.ServerSpec{
		Destination: net.TCPDestination(net.LocalHostIP, 443),
		User: &protocol.MemoryUser{
			Account: &vless.MemoryAccount{
				ID:   protocol.NewID(id),
				Flow: vless.XRV,
			},
		},
	}

	h := &Handler{
		server:        server,
		policyManager: policy.DefaultManager{},
	}
	ob := &session.Outbound{
		Target: net.UDPDestination(net.LocalHostIP, 5353),
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{ob})

	err := h.Process(ctx, &transport.Link{}, plainConnDialer{})
	if err == nil || !strings.Contains(err.Error(), "XTLS only supports TLS and REALITY directly for now.") {
		t.Fatalf("Process() err = %v, want outer TLS/REALITY requirement error", err)
	}
}
