package inbound

import (
	"context"
	"errors"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestShouldPromoteRealityNonVision(t *testing.T) {
	cases := []struct {
		name string
		cmd  protocol.RequestCommand
		want bool
	}{
		{name: "tcp", cmd: protocol.RequestCommandTCP, want: true},
		{name: "udp", cmd: protocol.RequestCommandUDP, want: false},
		{name: "mux", cmd: protocol.RequestCommandMux, want: false},
		{name: "rvs", cmd: protocol.RequestCommandRvs, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldPromoteRealityNonVision(tc.cmd); got != tc.want {
				t.Fatalf("shouldPromoteRealityNonVision(%v) = %v, want %v", tc.cmd, got, tc.want)
			}
		})
	}
}

func TestPromoteHelpers_NilAndClosedSafety(t *testing.T) {
	var nilReality *reality.Conn
	var nilTLS *tls.Conn

	if err := promoteFallbackKTLS(context.Background(), nil); err != nil {
		t.Fatalf("promoteFallbackKTLS(nil) = %v", err)
	}
	if err := promoteFallbackKTLS(context.Background(), nilReality); err != nil {
		t.Fatalf("promoteFallbackKTLS(nilReality) = %v", err)
	}
	if err := promoteFallbackKTLS(context.Background(), nilTLS); err != nil {
		t.Fatalf("promoteFallbackKTLS(nilTLS) = %v", err)
	}

	for _, cmd := range []protocol.RequestCommand{
		protocol.RequestCommandTCP,
		protocol.RequestCommandUDP,
		protocol.RequestCommandMux,
		protocol.RequestCommandRvs,
	} {
		if err := promoteNonVisionKTLS(nilReality, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(nilReality, %v) = %v", cmd, err)
		}
		if err := promoteNonVisionKTLS(nilTLS, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(nilTLS, %v) = %v", cmd, err)
		}
	}

	// Closed *reality.Conn must propagate ErrClosed on TCP & fallback, while
	// excluded commands (UDP/Mux/Rvs) only call DisableRecordCap() and return nil.
	closedRC := &reality.Conn{}
	_ = closedRC.Close()
	if err := promoteFallbackKTLS(context.Background(), closedRC); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("promoteFallbackKTLS(closedRC) = %v, want ErrClosed", err)
	}
	if err := promoteNonVisionKTLS(closedRC, protocol.RequestCommandTCP); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("promoteNonVisionKTLS(closedRC, TCP) = %v, want ErrClosed", err)
	}
	for _, cmd := range []protocol.RequestCommand{
		protocol.RequestCommandUDP,
		protocol.RequestCommandMux,
		protocol.RequestCommandRvs,
	} {
		if err := promoteNonVisionKTLS(closedRC, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(closedRC, %v) = %v, want nil (excluded)", cmd, err)
		}
	}
}
