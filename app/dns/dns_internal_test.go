package dns

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	feature_dns "github.com/xtls/xray-core/features/dns"
)

// fakeServer stands in for any name server that is not the system resolver.
type fakeServer struct {
	closed atomic.Bool
}

func (*fakeServer) Name() string         { return "fake" }
func (*fakeServer) IsDisableCache() bool { return false }
func (*fakeServer) QueryIP(context.Context, string, feature_dns.IPOption) ([]net.IP, uint32, error) {
	return nil, 0, nil
}
func (s *fakeServer) Close() error {
	s.closed.Store(true)
	return nil
}

// Callers that are about to redirect the system resolver rely on this to tell
// whether any resolution path could still reach the system resolver, so the
// mixed shape has to be reported as reachable: a domain-specific rule can
// select the system resolver even when an independent upstream also exists.
func TestMayUseSystemResolver(t *testing.T) {
	tests := []struct {
		name    string
		clients []*Client
		want    bool
	}{
		{
			name: "no clients at all",
			want: true,
		},
		{
			name:    "only the system resolver",
			clients: []*Client{{server: NewLocalNameServer()}},
			want:    true,
		},
		{
			name:    "the system resolver alongside an independent name server",
			clients: []*Client{{server: &fakeServer{}}, {server: NewLocalNameServer()}},
			want:    true,
		},
		{
			name:    "only independent name servers",
			clients: []*Client{{server: &fakeServer{}}},
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &DNS{clients: tt.clients}
			if got := server.MayUseSystemResolver(); got != tt.want {
				t.Errorf("MayUseSystemResolver() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDNSCloseClosesClosableServers(t *testing.T) {
	closableSrv := &fakeServer{}
	udpURL, _ := url.Parse("udp://127.0.0.1:5353")
	udpSrv, err := NewUDPNameServer(udpURL, nil, true, false, false, 0, nil)
	if err != nil {
		t.Fatalf("NewUDPNameServer: %v", err)
	}
	dohURL, _ := url.Parse("https://127.0.0.1/dns-query")
	dohSrv := NewDoHNameServer(dohURL, nil, false, false, false, 0, nil)
	quicURL, _ := url.Parse("quic://127.0.0.1:853")
	quicSrv, err := NewQUICNameServer(quicURL, false, false, 0, nil)
	if err != nil {
		t.Fatalf("NewQUICNameServer: %v", err)
	}
	tcpURL, _ := url.Parse("tcp://127.0.0.1:5353")
	tcpSrv, err := NewTCPLocalNameServer(tcpURL, false, false, 0, nil)
	if err != nil {
		t.Fatalf("NewTCPLocalNameServer: %v", err)
	}

	// Start periodic tasks so Close() proves it shuts them down cleanly.
	common.Must(udpSrv.requestsCleanup.Start())
	common.Must(udpSrv.cacheController.cacheCleanup.Start())
	common.Must(dohSrv.cacheController.cacheCleanup.Start())
	common.Must(quicSrv.cacheController.cacheCleanup.Start())
	common.Must(tcpSrv.cacheController.cacheCleanup.Start())

	d := &DNS{
		clients: []*Client{
			{server: closableSrv},
			{server: udpSrv},
			{server: dohSrv},
			{server: quicSrv},
			{server: tcpSrv},
			{server: NewLocalNameServer()},
		},
	}

	if err := d.Close(); err != nil {
		t.Fatalf("DNS.Close() error = %v", err)
	}
	if !closableSrv.closed.Load() {
		t.Fatal("expected closable fakeServer.Close() to be called")
	}

	time.Sleep(10 * time.Millisecond)
	if err := udpSrv.Close(); err != nil {
		t.Fatalf("second udpSrv.Close() error = %v", err)
	}
}
