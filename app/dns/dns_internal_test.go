package dns

import (
	"context"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	feature_dns "github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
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

type mockCachedNameserver struct {
	cc      *CacheController
	onQuery func(ctx context.Context, errCh chan<- error, fqdn string, opt feature_dns.IPOption)
}

func (m *mockCachedNameserver) getCacheController() *CacheController { return m.cc }
func (m *mockCachedNameserver) sendQuery(ctx context.Context, errCh chan<- error, fqdn string, opt feature_dns.IPOption) {
	m.onQuery(ctx, errCh, fqdn, opt)
}

func TestMergeAndDoFetchPartialFamilySuccess(t *testing.T) {
	opt := feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}

	if _, _, err := merge(opt, nil, nil); !errors.Is(err, errRecordNotFound) {
		t.Fatalf("merge(nil, nil) err = %v, want errRecordNotFound", err)
	}

	rec4 := &IPRecord{
		IP:     []net.IP{{1, 2, 3, 4}},
		Expire: time.Now().Add(time.Minute),
		RCode:  dnsmessage.RCodeSuccess,
	}
	ips, ttl, err := merge(opt, rec4, nil)
	if err != nil || len(ips) != 1 || ttl <= 0 {
		t.Fatalf("merge(rec4, nil) = (%v, %d, %v), want [1.2.3.4]", ips, ttl, err)
	}

	cc := NewCacheController("mock", false, false, 0)
	defer cc.Close()
	srv := &mockCachedNameserver{
		cc: cc,
		onQuery: func(ctx context.Context, errCh chan<- error, fqdn string, o feature_dns.IPOption) {
			// AAAA fails immediately while A publishes shortly after.
			errCh <- errors.New("ipv6 unreachable")
			go func() {
				time.Sleep(15 * time.Millisecond)
				cc.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()}, rec4)
			}()
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	gotIPs, _, qerr := queryIP(ctx, srv, "example.com", opt)
	if qerr != nil || len(gotIPs) != 1 || !gotIPs[0].Equal(net.IP{1, 2, 3, 4}) {
		t.Fatalf("queryIP = (%v, %v), want [1.2.3.4]", gotIPs, qerr)
	}
}
