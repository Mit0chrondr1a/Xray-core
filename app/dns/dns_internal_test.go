package dns

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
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
	onQuery func(ctx context.Context, errCh chan<- queryErr, fqdn string, opt feature_dns.IPOption)
}

func (m *mockCachedNameserver) getCacheController() *CacheController { return m.cc }
func (m *mockCachedNameserver) sendQuery(ctx context.Context, errCh chan<- queryErr, fqdn string, opt feature_dns.IPOption) {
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
		onQuery: func(ctx context.Context, errCh chan<- queryErr, fqdn string, o feature_dns.IPOption) {
			// AAAA fails immediately while A publishes shortly after.
			errCh <- queryErr{reqType: dnsmessage.TypeAAAA, err: errors.New("ipv6 unreachable")}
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

func TestCacheControllerMigrationPreservesSiblingAndCollectsDirtyFirst(t *testing.T) {
	cc := NewCacheController("mig", false, false, 0)
	defer cc.Close()

	rec4 := &IPRecord{IP: []net.IP{{1, 2, 3, 4}}, Expire: time.Now().Add(time.Minute), RCode: dnsmessage.RCodeSuccess}
	rec6 := &IPRecord{IP: []net.IP{net.ParseIP("2001:db8::1")}, Expire: time.Now().Add(time.Minute), RCode: dnsmessage.RCodeSuccess}

	cc.Lock()
	cc.dirtyips = map[string]*record{"example.com.": {AAAA: rec6}}
	cc.Unlock()

	if keys, err := cc.collectExpiredKeys(); err != nil || keys != nil {
		t.Fatalf("collectExpiredKeys during migration = (%v, %v), want (nil, nil)", keys, err)
	}

	cc.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: "example.com.", start: time.Now()}, rec4)
	got := cc.findRecords("example.com.")
	if got == nil || got.A == nil || got.AAAA == nil {
		t.Fatalf("findRecords after migration update = %+v, want both A and AAAA", got)
	}

	// Concurrent updateRecord + Close must be race-free.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 20 {
			cc.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: "race.com.", start: time.Now()}, rec4)
		}
	}()
	go func() {
		defer wg.Done()
		_ = cc.Close()
	}()
	wg.Wait()
}

func TestDoFetchIgnoresSpuriousSiblingPublishAfterFamilyError(t *testing.T) {
	opt := feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	rec4 := &IPRecord{IP: []net.IP{{9, 9, 9, 9}}, Expire: time.Now().Add(time.Minute), RCode: dnsmessage.RCodeSuccess}
	rec6 := &IPRecord{IP: []net.IP{net.ParseIP("2001:db8::9")}, Expire: time.Now().Add(time.Minute), RCode: dnsmessage.RCodeSuccess}

	cc := NewCacheController("dual", false, false, 0)
	defer cc.Close()
	srv := &mockCachedNameserver{
		cc: cc,
		onQuery: func(ctx context.Context, errCh chan<- queryErr, fqdn string, o feature_dns.IPOption) {
			errCh <- queryErr{reqType: dnsmessage.TypeAAAA, err: errors.New("ipv6 failed")}
			go func() {
				// Give doFetch a moment to close sub6, then publish stale AAAA before A arrives.
				time.Sleep(10 * time.Millisecond)
				cc.pub.Publish(fqdn+"6", rec6)
				time.Sleep(15 * time.Millisecond)
				cc.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()}, rec4)
			}()
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	gotIPs, _, err := queryIP(ctx, srv, "dual.example", opt)
	if err != nil || len(gotIPs) != 1 || !gotIPs[0].Equal(net.IP{9, 9, 9, 9}) {
		t.Fatalf("queryIP = (%v, %v), want [9.9.9.9]", gotIPs, err)
	}
}

func TestQUICNameServerCloseCancelsDialAndRejectsPostClose(t *testing.T) {
	u, err := url.Parse("quic://127.0.0.1:853")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewQUICNameServer(u, false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	var calls atomic.Int32
	s.openConn = func(ctx context.Context) (*quic.Conn, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := s.getConnection(context.Background())
		errCh <- err
	}()

	<-entered

	// Second caller with short context must not be starved by caller 1's dial.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer shortCancel()
	if _, err := s.getConnection(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second getConnection err = %v, want context.DeadlineExceeded", err)
	}

	// Close must return promptly and cancel the in-flight dial.
	closedCh := make(chan struct{})
	go func() {
		_ = s.Close()
		close(closedCh)
	}()
	select {
	case <-closedCh:
	case <-time.After(time.Second):
		t.Fatal("QUICNameServer.Close blocked on in-flight dial")
	}

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected in-flight getConnection to fail on Close")
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight getConnection did not exit after Close")
	}

	// Post-Close getConnection must fail without calling openConn again.
	before := calls.Load()
	if _, err := s.getConnection(context.Background()); err == nil {
		t.Fatal("expected post-Close getConnection error")
	}
	if calls.Load() != before {
		t.Fatalf("openConn called after Close: before=%d after=%d", before, calls.Load())
	}
}

func TestQUICNameServerLeaderDeadlineAndCancelDoNotPoisonFollower(t *testing.T) {
	u, err := url.Parse("quic://127.0.0.1:853")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewQUICNameServer(u, false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	entered := make(chan struct{})
	release := make(chan struct{})
	var dialCanceled atomic.Bool
	var calls atomic.Int32
	dialErr := errors.New("dial sentinel")
	s.openConn = func(ctx context.Context) (*quic.Conn, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		select {
		case <-release:
			return nil, dialErr
		case <-ctx.Done():
			dialCanceled.Store(true)
			return nil, ctx.Err()
		}
	}

	// Leader has a short deadline; it must exit promptly without cancelling the shared dial.
	leaderCtx, leaderCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer leaderCancel()
	leaderErrCh := make(chan error, 1)
	go func() {
		_, err := s.getConnection(leaderCtx)
		leaderErrCh <- err
	}()
	<-entered

	followerCtx, followerCancel := context.WithTimeout(context.Background(), time.Second)
	defer followerCancel()
	followerErrCh := make(chan error, 1)
	go func() {
		_, err := s.getConnection(followerCtx)
		followerErrCh <- err
	}()

	if err := <-leaderErrCh; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("leader err = %v, want context.DeadlineExceeded", err)
	}
	if dialCanceled.Load() {
		t.Fatal("leader deadline prematurely cancelled shared dial")
	}
	close(release)
	if err := <-followerErrCh; !errors.Is(err, dialErr) {
		t.Fatalf("follower err = %v, want %v", err, dialErr)
	}
	// Singleflight retries once on dial error while dialCtx is still live (2 calls total, not 2 separate flights).
	if calls.Load() != 2 {
		t.Fatalf("openConn calls = %d, want 2 (singleflight with one retry)", calls.Load())
	}

	// Explicit leader cancellation must also unblock immediately without cancelling dialCtx.
	entered2 := make(chan struct{})
	release2 := make(chan struct{})
	dialCanceled.Store(false)
	s.openConn = func(ctx context.Context) (*quic.Conn, error) {
		close(entered2)
		select {
		case <-release2:
			return nil, dialErr
		case <-ctx.Done():
			dialCanceled.Store(true)
			return nil, ctx.Err()
		}
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() {
		_, err := s.getConnection(ctx2)
		errCh2 <- err
	}()
	<-entered2
	cancel2()
	select {
	case err := <-errCh2:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("explicitly cancelled leader err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("explicitly cancelled leader did not return promptly")
	}
	if dialCanceled.Load() {
		t.Fatal("explicit leader cancel cancelled shared dialCtx")
	}
	close(release2)
}
