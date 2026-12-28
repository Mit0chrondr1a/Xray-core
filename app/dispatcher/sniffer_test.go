package dispatcher

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
)

type mockFakeDNSEngine struct {
	domain string
}

func (m *mockFakeDNSEngine) Type() interface{}                                    { return (*dns.FakeDNSEngine)(nil) }
func (m *mockFakeDNSEngine) Start() error                                         { return nil }
func (m *mockFakeDNSEngine) Close() error                                         { return nil }
func (m *mockFakeDNSEngine) GetFakeIPForDomain(string) []net.Address              { return nil }
func (m *mockFakeDNSEngine) GetDomainFromFakeDNS(net.Address) string              { return m.domain }
func (m *mockFakeDNSEngine) IsIPInIPPool(net.Address) bool                        { return true }
func (m *mockFakeDNSEngine) GetFakeIPForDomain3(string, bool, bool) []net.Address { return nil }

func TestFakeDNSSnifferDoesNotOverrideContentSniffProtocol(t *testing.T) {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.ParseAddress("198.18.0.5"), 80)},
	})
	ctx = session.ContextWithContent(ctx, &session.Content{})

	s := newSniffer(ctx, &mockFakeDNSEngine{domain: "example.com"})
	metaRes, err := s.SniffMetadata(ctx)
	if err != nil {
		t.Fatalf("SniffMetadata error = %v", err)
	}
	if metaRes.Protocol() != "fakedns" || metaRes.Domain() != "example.com" {
		t.Fatalf("metaRes = (%q, %q), want (fakedns, example.com)", metaRes.Protocol(), metaRes.Domain())
	}

	httpPayload := []byte("GET / HTTP/1.1\r\nHost: inner.example.com\r\n\r\n")
	contentRes, err := s.Sniff(ctx, httpPayload, net.Network_TCP)
	if err != nil {
		t.Fatalf("Sniff error = %v", err)
	}
	comp := CompositeResult(metaRes, contentRes)
	if comp.Protocol() != "http1" {
		t.Fatalf("CompositeResult.Protocol() = %q, want %q", comp.Protocol(), "http1")
	}
	if comp.Domain() != "example.com" {
		t.Fatalf("CompositeResult.Domain() = %q, want %q", comp.Domain(), "example.com")
	}
}

func TestFakeDNSThenOthersMatchesWhenFakeDNSMisses(t *testing.T) {
	inPoolCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.ParseAddress("198.18.0.5"), 80)},
	})
	inPoolCtx = session.ContextWithContent(inPoolCtx, &session.Content{})

	s := newSniffer(inPoolCtx, &mockFakeDNSEngine{domain: ""})
	httpPayload := []byte("GET / HTTP/1.1\r\nHost: inner.example.com\r\n\r\n")
	res, err := s.Sniff(inPoolCtx, httpPayload, net.Network_TCP)
	if err != nil {
		t.Fatalf("Sniff error = %v", err)
	}
	if res.Protocol() != "fakedns+others" {
		t.Fatalf("Protocol() = %q, want %q", res.Protocol(), "fakedns+others")
	}
	if res.Domain() != "inner.example.com" {
		t.Fatalf("Domain() = %q, want %q", res.Domain(), "inner.example.com")
	}
	subset, ok := res.(SnifferIsProtoSubsetOf)
	if !ok || !subset.IsProtoSubsetOf("http1") {
		t.Fatalf("expected fakedns+others result to be subset of http1")
	}

	outPoolCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.ParseAddress("1.1.1.1"), 80)},
	})
	outPoolCtx = session.ContextWithContent(outPoolCtx, &session.Content{})
	sOut := newSniffer(outPoolCtx, &mockFakeDNSEngineNotInPool{})
	resOut, err := sOut.Sniff(outPoolCtx, httpPayload, net.Network_TCP)
	if err != nil {
		t.Fatalf("Sniff out-of-pool error = %v", err)
	}
	if resOut.Protocol() != "http1" {
		t.Fatalf("out-of-pool Protocol() = %q, want %q", resOut.Protocol(), "http1")
	}
}

type mockFakeDNSEngineNotInPool struct{}

func (m *mockFakeDNSEngineNotInPool) Type() interface{}                                    { return (*dns.FakeDNSEngine)(nil) }
func (m *mockFakeDNSEngineNotInPool) Start() error                                         { return nil }
func (m *mockFakeDNSEngineNotInPool) Close() error                                         { return nil }
func (m *mockFakeDNSEngineNotInPool) GetFakeIPForDomain(string) []net.Address              { return nil }
func (m *mockFakeDNSEngineNotInPool) GetDomainFromFakeDNS(net.Address) string              { return "" }
func (m *mockFakeDNSEngineNotInPool) IsIPInIPPool(net.Address) bool                        { return false }
func (m *mockFakeDNSEngineNotInPool) GetFakeIPForDomain3(string, bool, bool) []net.Address { return nil }

