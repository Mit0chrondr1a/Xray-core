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
