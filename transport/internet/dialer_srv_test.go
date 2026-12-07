package internet

import (
	"context"
	stderrors "errors"
	gonet "net"
	"strings"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

type captureLogHandler struct {
	mu       sync.Mutex
	messages []string
}

func (h *captureLogHandler) Handle(msg log.Message) {
	h.mu.Lock()
	h.messages = append(h.messages, msg.String())
	h.mu.Unlock()
}

func (h *captureLogHandler) contains(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, m := range h.messages {
		if strings.Contains(m, substr) {
			return true
		}
	}
	return false
}

type noopLogHandler struct{}

func (noopLogHandler) Handle(log.Message) {}

func TestCheckAddressPortStrategy_RespectsContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	dest := net.TCPDestination(net.DomainAddress("_http._tcp.example.com"), net.Port(443))
	sockopt := &SocketConfig{AddressPortStrategy: AddressPortStrategy_SrvPortOnly}

	_, err := checkAddressPortStrategy(ctx, dest, sockopt)
	if err == nil {
		t.Fatal("checkAddressPortStrategy() error = nil with canceled context, want error")
	}
	if !stderrors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("checkAddressPortStrategy() error = %v, want context cancellation", err)
	}
}

func TestCheckAddressPortStrategy_RejectsInvalidSRVFormat(t *testing.T) {
	for _, domain := range []string{"localhost", "example.com", "http._tcp.example.com", "_http.tcp.example.com"} {
		dest := net.TCPDestination(net.DomainAddress(domain), net.Port(443))
		sockopt := &SocketConfig{AddressPortStrategy: AddressPortStrategy_SrvPortAndAddress}
		if _, err := checkAddressPortStrategy(context.Background(), dest, sockopt); err == nil {
			t.Fatalf("checkAddressPortStrategy(%q) error = nil, want validation error", domain)
		}
	}
}

func TestDialSystem_LogsStrategyErrorAndFallsBack(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tcpAddr := ln.Addr().(*gonet.TCPAddr)
	capture := &captureLogHandler{}
	log.RegisterHandler(capture)
	t.Cleanup(func() { log.RegisterHandler(noopLogHandler{}) })

	conn, err := DialSystem(
		context.Background(),
		net.TCPDestination(net.DomainAddress("localhost"), net.Port(tcpAddr.Port)),
		&SocketConfig{AddressPortStrategy: AddressPortStrategy_SrvPortOnly},
	)
	if err != nil {
		t.Fatalf("DialSystem() error = %v, want fallback dial to succeed", err)
	}
	_ = conn.Close()

	if !capture.contains("failed to apply address port strategy") {
		t.Fatalf("expected warning log for failed address port strategy, got %v", capture.messages)
	}
}
