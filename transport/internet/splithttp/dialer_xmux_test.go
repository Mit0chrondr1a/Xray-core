package splithttp

import (
	"context"
	stderrors "errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

type dialerOpenStreamStub struct {
	openStreamCalls int
}

func (s *dialerOpenStreamStub) IsClosed() bool {
	return false
}

func (s *dialerOpenStreamStub) OpenStream(context.Context, string, string, io.Reader, bool) (io.ReadCloser, xnet.Addr, xnet.Addr, error) {
	s.openStreamCalls++
	return io.NopCloser(strings.NewReader("")), nil, nil, nil
}

func (s *dialerOpenStreamStub) PostPacket(context.Context, string, string, string, buf.MultiBuffer) error {
	return nil
}

type dialerXmuxConnStub struct{}

func (dialerXmuxConnStub) IsClosed() bool {
	return false
}

func TestDialPacketUpValidationErrorReleasesXmuxUsage(t *testing.T) {
	origGetHTTPClientFn := getHTTPClientFn
	defer func() {
		getHTTPClientFn = origGetHTTPClientFn
	}()

	stubClient := &dialerOpenStreamStub{}
	xmuxClient := &XmuxClient{XmuxConn: dialerXmuxConnStub{}}

	getHTTPClientFn = func(context.Context, xnet.Destination, *internet.MemoryStreamConfig) (DialerClient, *XmuxClient) {
		xmuxClient.AddRunning()
		return stubClient, xmuxClient
	}

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{
			Mode: "packet-up",
			ScMaxEachPostBytes: &RangeConfig{
				From: 0, // upstream only rejects non-positive lower bounds
				To:   buf.Size,
			},
		},
	}
	dest := xnet.TCPDestination(xnet.DomainAddress("example.com"), xnet.Port(443))

	_, err := Dial(context.Background(), dest, streamSettings)
	if err == nil {
		t.Fatal("Dial() error = nil, want packet-up validation error")
	}
	if !strings.Contains(err.Error(), "scMaxEachPostBytes") {
		t.Fatalf("Dial() error = %q, want scMaxEachPostBytes validation failure", err.Error())
	}
	if got := xmuxClient.Running.Load(); got != 0 {
		t.Fatalf("xmux Running = %d, want 0 after Dial() validation failure", got)
	}
	if stubClient.openStreamCalls != 1 {
		t.Fatalf("OpenStream calls = %d, want 1", stubClient.openStreamCalls)
	}
}

type dialerPacketCaptureStub struct {
	mu      sync.Mutex
	chunks  []string
	ctxs    []context.Context
	postCh  chan struct{}
	postErr error
}

func (s *dialerPacketCaptureStub) IsClosed() bool {
	return false
}

func (s *dialerPacketCaptureStub) OpenStream(context.Context, string, string, io.Reader, bool) (io.ReadCloser, xnet.Addr, xnet.Addr, error) {
	return io.NopCloser(strings.NewReader("")), nil, nil, nil
}

func (s *dialerPacketCaptureStub) PostPacket(ctx context.Context, _ string, _ string, _ string, payload buf.MultiBuffer) error {
	defer buf.ReleaseMulti(payload)
	var b strings.Builder
	for _, mb := range payload {
		b.Write(mb.Bytes())
	}
	s.mu.Lock()
	s.chunks = append(s.chunks, b.String())
	s.ctxs = append(s.ctxs, ctx)
	s.mu.Unlock()
	if s.postCh != nil {
		select {
		case s.postCh <- struct{}{}:
		default:
		}
	}
	return s.postErr
}

func TestDialPacketUpSurvivesDialContextCancel(t *testing.T) {
	origGetHTTPClientFn := getHTTPClientFn
	defer func() {
		getHTTPClientFn = origGetHTTPClientFn
	}()

	stub := &dialerPacketCaptureStub{postCh: make(chan struct{}, 4)}
	xmuxClient := &XmuxClient{XmuxConn: dialerXmuxConnStub{}}
	getHTTPClientFn = func(context.Context, xnet.Destination, *internet.MemoryStreamConfig) (DialerClient, *XmuxClient) {
		xmuxClient.AddRunning()
		return stub, xmuxClient
	}

	dialCtx, dialCancel := context.WithCancel(context.Background())
	streamSettings := &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{
			Mode: "packet-up",
			ScMaxEachPostBytes: &RangeConfig{
				From: buf.Size,
				To:   buf.Size,
			},
		},
	}
	dest := xnet.TCPDestination(xnet.DomainAddress("example.com"), xnet.Port(443))

	conn, err := Dial(dialCtx, dest, streamSettings)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	// Cancelling the dial timeout/context after Dial returns must not kill packet-up uploads.
	dialCancel()

	if _, err := conn.Write([]byte("hello-packet-up")); err != nil {
		t.Fatalf("conn.Write() after dialCancel failed: %v", err)
	}

	select {
	case <-stub.postCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PostPacket after dial context cancellation")
	}

	stub.mu.Lock()
	gotChunks := append([]string(nil), stub.chunks...)
	var postCtx context.Context
	if len(stub.ctxs) > 0 {
		postCtx = stub.ctxs[0]
	}
	stub.mu.Unlock()

	if len(gotChunks) != 1 || gotChunks[0] != "hello-packet-up" {
		t.Fatalf("captured chunks = %v, want [hello-packet-up]", gotChunks)
	}
	if postCtx == nil || postCtx.Err() != nil {
		t.Fatalf("PostPacket context err = %v, want nil", postCtx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close() error = %v", err)
	}
	select {
	case <-postCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("conn.Close() did not cancel upload context")
	}
}

func TestDialPacketUpPumpFailureInterruptsBlockedWriter(t *testing.T) {
	origGetHTTPClientFn := getHTTPClientFn
	defer func() {
		getHTTPClientFn = origGetHTTPClientFn
	}()

	stub := &dialerPacketCaptureStub{
		postCh:  make(chan struct{}, 4),
		postErr: stderrors.New("upload failed"),
	}
	xmuxClient := &XmuxClient{XmuxConn: dialerXmuxConnStub{}}
	getHTTPClientFn = func(context.Context, xnet.Destination, *internet.MemoryStreamConfig) (DialerClient, *XmuxClient) {
		xmuxClient.AddRunning()
		return stub, xmuxClient
	}

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{
			Mode: "packet-up",
			ScMaxEachPostBytes: &RangeConfig{
				From: buf.Size,
				To:   buf.Size,
			},
		},
	}
	dest := xnet.TCPDestination(xnet.DomainAddress("example.com"), xnet.Port(443))

	conn, err := Dial(context.Background(), dest, streamSettings)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("trigger-failure")); err != nil {
		t.Fatalf("initial Write() error = %v", err)
	}
	select {
	case <-stub.postCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for failing PostPacket")
	}

	// Subsequent writes must fail promptly rather than blocking once the upload pump exits.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := conn.Write([]byte("after-failure")); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Write() did not fail after upload pump exited")
}

func TestGlobalDialerEntryCleanedUpOnInstanceClose(t *testing.T) {
	inst, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), core.XrayKey(1), inst)
	dest := xnet.TCPDestination(xnet.LocalHostIP, 12350)
	settings := &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: &Config{},
	}

	client, xmuxClient := getHTTPClient(ctx, dest, settings)
	xmuxClient.DoneRunning()

	if err := inst.Close(); err != nil {
		t.Fatalf("inst.Close err = %v", err)
	}

	key := dialerConf{dest, settings}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		globalDialerAccess.Lock()
		_, exists := globalDialerMap[key]
		globalDialerAccess.Unlock()
		if !exists && client.IsClosed() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("splithttp dialer entry was not cleaned up on Instance.Close (closed=%v)", client.IsClosed())
}

func TestPacketUpUsesSingleXmuxConcurrencySlotPerConn(t *testing.T) {
	orig := getHTTPClientFn
	t.Cleanup(func() { getHTTPClientFn = orig })

	stub := &dialerPacketCaptureStub{postCh: make(chan struct{}, 4)}
	xmuxMgr := NewXmuxManager(&XmuxConfig{
		MaxConcurrency: &RangeConfig{From: 2, To: 2},
	}, func() XmuxConn {
		return stub
	})
	getHTTPClientFn = func(ctx context.Context, _ xnet.Destination, _ *internet.MemoryStreamConfig) (DialerClient, *XmuxClient) {
		c := xmuxMgr.AcquireXmuxClient(ctx)
		return c.XmuxConn.(DialerClient), c
	}

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{
			Mode: "packet-up",
			ScMaxEachPostBytes: &RangeConfig{
				From: buf.Size,
				To:   buf.Size,
			},
		},
	}
	dest := xnet.TCPDestination(xnet.DomainAddress("example.com"), xnet.Port(443))

	conn1, err := Dial(context.Background(), dest, streamSettings)
	if err != nil {
		t.Fatalf("Dial 1 err = %v", err)
	}
	conn2, err := Dial(context.Background(), dest, streamSettings)
	if err != nil {
		_ = conn1.Close()
		t.Fatalf("Dial 2 err = %v", err)
	}

	if len(xmuxMgr.xmuxClients) != 1 {
		_ = conn1.Close()
		_ = conn2.Close()
		t.Fatalf("expected 2 idle packet-up conns to share 1 XmuxClient, got %d", len(xmuxMgr.xmuxClients))
	}
	if got := xmuxMgr.xmuxClients[0].Running.Load(); got != 2 {
		_ = conn1.Close()
		_ = conn2.Close()
		t.Fatalf("XmuxClient.Running = %d, want 2", got)
	}

	_ = conn1.Close()
	_ = conn2.Close()
	deadline := time.Now().Add(time.Second)
	for xmuxMgr.xmuxClients[0].Running.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := xmuxMgr.xmuxClients[0].Running.Load(); got != 0 {
		t.Fatalf("XmuxClient.Running after Close = %d, want 0", got)
	}
}
