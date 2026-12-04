package proxy

import (
	"bytes"
	"context"
	goerrors "errors"
	"net"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestCopyFallbackRequestFlushesPreludeBeforeRawHandoff(t *testing.T) {
	oldCopyRaw := copyRawConnIfExistFn
	oldEligible := fallbackRawHandoffEligibleFn
	t.Cleanup(func() {
		copyRawConnIfExistFn = oldCopyRaw
		fallbackRawHandoffEligibleFn = oldEligible
	})

	fallbackRawHandoffEligibleFn = func(net.Conn) bool { return true }

	var written bytes.Buffer
	copyRawConnIfExistFn = func(ctx context.Context, readerConn, writerConn net.Conn, writer buf.Writer, timer *signal.ActivityTimer, inTimer *signal.ActivityTimer) error {
		if got := written.String(); got != "HEAD" {
			t.Fatalf("buffered prelude = %q, want %q before raw handoff", got, "HEAD")
		}
		inbound := session.InboundFromContext(ctx)
		if inbound == nil || inbound.CanSpliceCopy != 1 {
			t.Fatalf("inbound CanSpliceCopy = %v, want 1", inbound)
		}
		outbounds := session.OutboundsFromContext(ctx)
		if len(outbounds) != 1 || outbounds[0].CanSpliceCopy != 1 {
			t.Fatalf("outbound CanSpliceCopy = %v, want single eligible outbound", outbounds)
		}
		return nil
	}

	reader := &buf.BufferedReader{
		Reader: &buf.SingleReader{Reader: strings.NewReader("tail")},
		Buffer: buf.MultiBuffer{buf.FromBytes([]byte("HEAD"))},
	}
	writer := buf.NewWriter(&written)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{})

	if err := CopyFallbackRequest(ctx, testEOFConn{}, testEOFConn{}, reader, writer, nil); err != nil {
		t.Fatalf("CopyFallbackRequest() error = %v", err)
	}
	if got := reader.BufferedBytes(); got != 0 {
		t.Fatalf("BufferedBytes = %d, want 0 after prelude flush", got)
	}
}

func TestCopyFallbackResponseForcedUserspacePreservesPayload(t *testing.T) {
	oldCopyRaw := copyRawConnIfExistFn
	oldEligible := fallbackRawHandoffEligibleFn
	t.Cleanup(func() {
		copyRawConnIfExistFn = oldCopyRaw
		fallbackRawHandoffEligibleFn = oldEligible
	})

	copyRawConnIfExistFn = func(context.Context, net.Conn, net.Conn, buf.Writer, *signal.ActivityTimer, *signal.ActivityTimer) error {
		t.Fatal("CopyRawConnIfExist should not be called when inbound forces userspace")
		return nil
	}
	fallbackRawHandoffEligibleFn = func(net.Conn) bool { return true }

	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = server.Write([]byte("fallback-response"))
		_ = server.Close()
	}()

	var written bytes.Buffer
	writer := buf.NewWriter(&written)
	inbound := &session.Inbound{CanSpliceCopy: 3}
	ctx := session.ContextWithInbound(context.Background(), inbound)

	if err := CopyFallbackResponse(ctx, client, testEOFConn{}, buf.NewReader(client), writer, nil); err != nil {
		t.Fatalf("CopyFallbackResponse() error = %v", err)
	}
	if got := written.String(); got != "fallback-response" {
		t.Fatalf("response payload = %q, want %q", got, "fallback-response")
	}
}

func TestFallbackRawHandoffEligibleRequiresDirectTCP(t *testing.T) {
	left, right := mustTCPPair(t)
	defer left.Close()
	defer right.Close()
	if !fallbackRawHandoffEligible(left) {
		t.Fatal("direct TCP should be eligible for one-way raw copy")
	}
	if fallbackRawHandoffEligible(&xtls.Conn{}) {
		t.Fatal("TLS wrapper must remain on the control-record-aware userspace lane")
	}
}

func mustTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() failed: %v", err)
	}
	defer ln.Close()

	acceptCh := make(chan *net.TCPConn, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		tc, ok := conn.(*net.TCPConn)
		if !ok {
			_ = conn.Close()
			errCh <- goerrors.New("accepted conn is not *net.TCPConn")
			return
		}
		acceptCh <- tc
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial() failed: %v", err)
	}
	clientTCP, ok := clientConn.(*net.TCPConn)
	if !ok {
		_ = clientConn.Close()
		t.Fatal("dialed conn is not *net.TCPConn")
	}

	select {
	case aerr := <-errCh:
		_ = clientTCP.Close()
		t.Fatalf("Accept() failed: %v", aerr)
		return nil, nil
	case serverTCP := <-acceptCh:
		return clientTCP, serverTCP
	}
}
