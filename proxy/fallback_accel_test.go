package proxy

import (
	"bytes"
	"context"
	goerrors "errors"
	"io"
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

func TestCopyFallbackResponseFlushesPreludeBeforeRawHandoff(t *testing.T) {
	t.Run("hook_order", func(t *testing.T) {
		oldCopyRaw := copyRawConnIfExistFn
		oldEligible := fallbackRawHandoffEligibleFn
		t.Cleanup(func() {
			copyRawConnIfExistFn = oldCopyRaw
			fallbackRawHandoffEligibleFn = oldEligible
		})

		fallbackRawHandoffEligibleFn = func(net.Conn) bool { return true }

		var written bytes.Buffer
		copyRawConnIfExistFn = func(ctx context.Context, readerConn, writerConn net.Conn, writer buf.Writer, timer *signal.ActivityTimer, inTimer *signal.ActivityTimer) error {
			if got := written.String(); got != "RESP-HEAD" {
				t.Fatalf("buffered prelude = %q, want %q before raw handoff", got, "RESP-HEAD")
			}
			return nil
		}

		reader := &buf.BufferedReader{
			Reader: &buf.SingleReader{Reader: strings.NewReader("tail")},
			Buffer: buf.MultiBuffer{buf.FromBytes([]byte("RESP-HEAD"))},
		}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 1})
		if err := CopyFallbackResponse(ctx, testEOFConn{}, testEOFConn{}, reader, buf.NewWriter(&written), nil); err != nil {
			t.Fatalf("CopyFallbackResponse() error = %v", err)
		}
		if got := reader.BufferedBytes(); got != 0 {
			t.Fatalf("BufferedBytes = %d, want 0 after prelude flush", got)
		}
	})

	t.Run("tcp_e2e_order", func(t *testing.T) {
		backendSrc, backendConn := mustTCPPair(t)
		defer backendSrc.Close()
		defer backendConn.Close()

		clientConn, clientDst := mustTCPPair(t)
		defer clientConn.Close()
		defer clientDst.Close()

		go func() {
			_, _ = backendSrc.Write([]byte("BODY-TAIL"))
			_ = backendSrc.Close()
		}()

		reader := &buf.BufferedReader{
			Reader: buf.NewReader(backendConn),
			Buffer: buf.MultiBuffer{buf.FromBytes([]byte("PRELUDE-"))},
		}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 1})
		if err := CopyFallbackResponse(ctx, backendConn, clientConn, reader, buf.NewWriter(clientConn), nil); err != nil {
			t.Fatalf("CopyFallbackResponse() error = %v", err)
		}
		_ = clientConn.Close()

		got, err := io.ReadAll(clientDst)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		if string(got) != "PRELUDE-BODY-TAIL" {
			t.Fatalf("payload = %q, want %q", string(got), "PRELUDE-BODY-TAIL")
		}
	})
}

func TestCopyFallbackNilGuards(t *testing.T) {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 3})

	if err := CopyFallbackResponse(ctx, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("CopyFallbackResponse(nil, nil, nil, nil) expected error")
	}
	if err := CopyFallbackResponse(ctx, nil, testEOFConn{}, nil, buf.Discard, nil); err == nil {
		t.Fatal("CopyFallbackResponse with nil reader and nil backendConn expected error")
	}

	if err := CopyFallbackRequest(ctx, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("CopyFallbackRequest(nil, nil, nil, nil) expected error")
	}
	if err := CopyFallbackRequest(ctx, testEOFConn{}, nil, &buf.SingleReader{Reader: strings.NewReader("")}, nil, nil); err == nil {
		t.Fatal("CopyFallbackRequest with nil writer and nil backendConn expected error")
	}
	if err := CopyFallbackRequest(ctx, nil, testEOFConn{}, nil, buf.Discard, nil); err == nil {
		t.Fatal("CopyFallbackRequest with nil reader and nil clientConn expected error")
	}

	t.Run("request_synthesizes_nil_reader_and_writer", func(t *testing.T) {
		cliPeer, cliConn := net.Pipe()
		defer cliPeer.Close()
		defer cliConn.Close()
		beConn, bePeer := net.Pipe()
		defer beConn.Close()
		defer bePeer.Close()

		go func() {
			_, _ = cliPeer.Write([]byte("req-payload"))
			_ = cliPeer.Close()
		}()
		gotCh := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(bePeer)
			gotCh <- b
		}()

		if err := CopyFallbackRequest(ctx, cliConn, beConn, nil, nil, nil); err != nil {
			t.Fatalf("CopyFallbackRequest() error = %v", err)
		}
		_ = beConn.Close()
		if got := string(<-gotCh); got != "req-payload" {
			t.Fatalf("got = %q, want %q", got, "req-payload")
		}
	})

	t.Run("typed_nil_buffered_reader_safe", func(t *testing.T) {
		var nilBR *buf.BufferedReader
		if err := flushFallbackBufferedPrelude(nilBR, buf.Discard, nil); err != nil {
			t.Fatalf("flushFallbackBufferedPrelude(nilBR) = %v, want nil", err)
		}
	})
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

func TestCopyFallbackResponseNilTimerRawHandoff(t *testing.T) {
	backendSrc, backendConn := mustTCPPair(t)
	defer backendSrc.Close()
	defer backendConn.Close()

	clientConn, clientDst := mustTCPPair(t)
	defer clientConn.Close()
	defer clientDst.Close()

	const payload = "nil-timer-splice-payload"
	go func() {
		_, _ = backendSrc.Write([]byte(payload))
		_ = backendSrc.Close()
	}()

	before := VisionGoTLSLaneSpliceFlows()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 1})
	if err := CopyFallbackResponse(ctx, backendConn, clientConn, nil, buf.NewWriter(clientConn), nil); err != nil {
		t.Fatalf("CopyFallbackResponse() error = %v", err)
	}
	_ = clientConn.Close()

	got, err := io.ReadAll(clientDst)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if string(got) != payload {
		t.Fatalf("payload = %q, want %q", string(got), payload)
	}
	if delta := VisionGoTLSLaneSpliceFlows() - before; delta != 0 {
		t.Fatalf("plain-TCP fallback splice incremented VisionGoTLSLaneSpliceFlows by %d, want 0", delta)
	}
}

func TestCopyRawConnIfExistNilTimerUserspaceAndReadV(t *testing.T) {
	for _, tc := range []struct {
		name          string
		canSpliceCopy int
	}{
		{name: "userspace_loop", canSpliceCopy: 2},
		{name: "readv_fallback", canSpliceCopy: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srcPeer, srcConn := mustTCPPair(t)
			defer srcPeer.Close()
			defer srcConn.Close()

			dstConn, dstPeer := mustTCPPair(t)
			defer dstConn.Close()
			defer dstPeer.Close()

			const payload = "nil-timer-userspace"
			go func() {
				_, _ = srcPeer.Write([]byte(payload))
				_ = srcPeer.Close()
			}()

			var written bytes.Buffer
			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: tc.canSpliceCopy})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
			if err := CopyRawConnIfExist(ctx, srcConn, dstConn, buf.NewWriter(&written), nil, nil); err != nil {
				t.Fatalf("CopyRawConnIfExist() error = %v", err)
			}
			if got := written.String(); got != payload {
				t.Fatalf("payload = %q, want %q", got, payload)
			}
		})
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
