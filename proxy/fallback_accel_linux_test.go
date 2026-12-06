//go:build linux

package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	goerrors "errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/sys/unix"
)

type atomicCounter struct {
	v atomic.Int64
}

func (c *atomicCounter) Value() int64      { return c.v.Load() }
func (c *atomicCounter) Set(n int64) int64 { return c.v.Swap(n) }
func (c *atomicCounter) Add(n int64) int64 { return c.v.Add(n) }

func mustUnixStreamPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "fb.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *net.UnixConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.AcceptUnix()
		if aerr != nil {
			errCh <- aerr
			return
		}
		srvCh <- c
	}()

	cli, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	select {
	case aerr := <-errCh:
		_ = cli.Close()
		t.Fatalf("AcceptUnix: %v", aerr)
		return nil, nil
	case srv := <-srvCh:
		deadline := time.Now().Add(5 * time.Second)
		_ = cli.SetDeadline(deadline)
		_ = srv.SetDeadline(deadline)
		t.Cleanup(func() {
			_ = cli.Close()
			_ = srv.Close()
		})
		return cli, srv
	case <-time.After(5 * time.Second):
		_ = cli.Close()
		t.Fatal("AcceptUnix timed out")
		return nil, nil
	}
}

type fakeKTLSTXLocker struct {
	net.Conn
	tcpConn    *net.TCPConn
	txMu       sync.Mutex
	lockCalls  atomic.Int64
	maxChunk   atomic.Int64
	totalBytes atomic.Int64
	beforeLock func(call int64)
	chunks     []int64
}

func (f *fakeKTLSTXLocker) TCPConn() *net.TCPConn {
	return f.tcpConn
}

func (f *fakeKTLSTXLocker) WithTXLock(fn func(tcpConn *net.TCPConn) (int64, error)) (int64, error) {
	f.txMu.Lock()
	defer f.txMu.Unlock()
	call := f.lockCalls.Add(1)
	if f.beforeLock != nil {
		f.beforeLock(call)
	}
	if fn == nil {
		return 0, nil
	}
	n, err := fn(f.tcpConn)
	if n > 0 {
		f.chunks = append(f.chunks, n)
		f.totalBytes.Add(n)
		for {
			cur := f.maxChunk.Load()
			if n <= cur || f.maxChunk.CompareAndSwap(cur, n) {
				break
			}
		}
	}
	return n, err
}

func TestExtractKTLSTXState_EligibilityAndFailClosed(t *testing.T) {
	left, _ := mustTCPPair(t)
	defer left.Close()

	if l, _ := extractKTLSTXState(nil); l != nil {
		t.Fatal("expected nil for nil clientConn")
	}
	if l, _ := extractKTLSTXState(left); l != nil {
		t.Fatal("expected nil for raw *net.TCPConn")
	}
	if l, _ := extractKTLSTXState(&tls.Conn{}); l != nil {
		t.Fatal("expected nil for unpromoted *tls.Conn")
	}
	if l, _ := extractKTLSTXState(&reality.Conn{}); l != nil {
		t.Fatal("expected nil for unpromoted *reality.Conn")
	}

	// White-box test helpers: inject private tcpConn/ktls fields without widening
	// production APIs so extractKTLSTXState's fail-closed gates can be exercised
	// deterministically on hosts where kernel tls.ko is not loaded.
	setStateTCP := func(st *tls.KTLSState, tc *net.TCPConn) {
		t.Helper()
		f, ok := reflect.TypeOf(st).Elem().FieldByName("tcpConn")
		if !ok {
			t.Fatal("tls.KTLSState missing tcpConn field")
		}
		*(**net.TCPConn)(unsafe.Add(unsafe.Pointer(st), f.Offset)) = tc
		if st.TCPConn() != tc {
			t.Fatalf("st.TCPConn() = %p, want %p", st.TCPConn(), tc)
		}
	}

	setConnKTLS := func(conn any, st *tls.KTLSState) {
		t.Helper()
		f, ok := reflect.TypeOf(conn).Elem().FieldByName("ktls")
		if !ok || f.Type != reflect.TypeOf(atomic.Pointer[tls.KTLSState]{}) {
			t.Fatalf("unexpected ktls field layout on %T: ok=%v type=%v", conn, ok, f.Type)
		}
		ptr := (*atomic.Pointer[tls.KTLSState])(unsafe.Add(unsafe.Pointer(reflect.ValueOf(conn).Pointer()), f.Offset))
		ptr.Store(st)
	}

	// Partial TX-only (RxReady == false) must fail closed.
	partialSt := &tls.KTLSState{Enabled: true, TxReady: true, RxReady: false}
	setStateTCP(partialSt, left)
	rcPartial := &reality.Conn{}
	setConnKTLS(rcPartial, partialSt)
	if l, _ := extractKTLSTXState(rcPartial); l != nil {
		t.Fatal("expected nil for TX-only KTLSState")
	}

	// Full kTLS with nil tcpConn must fail closed.
	noTCPSt := &tls.KTLSState{Enabled: true, TxReady: true, RxReady: true}
	rcNoTCP := &reality.Conn{}
	setConnKTLS(rcNoTCP, noTCPSt)
	if l, _ := extractKTLSTXState(rcNoTCP); l != nil {
		t.Fatal("expected nil when KTLSState.TCPConn() is nil")
	}

	// Full kTLS *reality.Conn wrapped in *stat.CounterConnection succeeds and preserves WriteCounter.
	fullSt := &tls.KTLSState{Enabled: true, TxReady: true, RxReady: true}
	setStateTCP(fullSt, left)
	rcFull := &reality.Conn{}
	setConnKTLS(rcFull, fullSt)
	wc := &atomicCounter{}
	wrappedRC := &stat.CounterConnection{Connection: rcFull, WriteCounter: wc}
	gotLocker, gotWC := extractKTLSTXState(wrappedRC)
	if gotLocker != fullSt || gotWC != wc {
		t.Fatalf("got (%v, %v), want (%v, %v)", gotLocker, gotWC, fullSt, wc)
	}

	// Full kTLS *tls.Conn also succeeds.
	tcFull := &tls.Conn{}
	setConnKTLS(tcFull, fullSt)
	if gotLocker, _ := extractKTLSTXState(tcFull); gotLocker != fullSt {
		t.Fatalf("expected *tls.Conn KTLSState, got %v", gotLocker)
	}

	// *encryption.CommonConn wrapping promoted *reality.Conn must NOT be unwrapped.
	encConn := &encryption.CommonConn{Conn: rcFull}
	if gotLocker, _ := extractKTLSTXState(encConn); gotLocker != nil {
		t.Fatalf("expected nil for *encryption.CommonConn, got %v", gotLocker)
	}
}

func TestCopyFallbackResponse_KTLSSplice_UDS_IdleDoesNotBlockTXLock(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	uCli, uSrv := mustUnixStreamPair(t)
	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()

	fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
	extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
		return fake, nil
	}

	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
	before := FallbackKTLSSpliceFlows()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- CopyFallbackResponse(ctx, uSrv, fake, nil, buf.NewWriter(fake), nil)
	}()

	// Send a small 9-byte frame (simulating H2 SETTINGS) and keep UDS idle open.
	firstFrame := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, err := uCli.Write(firstFrame); err != nil {
		t.Fatalf("uCli.Write #1: %v", err)
	}

	got1 := make([]byte, len(firstFrame))
	if _, err := io.ReadFull(cliPeer, got1); err != nil {
		t.Fatalf("cliPeer ReadFull #1: %v", err)
	}
	if !bytes.Equal(got1, firstFrame) {
		t.Fatalf("firstFrame mismatch: got %x, want %x", got1, firstFrame)
	}

	// Wait briefly so CopyFallbackResponse parks back on waitBackendReadable; txMu MUST be unlocked.
	time.Sleep(25 * time.Millisecond)
	acquired := make(chan struct{})
	go func() {
		fake.txMu.Lock()
		close(acquired)
		fake.txMu.Unlock()
	}()
	select {
	case <-acquired:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("txMu stayed locked while UDS backend was idle (KeyUpdate response would deadlock)")
	}

	secondFrame := bytes.Repeat([]byte("D"), 4096)
	if _, err := uCli.Write(secondFrame); err != nil {
		t.Fatalf("uCli.Write #2: %v", err)
	}
	_ = uCli.CloseWrite()

	got2 := make([]byte, len(secondFrame))
	if _, err := io.ReadFull(cliPeer, got2); err != nil {
		t.Fatalf("cliPeer ReadFull #2: %v", err)
	}
	if !bytes.Equal(got2, secondFrame) {
		t.Fatal("secondFrame mismatch")
	}

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("CopyFallbackResponse error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CopyFallbackResponse did not finish after UDS CloseWrite")
	}

	if delta := FallbackKTLSSpliceFlows() - before; delta != 1 {
		t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 1", delta)
	}
}

func TestCopyFallbackResponse_KTLSSplice_UDS_BoundedChunksAndCounters(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	uCli, uSrv := mustUnixStreamPair(t)
	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()

	fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
	wc := &atomicCounter{}
	rc := &atomicCounter{}
	sc := &atomicCounter{}

	extractKTLSTXStateFn = func(c net.Conn) (ktlsTXLocker, stats.Counter) {
		if scConn, ok := c.(*stat.CounterConnection); ok && scConn != nil {
			return fake, scConn.WriteCounter
		}
		return fake, nil
	}

	wrappedBackend := &stat.CounterConnection{
		Connection:  &internet.UnixConnWrapper{UnixConn: uSrv},
		ReadCounter: rc,
	}
	wrappedClient := &stat.CounterConnection{
		Connection:   fake,
		WriteCounter: wc,
	}
	statWriter := &dispatcher.SizeStatWriter{
		Writer:  buf.NewWriter(wrappedClient),
		Counter: sc,
	}

	timerCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := signal.CancelAfterInactivity(timerCtx, cancel, 5*time.Second)
	defer timer.SetTimeout(0)

	totalSize := int(4*fallbackSpliceChunkMax + 137)
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}

	before := FallbackKTLSSpliceFlows()
	ctx := session.ContextWithInbound(timerCtx, &session.Inbound{CanSpliceCopy: 2})

	writeErrCh := make(chan error, 1)
	go func() {
		_, err := uCli.Write(payload)
		_ = uCli.CloseWrite()
		writeErrCh <- err
	}()

	got := make([]byte, totalSize)
	readErrCh := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(cliPeer, got)
		readErrCh <- err
	}()

	if err := CopyFallbackResponse(ctx, wrappedBackend, wrappedClient, nil, statWriter, timer); err != nil {
		t.Fatalf("CopyFallbackResponse error = %v", err)
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("uCli write error = %v", err)
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("cliPeer ReadFull error = %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("spliced payload mismatch")
	}
	if fake.maxChunk.Load() > fallbackSpliceChunkMax {
		t.Fatalf("maxChunk = %d > fallbackSpliceChunkMax (%d)", fake.maxChunk.Load(), fallbackSpliceChunkMax)
	}
	if fake.lockCalls.Load() < 4 {
		t.Fatalf("lockCalls = %d, want >= 4 bounded chunks", fake.lockCalls.Load())
	}
	if rc.Value() != int64(totalSize) || wc.Value() != int64(totalSize) || sc.Value() != int64(totalSize) {
		t.Fatalf("counters mismatch: rc=%d wc=%d sc=%d want=%d", rc.Value(), wc.Value(), sc.Value(), totalSize)
	}
	if delta := FallbackKTLSSpliceFlows() - before; delta != 1 {
		t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 1", delta)
	}
}

func TestCopyFallbackResponse_KTLSSplice_TCPBackend(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	backendPeer, backendConn := mustTCPPair(t)
	defer backendPeer.Close()
	defer backendConn.Close()
	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()

	fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
	extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
		return fake, nil
	}

	payload := bytes.Repeat([]byte("tcp-backend-ktls-splice-"), 22000) // ~528 KiB
	go func() {
		_, _ = backendPeer.Write(payload)
		_ = backendPeer.CloseWrite()
	}()

	before := FallbackKTLSSpliceFlows()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
	gotCh := make(chan []byte, 1)
	go func() {
		out, _ := io.ReadAll(cliPeer)
		gotCh <- out
	}()

	if err := CopyFallbackResponse(ctx, backendConn, fake, nil, buf.NewWriter(fake), nil); err != nil {
		t.Fatalf("CopyFallbackResponse error = %v", err)
	}
	_ = cliConn.CloseWrite()
	got := <-gotCh
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP backend spliced payload len=%d, want=%d", len(got), len(payload))
	}
	if delta := FallbackKTLSSpliceFlows() - before; delta != 1 {
		t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 1", delta)
	}
}

func TestCopyFallbackResponse_KTLSSplice_BufferedPreludeOrder(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	uCli, uSrv := mustUnixStreamPair(t)
	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()

	fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
	extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
		return fake, nil
	}

	prelude := "PRELUDE-"
	body := "SPLICED-BODY"
	go func() {
		_, _ = uCli.Write([]byte(body))
		_ = uCli.CloseWrite()
	}()

	reader := &buf.BufferedReader{
		Reader: buf.NewReader(uSrv),
		Buffer: buf.MultiBuffer{buf.FromBytes([]byte(prelude))},
	}

	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
	if err := CopyFallbackResponse(ctx, uSrv, fake, reader, buf.NewWriter(fake), nil); err != nil {
		t.Fatalf("CopyFallbackResponse error = %v", err)
	}
	_ = cliConn.CloseWrite()

	got, err := io.ReadAll(cliPeer)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	if string(got) != prelude+body {
		t.Fatalf("got %q, want %q", string(got), prelude+body)
	}
}

func TestCopyFallbackResponse_KTLSSplice_KillSwitchAndCanSpliceCopy3(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
		t.Fatal("extractKTLSTXStateFn should not be called when disabled or CanSpliceCopy == 3")
		return nil, nil
	}

	for _, envVal := range []string{"0", "false", "off"} {
		t.Run("env_"+envVal, func(t *testing.T) {
			t.Setenv("XRAY_FALLBACK_SPLICE", envVal)
			uCli, uSrv := mustUnixStreamPair(t)
			go func() {
				_, _ = uCli.Write([]byte("userspace-killswitch"))
				_ = uCli.CloseWrite()
			}()

			var out bytes.Buffer
			before := FallbackKTLSSpliceFlows()
			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
			if err := CopyFallbackResponse(ctx, uSrv, testEOFConn{}, nil, buf.NewWriter(&out), nil); err != nil {
				t.Fatalf("CopyFallbackResponse error = %v", err)
			}
			if out.String() != "userspace-killswitch" {
				t.Fatalf("out = %q, want %q", out.String(), "userspace-killswitch")
			}
			if delta := FallbackKTLSSpliceFlows() - before; delta != 0 {
				t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 0", delta)
			}
		})
	}

	t.Run("can_splice_copy_3", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		go func() {
			_, _ = uCli.Write([]byte("userspace-forced"))
			_ = uCli.CloseWrite()
		}()

		var out bytes.Buffer
		before := FallbackKTLSSpliceFlows()
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 3})
		if err := CopyFallbackResponse(ctx, uSrv, testEOFConn{}, nil, buf.NewWriter(&out), nil); err != nil {
			t.Fatalf("CopyFallbackResponse error = %v", err)
		}
		if out.String() != "userspace-forced" {
			t.Fatalf("out = %q, want %q", out.String(), "userspace-forced")
		}
		if delta := FallbackKTLSSpliceFlows() - before; delta != 0 {
			t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 0", delta)
		}
	})
}

func TestCopyFallbackResponse_KTLSSplice_FIONREADUnsupportedFallsBackLosslessly(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	oldFionread := fionreadFn
	t.Cleanup(func() {
		extractKTLSTXStateFn = oldExtract
		fionreadFn = oldFionread
	})

	uCli, uSrv := mustUnixStreamPair(t)
	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()

	fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
	extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
		return fake, nil
	}
	fionreadFn = func(int) (int, error) {
		return 0, unix.EOPNOTSUPP
	}

	const want = "lossless-userspace-on-eopnotsupp"
	go func() {
		_, _ = uCli.Write([]byte(want))
		_ = uCli.CloseWrite()
	}()

	var out bytes.Buffer
	before := FallbackKTLSSpliceFlows()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
	if err := CopyFallbackResponse(ctx, uSrv, fake, nil, buf.NewWriter(&out), nil); err != nil {
		t.Fatalf("CopyFallbackResponse error = %v", err)
	}
	if out.String() != want {
		t.Fatalf("out = %q, want %q", out.String(), want)
	}
	if fake.lockCalls.Load() != 0 {
		t.Fatalf("lockCalls = %d, want 0", fake.lockCalls.Load())
	}
	if delta := FallbackKTLSSpliceFlows() - before; delta != 0 {
		t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 0", delta)
	}
}

func TestCopyFallbackResponse_KTLSSplice_EmptyEOFAndCanceledAndUnixgram(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()
	fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
	extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
		return fake, nil
	}

	t.Run("empty_eof", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		_ = uCli.Close()
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
		if err := CopyFallbackResponse(ctx, uSrv, fake, nil, buf.NewWriter(fake), nil); err != nil {
			t.Fatalf("CopyFallbackResponse on empty EOF = %v, want nil", err)
		}
	})

	t.Run("canceled_context", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		defer uCli.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ctx = session.ContextWithInbound(ctx, &session.Inbound{CanSpliceCopy: 2})
		beforeLocks := fake.lockCalls.Load()
		err := CopyFallbackResponse(ctx, uSrv, fake, nil, buf.NewWriter(fake), nil)
		if !goerrors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if fake.lockCalls.Load() != beforeLocks {
			t.Fatal("WithTXLock must not be acquired for already-canceled context")
		}
	})

	t.Run("unixgram_rejected", func(t *testing.T) {
		dgramPath := filepath.Join(t.TempDir(), "dgram.sock")
		uc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: dgramPath, Net: "unixgram"})
		if err != nil {
			t.Fatalf("ListenUnixgram: %v", err)
		}
		defer uc.Close()
		if _, _, _, ok := unwrapFallbackSpliceSource(uc); ok {
			t.Fatal("expected unixgram *net.UnixConn to be rejected by unwrapFallbackSpliceSource")
		}
	})
}

func TestCopyFallbackResponse_KTLSSplice_NilWriterAndMidStreamUnsupported(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	oldFionread := fionreadFn
	t.Cleanup(func() {
		extractKTLSTXStateFn = oldExtract
		fionreadFn = oldFionread
	})

	t.Run("nil_writer_and_nil_client_returns_error", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		_ = uCli.Close()
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
		if err := CopyFallbackResponse(ctx, uSrv, nil, nil, nil, nil); err == nil {
			t.Fatal("expected error when both writer and clientConn are nil")
		}
	})

	t.Run("try_direct_nil_writer_preserves_prelude", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		defer uCli.Close()
		cliConn, cliPeer := mustTCPPair(t)
		defer cliConn.Close()
		defer cliPeer.Close()

		fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
		extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
			return fake, nil
		}

		reader := &buf.BufferedReader{
			Reader: buf.NewReader(uSrv),
			Buffer: buf.MultiBuffer{buf.FromBytes([]byte("KEEP-PRELUDE"))},
		}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
		handled, err := tryCopyFallbackResponseKTLSSplice(ctx, uSrv, fake, reader, nil, nil)
		if handled || err != nil {
			t.Fatalf("tryCopyFallbackResponseKTLSSplice(writer=nil) = (%v, %v), want (false, nil)", handled, err)
		}
		if got := reader.BufferedBytes(); got != int32(len("KEEP-PRELUDE")) {
			t.Fatalf("BufferedBytes = %d, want %d (prelude must not be dropped)", got, len("KEEP-PRELUDE"))
		}
		if fake.lockCalls.Load() != 0 {
			t.Fatalf("lockCalls = %d, want 0", fake.lockCalls.Load())
		}
	})

	t.Run("copy_nil_writer_prelude_and_midstream_fionread_unsupported", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		cliConn, cliPeer := mustTCPPair(t)
		defer cliConn.Close()
		defer cliPeer.Close()

		fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
		extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
			return fake, nil
		}

		var calls atomic.Int32
		fionreadFn = func(fd int) (int, error) {
			if calls.Add(1) == 1 {
				return unix.IoctlGetInt(fd, unix.TIOCINQ)
			}
			return 0, unix.EOPNOTSUPP
		}

		prelude := "PRELUDE-"
		part1 := bytes.Repeat([]byte("A"), int(fallbackSpliceChunkMax))
		part2 := []byte("-TAIL-USERSPACE")

		// Write part1 + part2 before CopyFallbackResponse starts so first TIOCINQ sees
		// > fallbackSpliceChunkMax bytes, splices 1 bounded chunk, then hits EOPNOTSUPP
		// mid-stream on iteration 2 and falls back to userspace using synthesized writer.
		writeErrCh := make(chan error, 1)
		go func() {
			if _, err := uCli.Write(part1); err != nil {
				writeErrCh <- err
				return
			}
			if _, err := uCli.Write(part2); err != nil {
				writeErrCh <- err
				return
			}
			writeErrCh <- uCli.CloseWrite()
		}()

		// Wait until at least part1 is queued so the first TIOCINQ sees >0 bytes.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			raw, _ := uSrv.SyscallConn()
			var avail int
			_ = raw.Control(func(fd uintptr) {
				avail, _ = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
			})
			if avail >= len(part1) {
				break
			}
			time.Sleep(time.Millisecond)
		}

		reader := &buf.BufferedReader{
			Reader: buf.NewReader(uSrv),
			Buffer: buf.MultiBuffer{buf.FromBytes([]byte(prelude))},
		}
		gotCh := make(chan []byte, 1)
		readErrCh := make(chan error, 1)
		go func() {
			out, rerr := io.ReadAll(cliPeer)
			gotCh <- out
			readErrCh <- rerr
		}()

		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
		if err := CopyFallbackResponse(ctx, uSrv, fake, reader, nil, nil); err != nil {
			t.Fatalf("CopyFallbackResponse(writer=nil) error = %v", err)
		}
		_ = cliConn.CloseWrite()
		if err := <-writeErrCh; err != nil {
			t.Fatalf("uCli write error = %v", err)
		}
		if err := <-readErrCh; err != nil {
			t.Fatalf("cliPeer ReadAll error = %v", err)
		}
		got := <-gotCh
		want := append(append([]byte(prelude), part1...), part2...)
		if !bytes.Equal(got, want) {
			t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
		}
		if fake.lockCalls.Load() != 1 {
			t.Fatalf("lockCalls = %d, want 1 bounded splice before mid-stream fallback", fake.lockCalls.Load())
		}
	})
}

func assertRealityKTLSSplice(t *testing.T, rc *reality.Conn, beforeFlows uint64) {
	t.Helper()
	if tls.KTLSSupported() {
		if !rc.KTLSActive() {
			t.Fatal("expected KTLSActive() == true on kTLS-capable kernel")
		}
		if delta := FallbackKTLSSpliceFlows() - beforeFlows; delta != 1 {
			t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 1", delta)
		}
		return
	}
	if requireKTLSEnabled() {
		t.Fatal("XRAY_REQUIRE_KTLS is set, but kernel kTLS is unavailable (tls.KTLSSupported() == false)")
	}
	if rc.KTLSActive() {
		t.Fatal("expected KTLSActive() == false when kernel TLS module is absent")
	}
	t.Logf("userspace fallback verified (kernel tls.ko unavailable; set XRAY_REQUIRE_KTLS=1 on a kTLS-capable host to enforce kTLS)")
}

func requireKTLSEnabled() bool {
	v := strings.TrimSpace(os.Getenv("XRAY_REQUIRE_KTLS"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

func newRealityTestPair(t *testing.T) (*reality.Conn, net.Conn) {
	t.Helper()
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	certPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "example.com",
			Organization: []string{strings.Repeat("x", 512)},
		},
		DNSNames:    []string{"example.com"},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "example.com",
			Organization: []string{strings.Repeat("x", 512)},
		},
	}, &certPriv.PublicKey, certPriv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	cert := gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: certPriv}

	destLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen dummy dest: %v", err)
	}
	destAddr := destLn.Addr().String()
	for _, alpnKey := range []string{"0", "1", "2"} {
		k := destAddr + " example.com " + alpnKey
		goreality.GlobalPostHandshakeRecordsLens.Store(k, []int{})
		t.Cleanup(func() { goreality.GlobalPostHandshakeRecordsLens.Delete(k) })
	}
	t.Cleanup(func() { _ = destLn.Close() })
	go func() {
		for {
			c, aerr := destLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				tlsConn := gotls.Server(conn, &gotls.Config{
					Certificates:           []gotls.Certificate{cert},
					MinVersion:             gotls.VersionTLS13,
					MaxVersion:             gotls.VersionTLS13,
					NextProtos:             []string{"h2", "http/1.1"},
					SessionTicketsDisabled: true,
				})
				_ = tlsConn.Handshake()
				_, _ = io.Copy(io.Discard, tlsConn)
			}(c)
		}
	}()

	cliTCP, srvTCP := mustTCPPair(t)
	deadline := time.Now().Add(5 * time.Second)
	_ = cliTCP.SetDeadline(deadline)
	_ = srvTCP.SetDeadline(deadline)

	srvCfg := (&reality.Config{
		Type:        "tcp",
		Dest:        destAddr,
		ServerNames: []string{"example.com"},
		PrivateKey:  priv,
		ShortIds:    [][]byte{shortID},
	}).GetREALITYConfig()
	cliCfg := &reality.Config{
		Fingerprint: "chrome",
		ServerName:  "example.com",
		PublicKey:   pub,
		ShortId:     shortID,
	}

	type srvRes struct {
		c   net.Conn
		err error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		c, serr := reality.Server(srvTCP, srvCfg)
		srvCh <- srvRes{c: c, err: serr}
	}()

	uConn, err := reality.UClient(cliTCP, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatalf("UClient failed: %v", err)
	}
	t.Cleanup(func() { _ = uConn.Close() })
	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("reality.Server failed: %v", sr.err)
	}
	rc := sr.c.(*reality.Conn)
	t.Cleanup(func() { _ = rc.Close() })
	return rc, uConn
}

func TestCopyFallbackResponse_RealityUDSFallback_E2E(t *testing.T) {
	rc, uConn := newRealityTestPair(t)

	// Set up UDS fallback backend.
	uBackendCli, uBackendSrv := mustUnixStreamPair(t)
	reqMsg := []byte("GET /h2c HTTP/1.1\r\nHost: example.com\r\n\r\n")
	respBody := append([]byte("HTTP/1.1 200 OK\r\n\r\n"), bytes.Repeat([]byte("R"), 64*1024)...)

	backendDone := make(chan error, 1)
	go func() {
		reqGot := make([]byte, len(reqMsg))
		if _, rerr := io.ReadFull(uBackendSrv, reqGot); rerr != nil {
			backendDone <- rerr
			return
		}
		if !bytes.Equal(reqGot, reqMsg) {
			backendDone <- goerrors.New("fallback UDS request mismatch")
			return
		}
		if _, werr := uBackendSrv.Write(respBody); werr != nil {
			backendDone <- werr
			return
		}
		backendDone <- uBackendSrv.CloseWrite()
	}()

	// Client sends HTTP fallback request (not valid VLESS) -> inbound promotes REALITY and hands off.
	cliErrCh := make(chan error, 1)
	var cliResp []byte
	go func() {
		if _, werr := uConn.Write(reqMsg); werr != nil {
			cliErrCh <- werr
			return
		}
		if cw, ok := uConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		var rerr error
		cliResp, rerr = io.ReadAll(uConn)
		cliErrCh <- rerr
	}()

	first := buf.New()
	if _, err := first.ReadFrom(rc); err != nil {
		t.Fatalf("initial ReadFrom REALITY: %v", err)
	}
	if err := rc.EnableKTLS(); err != nil {
		t.Fatalf("rc.EnableKTLS: %v", err)
	}
	beforeFlows := FallbackKTLSSpliceFlows()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = session.ContextWithInbound(ctx, &session.Inbound{CanSpliceCopy: 2})
	fbReader := &buf.BufferedReader{
		Reader: buf.NewReader(rc),
		Buffer: buf.MultiBuffer{first},
	}
	fbWriter := buf.NewWriter(uBackendCli)
	clientWriter := buf.NewWriter(rc)

	postReq := func() error {
		return CopyFallbackRequest(ctx, rc, uBackendCli, fbReader, fbWriter, nil)
	}
	getResp := func() error {
		return CopyFallbackResponse(ctx, uBackendCli, rc, nil, clientWriter, nil)
	}

	if err := task.Run(ctx, task.OnSuccess(postReq, task.Close(fbWriter)), task.OnSuccess(getResp, task.Close(clientWriter))); err != nil {
		t.Fatalf("fallback task.Run failed: %v", err)
	}
	if err := <-backendDone; err != nil {
		t.Fatalf("UDS backend failed: %v", err)
	}
	if err := <-cliErrCh; err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if !bytes.Equal(cliResp, respBody) {
		t.Fatalf("client response len=%d, want=%d", len(cliResp), len(respBody))
	}
	assertRealityKTLSSplice(t, rc, beforeFlows)
}

func TestCopyFallbackResponse_RealityUDSFallback_BackendHalfClosePreservesUplink(t *testing.T) {
	for _, withStats := range []bool{false, true} {
		name := "stats_off"
		if withStats {
			name = "stats_on"
		}
		t.Run(name, func(t *testing.T) {
			rc, uConn := newRealityTestPair(t)
			var clientConn net.Conn = rc
			var readCnt, writeCnt *atomicCounter
			if withStats {
				readCnt = &atomicCounter{}
				writeCnt = &atomicCounter{}
				clientConn = &stat.CounterConnection{
					Connection:   rc,
					ReadCounter:  readCnt,
					WriteCounter: writeCnt,
				}
			}

			uBackendCli, uBackendSrv := mustUnixStreamPair(t)
			reqPart1 := []byte("POST /halfclose HTTP/1.1\r\nHost: example.com\r\n\r\n")
			reqPart2 := bytes.Repeat([]byte("UPLINK-AFTER-BACKEND-FIN-"), 512)
			respBody := append([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"), bytes.Repeat([]byte("R"), 32*1024)...)

			backendErrCh := make(chan error, 1)
			go func() {
				got1 := make([]byte, len(reqPart1))
				if _, rerr := io.ReadFull(uBackendSrv, got1); rerr != nil {
					backendErrCh <- rerr
					return
				}
				if !bytes.Equal(got1, reqPart1) {
					backendErrCh <- goerrors.New("reqPart1 mismatch")
					return
				}
				// Backend sends full response and half-closes write side while client uplink stays open.
				if _, werr := uBackendSrv.Write(respBody); werr != nil {
					backendErrCh <- werr
					return
				}
				if cerr := uBackendSrv.CloseWrite(); cerr != nil {
					backendErrCh <- cerr
					return
				}
				// Continue reading client uplink bytes sent AFTER backend FIN / server CloseWrite.
				got2 := make([]byte, len(reqPart2))
				if _, rerr := io.ReadFull(uBackendSrv, got2); rerr != nil {
					backendErrCh <- rerr
					return
				}
				if !bytes.Equal(got2, reqPart2) {
					backendErrCh <- goerrors.New("reqPart2 mismatch")
					return
				}
				backendErrCh <- nil
			}()

			cliErrCh := make(chan error, 1)
			var cliResp []byte
			go func() {
				// Send reqPart1 and keep uplink open (no CloseWrite yet).
				if _, werr := uConn.Write(reqPart1); werr != nil {
					cliErrCh <- werr
					return
				}
				// Read complete response until peer close_notify / EOF.
				var rerr error
				cliResp, rerr = io.ReadAll(uConn)
				if rerr != nil {
					cliErrCh <- rerr
					return
				}
				// Now send additional uplink payload after backend half-closed its response leg.
				if _, werr := uConn.Write(reqPart2); werr != nil {
					cliErrCh <- werr
					return
				}
				if cw, ok := uConn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				cliErrCh <- nil
			}()

			first := buf.New()
			if _, err := first.ReadFrom(clientConn); err != nil {
				t.Fatalf("initial ReadFrom clientConn: %v", err)
			}
			if err := rc.EnableKTLS(); err != nil {
				t.Fatalf("rc.EnableKTLS: %v", err)
			}
			beforeFlows := FallbackKTLSSpliceFlows()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx = session.ContextWithInbound(ctx, &session.Inbound{CanSpliceCopy: 2})
			fbReader := &buf.BufferedReader{
				Reader: buf.NewReader(clientConn),
				Buffer: buf.MultiBuffer{first},
			}
			fbWriter := buf.NewWriter(uBackendCli)
			clientWriter := buf.NewWriter(clientConn)

			postReq := func() error {
				return CopyFallbackRequest(ctx, clientConn, uBackendCli, fbReader, fbWriter, nil)
			}
			getResp := func() error {
				return CopyFallbackResponse(ctx, uBackendCli, clientConn, nil, clientWriter, nil)
			}

			if err := task.Run(ctx, task.OnSuccess(postReq, task.Close(fbWriter)), task.OnSuccess(getResp, task.Close(clientWriter))); err != nil {
				t.Fatalf("fallback task.Run failed (half-close broken): %v", err)
			}
			if err := <-backendErrCh; err != nil {
				t.Fatalf("UDS backend failed: %v", err)
			}
			if err := <-cliErrCh; err != nil {
				t.Fatalf("client failed: %v", err)
			}
			if !bytes.Equal(cliResp, respBody) {
				t.Fatalf("client response len=%d, want=%d", len(cliResp), len(respBody))
			}
			if withStats {
				wantRead := int64(len(reqPart1) + len(reqPart2))
				wantWrite := int64(len(respBody))
				if readCnt.Value() != wantRead {
					t.Fatalf("readCounter = %d, want %d", readCnt.Value(), wantRead)
				}
				if writeCnt.Value() != wantWrite {
					t.Fatalf("writeCounter = %d, want %d", writeCnt.Value(), wantWrite)
				}
			}
			assertRealityKTLSSplice(t, rc, beforeFlows)
		})
	}
}

func fillTCPSendBuffer(t *testing.T, sender, receiver *net.TCPConn) int64 {
	t.Helper()
	_ = sender.SetWriteBuffer(4096)
	_ = receiver.SetReadBuffer(4096)
	chunk := bytes.Repeat([]byte("Z"), 16*1024)
	var total int64
	const maxFill = 64 * 1024 * 1024
	for total < maxFill {
		if err := sender.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		n, err := sender.Write(chunk)
		total += int64(n)
		if err != nil {
			if goerrors.Is(err, os.ErrDeadlineExceeded) {
				if cerr := sender.SetWriteDeadline(time.Time{}); cerr != nil {
					t.Fatalf("clear SetWriteDeadline: %v", cerr)
				}
				return total
			}
			t.Fatalf("fillTCPSendBuffer write error: %v", err)
		}
	}
	t.Fatalf("failed to fill TCP send buffer after writing %d bytes", total)
	return 0
}

func TestWaitOuterWritable_FullSendBuf_Wakeups(t *testing.T) {
	t.Run("nil_conn", func(t *testing.T) {
		if err := waitOuterWritable(nil); !goerrors.Is(err, net.ErrClosed) {
			t.Fatalf("waitOuterWritable(nil) = %v, want net.ErrClosed", err)
		}
	})

	t.Run("wake_on_drain", func(t *testing.T) {
		sender, receiver := mustTCPPair(t)
		defer sender.Close()
		defer receiver.Close()

		filled := fillTCPSendBuffer(t, sender, receiver)
		done := make(chan error, 1)
		go func() {
			done <- waitOuterWritable(sender)
		}()

		select {
		case err := <-done:
			t.Fatalf("waitOuterWritable returned early with full SO_SNDBUF: %v", err)
		case <-time.After(40 * time.Millisecond):
		}

		drainDone := make(chan error, 1)
		go func() {
			_, err := io.CopyN(io.Discard, receiver, filled)
			drainDone <- err
		}()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("waitOuterWritable error after drain = %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitOuterWritable did not wake after receiver drained buffer")
		}
		if err := <-drainDone; err != nil {
			t.Fatalf("drain error = %v", err)
		}
	})

	t.Run("wake_on_deadline", func(t *testing.T) {
		sender, receiver := mustTCPPair(t)
		defer sender.Close()
		defer receiver.Close()

		fillTCPSendBuffer(t, sender, receiver)
		done := make(chan error, 1)
		go func() {
			done <- waitOuterWritable(sender)
		}()

		select {
		case err := <-done:
			t.Fatalf("waitOuterWritable returned early before deadline: %v", err)
		case <-time.After(30 * time.Millisecond):
		}

		if err := sender.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		select {
		case err := <-done:
			if !goerrors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("waitOuterWritable err = %v, want os.ErrDeadlineExceeded", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitOuterWritable did not wake on write deadline")
		}
	})

	t.Run("wake_on_close", func(t *testing.T) {
		sender, receiver := mustTCPPair(t)
		defer sender.Close()
		defer receiver.Close()

		fillTCPSendBuffer(t, sender, receiver)
		done := make(chan error, 1)
		go func() {
			done <- waitOuterWritable(sender)
		}()

		select {
		case err := <-done:
			t.Fatalf("waitOuterWritable returned early before Close: %v", err)
		case <-time.After(30 * time.Millisecond):
		}

		_ = sender.Close()
		select {
		case err := <-done:
			if !goerrors.Is(err, net.ErrClosed) {
				t.Fatalf("waitOuterWritable err = %v, want net.ErrClosed", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitOuterWritable did not wake on Close")
		}
	})

	t.Run("copy_parks_without_holding_txmu", func(t *testing.T) {
		oldExtract := extractKTLSTXStateFn
		t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

		uCli, uSrv := mustUnixStreamPair(t)
		cliConn, cliPeer := mustTCPPair(t)
		defer cliConn.Close()
		defer cliPeer.Close()

		filled := fillTCPSendBuffer(t, cliConn, cliPeer)
		fake := &fakeKTLSTXLocker{Conn: cliConn, tcpConn: cliConn}
		extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
			return fake, nil
		}

		payload := bytes.Repeat([]byte("P"), 4096)
		if _, err := uCli.Write(payload); err != nil {
			t.Fatalf("uCli.Write: %v", err)
		}

		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
		copyDone := make(chan error, 1)
		go func() {
			copyDone <- CopyFallbackResponse(ctx, uSrv, fake, nil, buf.NewWriter(fake), nil)
		}()

		time.Sleep(40 * time.Millisecond)
		if !fake.txMu.TryLock() {
			t.Fatal("txMu was held while outer TCP SO_SNDBUF was full")
		}
		fake.txMu.Unlock()
		if got := fake.lockCalls.Load(); got != 0 {
			t.Fatalf("lockCalls = %d while outer SO_SNDBUF full, want 0", got)
		}

		_ = uCli.CloseWrite()
		if _, err := io.CopyN(io.Discard, cliPeer, filled); err != nil {
			t.Fatalf("drain filled bytes: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(cliPeer, got); err != nil {
			t.Fatalf("ReadFull spliced payload: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("spliced payload mismatch after backpressure drain")
		}
		select {
		case err := <-copyDone:
			if err != nil {
				t.Fatalf("CopyFallbackResponse error = %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("CopyFallbackResponse did not finish after drain")
		}
	})
}

func TestFallbackSpliceAdaptiveChunkMax(t *testing.T) {
	cases := []struct {
		name    string
		cur     int64
		written int64
		elapsed time.Duration
		want    int64
	}{
		{name: "slow_64k_drops_to_16k", cur: 64 * 1024, written: 1024, elapsed: 251 * time.Millisecond, want: 16 * 1024},
		{name: "slow_32k_drops_to_16k", cur: 32 * 1024, written: 32 * 1024, elapsed: 300 * time.Millisecond, want: 16 * 1024},
		{name: "exact_slow_boundary_stays", cur: 64 * 1024, written: 64 * 1024, elapsed: 250 * time.Millisecond, want: 64 * 1024},
		{name: "moderate_16k_stays", cur: 16 * 1024, written: 16 * 1024, elapsed: 64 * time.Millisecond, want: 16 * 1024},
		{name: "fast_partial_16k_stays", cur: 16 * 1024, written: 16*1024 - 1, elapsed: 10 * time.Millisecond, want: 16 * 1024},
		{name: "fast_full_16k_steps_to_32k", cur: 16 * 1024, written: 16 * 1024, elapsed: 10 * time.Millisecond, want: 32 * 1024},
		{name: "fast_full_32k_steps_to_64k", cur: 32 * 1024, written: 32 * 1024, elapsed: 10 * time.Millisecond, want: 64 * 1024},
		{name: "fast_full_64k_caps_at_64k", cur: 64 * 1024, written: 64 * 1024, elapsed: 10 * time.Millisecond, want: 64 * 1024},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextFallbackSpliceChunkMax(tc.cur, tc.written, tc.elapsed); got != tc.want {
				t.Fatalf("nextFallbackSpliceChunkMax(%d, %d, %v) = %d, want %d", tc.cur, tc.written, tc.elapsed, got, tc.want)
			}
		})
	}

	t.Run("loop_downshift_and_upshift", func(t *testing.T) {
		oldExtract := extractKTLSTXStateFn
		t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

		uCli, uSrv := mustUnixStreamPair(t)
		_ = uCli.SetWriteBuffer(512 * 1024)
		_ = uSrv.SetReadBuffer(512 * 1024)

		cliConn, cliPeer := mustTCPPair(t)
		defer cliConn.Close()
		defer cliPeer.Close()

		fake := &fakeKTLSTXLocker{
			Conn:    cliConn,
			tcpConn: cliConn,
			beforeLock: func(call int64) {
				if call == 1 {
					time.Sleep(fallbackSpliceSlowThreshold + 20*time.Millisecond)
				}
			},
		}
		extractKTLSTXStateFn = func(net.Conn) (ktlsTXLocker, stats.Counter) {
			return fake, nil
		}

		wantChunks := []int64{64 * 1024, 16 * 1024, 32 * 1024, 64 * 1024}
		totalSize := 64*1024 + 16*1024 + 32*1024 + 64*1024
		payload := make([]byte, totalSize)
		for i := range payload {
			payload[i] = byte(i*17 + 3)
		}

		writeErrCh := make(chan error, 1)
		go func() {
			_, err := uCli.Write(payload)
			_ = uCli.CloseWrite()
			writeErrCh <- err
		}()

		raw, err := uSrv.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var avail int
			_ = raw.Control(func(fd uintptr) {
				avail, _ = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
			})
			if avail >= totalSize {
				break
			}
			time.Sleep(time.Millisecond)
		}

		got := make([]byte, totalSize)
		readErrCh := make(chan error, 1)
		go func() {
			_, rerr := io.ReadFull(cliPeer, got)
			readErrCh <- rerr
		}()

		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 2})
		if err := CopyFallbackResponse(ctx, uSrv, fake, nil, buf.NewWriter(fake), nil); err != nil {
			t.Fatalf("CopyFallbackResponse error = %v", err)
		}
		if err := <-writeErrCh; err != nil {
			t.Fatalf("write error = %v", err)
		}
		if err := <-readErrCh; err != nil {
			t.Fatalf("read error = %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("payload mismatch")
		}
		fake.txMu.Lock()
		gotChunks := append([]int64(nil), fake.chunks...)
		fake.txMu.Unlock()
		if len(gotChunks) < 4 {
			t.Fatalf("chunks = %v, want at least 4 chunks starting with downshift/upshift %v", gotChunks, wantChunks)
		}
		if gotChunks[0] != 64*1024 || gotChunks[1] != 16*1024 || gotChunks[2] != 32*1024 || gotChunks[3] != 64*1024 {
			t.Fatalf("chunks = %v, want %v", gotChunks, wantChunks)
		}
	})
}

func TestWaitBackendReadable_CloseDeadlineRST(t *testing.T) {
	t.Run("close_wakeup", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		defer uCli.Close()
		raw, err := uSrv.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, _, _, rerr := waitBackendReadable(raw)
			errCh <- rerr
		}()
		select {
		case rerr := <-errCh:
			t.Fatalf("returned early before Close: %v", rerr)
		case <-time.After(30 * time.Millisecond):
		}
		_ = uSrv.Close()
		select {
		case rerr := <-errCh:
			if !goerrors.Is(rerr, net.ErrClosed) {
				t.Fatalf("err = %v, want net.ErrClosed", rerr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitBackendReadable did not wake on Close")
		}
	})

	t.Run("deadline_wakeup", func(t *testing.T) {
		uCli, uSrv := mustUnixStreamPair(t)
		defer uCli.Close()
		raw, err := uSrv.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, _, _, rerr := waitBackendReadable(raw)
			errCh <- rerr
		}()
		select {
		case rerr := <-errCh:
			t.Fatalf("returned early before deadline: %v", rerr)
		case <-time.After(30 * time.Millisecond):
		}
		if err := uSrv.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		select {
		case rerr := <-errCh:
			if !goerrors.Is(rerr, os.ErrDeadlineExceeded) {
				t.Fatalf("err = %v, want os.ErrDeadlineExceeded", rerr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitBackendReadable did not wake on read deadline")
		}
	})

	t.Run("tcp_rst", func(t *testing.T) {
		peer, srv := mustTCPPair(t)
		defer srv.Close()
		raw, err := srv.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		type res struct {
			eof bool
			err error
		}
		resCh := make(chan res, 1)
		go func() {
			_, eof, _, rerr := waitBackendReadable(raw)
			resCh <- res{eof: eof, err: rerr}
		}()
		select {
		case r := <-resCh:
			t.Fatalf("returned early before RST: %+v", r)
		case <-time.After(30 * time.Millisecond):
		}
		if err := peer.SetLinger(0); err != nil {
			t.Fatalf("SetLinger(0): %v", err)
		}
		_ = peer.Close()
		select {
		case r := <-resCh:
			if r.eof || !goerrors.Is(r.err, unix.ECONNRESET) {
				t.Fatalf("got (eof=%v, err=%v), want (false, ECONNRESET)", r.eof, r.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitBackendReadable did not wake on TCP RST")
		}
	})
}

type partialErrTXLocker struct {
	net.Conn
	tcpConn *net.TCPConn
	n       int64
	err     error
	calls   atomic.Int64
}

func (l *partialErrTXLocker) TCPConn() *net.TCPConn { return l.tcpConn }

func (l *partialErrTXLocker) WithTXLock(fn func(tcpConn *net.TCPConn) (int64, error)) (int64, error) {
	l.calls.Add(1)
	return l.n, l.err
}

type failOnWriteMultiBuffer struct {
	calls atomic.Int64
}

func (w *failOnWriteMultiBuffer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.calls.Add(1)
	buf.ReleaseMulti(mb)
	return goerrors.New("unexpected userspace fallback write")
}

func TestCopyFallbackResponse_KTLSSplice_PartialWriteErrorNoFallback(t *testing.T) {
	oldExtract := extractKTLSTXStateFn
	t.Cleanup(func() { extractKTLSTXStateFn = oldExtract })

	uCli, uSrv := mustUnixStreamPair(t)
	cliConn, cliPeer := mustTCPPair(t)
	defer cliConn.Close()
	defer cliPeer.Close()

	sentinel := goerrors.New("injected partial splice error")
	const partialN int64 = 1234
	locker := &partialErrTXLocker{Conn: cliConn, tcpConn: cliConn, n: partialN, err: sentinel}
	extractKTLSTXStateFn = func(c net.Conn) (ktlsTXLocker, stats.Counter) {
		if sc, ok := c.(*stat.CounterConnection); ok && sc != nil {
			return locker, sc.WriteCounter
		}
		return locker, nil
	}

	rc := &atomicCounter{}
	wc := &atomicCounter{}
	sc := &atomicCounter{}
	fallbackWriter := &failOnWriteMultiBuffer{}
	wrappedBackend := &stat.CounterConnection{Connection: uSrv, ReadCounter: rc}
	wrappedClient := &stat.CounterConnection{Connection: locker, WriteCounter: wc}
	statWriter := &dispatcher.SizeStatWriter{Writer: fallbackWriter, Counter: sc}

	if _, err := uCli.Write(bytes.Repeat([]byte("X"), 8192)); err != nil {
		t.Fatalf("uCli.Write: %v", err)
	}
	_ = uCli.CloseWrite()

	timerCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := signal.CancelAfterInactivity(timerCtx, cancel, 5*time.Second)
	defer timer.SetTimeout(0)

	ctx := session.ContextWithInbound(timerCtx, &session.Inbound{CanSpliceCopy: 2})
	err := CopyFallbackResponse(ctx, wrappedBackend, wrappedClient, nil, statWriter, timer)
	if !goerrors.Is(err, sentinel) {
		t.Fatalf("err = %v, want %v", err, sentinel)
	}
	if rc.Value() != partialN || wc.Value() != partialN || sc.Value() != partialN {
		t.Fatalf("counters = (rc=%d, wc=%d, sc=%d), want all %d", rc.Value(), wc.Value(), sc.Value(), partialN)
	}
	if fallbackWriter.calls.Load() != 0 {
		t.Fatalf("userspace fallback writer called %d times, want 0", fallbackWriter.calls.Load())
	}
	if locker.calls.Load() != 1 {
		t.Fatalf("WithTXLock calls = %d, want 1", locker.calls.Load())
	}
}
