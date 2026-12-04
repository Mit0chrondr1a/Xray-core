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

func (c *atomicCounter) Value() int64     { return c.v.Load() }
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
}

func (f *fakeKTLSTXLocker) WithTXLock(fn func(tcpConn *net.TCPConn) (int64, error)) (int64, error) {
	f.txMu.Lock()
	defer f.txMu.Unlock()
	f.lockCalls.Add(1)
	if fn == nil {
		return 0, nil
	}
	n, err := fn(f.tcpConn)
	if n > 0 {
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

func TestCopyFallbackResponse_RealityUDSFallback_E2E(t *testing.T) {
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
	defer destLn.Close()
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
	defer uConn.Close()
	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("reality.Server failed: %v", sr.err)
	}
	rc := sr.c.(*reality.Conn)
	defer rc.Close()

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
	if tls.KTLSSupported() {
		if !rc.KTLSActive() {
			t.Fatal("expected KTLSActive() == true on kTLS-capable kernel")
		}
		if delta := FallbackKTLSSpliceFlows() - beforeFlows; delta != 1 {
			t.Fatalf("FallbackKTLSSpliceFlows delta = %d, want 1", delta)
		}
	} else if rc.KTLSActive() {
		t.Fatal("expected KTLSActive() == false when kernel TLS module is absent")
	}
}
