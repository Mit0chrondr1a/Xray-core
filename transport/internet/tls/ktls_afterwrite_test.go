//go:build linux

package tls

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func mustLoopbackTCPPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	c, s, ok := dialLoopbackTCPPair(2 * time.Second)
	if !ok {
		t.Fatal("failed to establish loopback TCP pair")
	}
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	return c, s
}

func newTestKTLSState(t *testing.T) (st *KTLSState, peer *net.TCPConn, handler *KTLSKeyUpdateHandler, closeCount *atomic.Int32) {
	t.Helper()
	cli, srv := mustLoopbackTCPPair(t)
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	h := newKTLSKeyUpdateHandler(nil, 0x1301, secret, secret)
	if h == nil {
		t.Fatal("expected non-nil handler for TLS_AES_128_GCM_SHA256")
	}
	var closes atomic.Int32
	h.closeConn = func() error {
		closes.Add(1)
		return cli.Close()
	}
	return &KTLSState{
		Enabled:          true,
		TxReady:          true,
		RxReady:          true,
		tcpConn:          cli,
		keyUpdateHandler: h,
	}, srv, h, &closes
}

func TestKTLSStateWrite_NilAndClosed(t *testing.T) {
	var nilState *KTLSState
	if _, err := nilState.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on nil state, got %v", err)
	}
	if nilState.TCPConn() != nil {
		t.Fatal("expected nil TCPConn on nil state")
	}
	if _, err := (&KTLSState{}).Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on empty state, got %v", err)
	}

	st, _, h, _ := newTestKTLSState(t)
	if st.TCPConn() == nil {
		t.Fatal("expected non-nil TCPConn")
	}
	h.Close()
	if _, err := st.Write([]byte("hello")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on closed handler, got %v", err)
	}
	if got := h.writeRecords.Load(); got != 0 {
		t.Fatalf("expected writeRecords=0 for closed handler, got %d", got)
	}
}

func TestKTLSStateWrite_RecordCounting(t *testing.T) {
	st, peer, h, _ := newTestKTLSState(t)
	go io.Copy(io.Discard, peer)

	// Exactly maxRecordPayload bytes = 1 record.
	if n, err := st.Write(make([]byte, maxRecordPayload)); err != nil || n != maxRecordPayload {
		t.Fatalf("Write(16KiB) = (%d, %v)", n, err)
	}
	if got := h.writeRecords.Load(); got != 1 {
		t.Fatalf("expected 1 record, got %d", got)
	}

	// 2*maxRecordPayload - 1 bytes = 2 records (ceiling).
	h.writeRecords.Store(0)
	sz := 2*maxRecordPayload - 1
	if n, err := st.Write(make([]byte, sz)); err != nil || n != sz {
		t.Fatalf("Write(%d) = (%d, %v)", sz, n, err)
	}
	if got := h.writeRecords.Load(); got != 2 {
		t.Fatalf("expected 2 records for 2*max-1 bytes, got %d", got)
	}

	// 0 bytes = 0 records.
	h.writeRecords.Store(0)
	if n, err := st.Write(nil); err != nil || n != 0 {
		t.Fatalf("Write(nil) = (%d, %v)", n, err)
	}
	if got := h.writeRecords.Load(); got != 0 {
		t.Fatalf("expected 0 records for 0 bytes, got %d", got)
	}
}

func TestKTLSStateWrite_ThresholdRotationAndRecovery(t *testing.T) {
	st, peer, h, closes := newTestKTLSState(t)
	go io.Copy(io.Discard, peer)

	var sendCalls int
	h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
		if h.txMu.TryLock() {
			h.txMu.Unlock()
			t.Error("txMu must be held during proactive TX rotation")
		}
		sendCalls++
		if sendCalls == 1 {
			return false, errors.New("transient pre-wire error")
		}
		return true, nil
	}
	h.setCryptoInfoFn = func(dir int, ver, suite uint16, key, iv, seq []byte) error {
		if h.txMu.TryLock() {
			h.txMu.Unlock()
			t.Error("txMu must be held during TLS_TX setsockopt")
		}
		return nil
	}

	h.writeRecords.Store(keyUpdateThreshold - 1)
	// First failure (< maxRotationFailures, wireSent=false) returns (n, nil), restores count.
	n, err := st.Write(make([]byte, maxRecordPayload))
	if err != nil || n != maxRecordPayload {
		t.Fatalf("expected (16KiB, nil) on first pre-wire rotation failure, got (%d, %v)", n, err)
	}
	if got := h.rotationFailures.Load(); got != 1 {
		t.Fatalf("expected rotationFailures=1, got %d", got)
	}
	if got := h.writeRecords.Load(); got < keyUpdateThreshold {
		t.Fatalf("expected writeRecords restored >= threshold, got %d", got)
	}
	if closes.Load() != 0 || h.txBroken.Load() {
		t.Fatal("should not close or mark txBroken before maxRotationFailures")
	}

	// Next write retries rotation and succeeds, resetting rotationFailures to 0.
	n, err = st.Write([]byte("ok"))
	if err != nil || n != 2 {
		t.Fatalf("expected (2, nil) on recovered rotation, got (%d, %v)", n, err)
	}
	if got := h.rotationFailures.Load(); got != 0 {
		t.Fatalf("expected rotationFailures reset to 0, got %d", got)
	}
	if got := h.writeRecords.Load(); got != 0 {
		t.Fatalf("expected writeRecords reset to 0 after successful rotation, got %d", got)
	}
}

func TestKTLSStateWrite_MaxRotationFailuresClosesAndReturnsErr(t *testing.T) {
	st, peer, h, closes := newTestKTLSState(t)
	go io.Copy(io.Discard, peer)

	wantErr := errors.New("pre-wire send failed")
	h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
		return false, wantErr
	}
	h.rotationFailures.Store(maxRotationFailures - 1)
	h.writeRecords.Store(keyUpdateThreshold - 1)

	n, err := st.Write([]byte("payload"))
	if n != len("payload") {
		t.Fatalf("expected n=%d, got %d", len("payload"), n)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected rotation error wrapping %v on maxRotationFailures, got %v", wantErr, err)
	}
	if !h.txBroken.Load() {
		t.Fatal("expected txBroken=true after maxRotationFailures")
	}
	if closes.Load() != 1 {
		t.Fatalf("expected connection closed once after maxRotationFailures, got %d", closes.Load())
	}
	// Subsequent write must fail with net.ErrClosed.
	if _, werr := st.Write([]byte("after")); !errors.Is(werr, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after txBroken, got %v", werr)
	}
}

func TestKTLSStateWrite_DesyncClosesImmediately(t *testing.T) {
	st, peer, h, closes := newTestKTLSState(t)
	go io.Copy(io.Discard, peer)

	h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
		return true, nil
	}
	h.setCryptoInfoFn = func(direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error {
		return unix.EBUSY
	}
	h.writeRecords.Store(keyUpdateThreshold - 1)

	n, err := st.Write([]byte("abc"))
	if n != 3 || err == nil || !isKeyRotationDesync(err) || !errors.Is(err, unix.EBUSY) {
		t.Fatalf("expected (3, desync(EBUSY)), got (%d, %v)", n, err)
	}
	if closes.Load() != 1 {
		t.Fatalf("expected immediate close on desync, got %d", closes.Load())
	}
	if !h.txBroken.Load() {
		t.Fatal("expected txBroken=true")
	}
}

func TestKTLSStateWithTXLock_SerializationAndAccounting(t *testing.T) {
	st, _, h, closes := newTestKTLSState(t)

	var rotated atomic.Bool
	h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
		if h.txMu.TryLock() {
			h.txMu.Unlock()
			t.Error("txMu must stay held during WithTXLock inline rotation")
		}
		return true, nil
	}
	h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error {
		rotated.Store(true)
		return nil
	}

	// Verify nil fn is a safe no-op.
	if n, err := st.WithTXLock(nil); n != 0 || err != nil {
		t.Fatalf("WithTXLock(nil) = (%d, %v)", n, err)
	}

	// Verify mutual exclusion while fn executes.
	inFn := make(chan struct{})
	releaseFn := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, err := st.WithTXLock(func(tc *net.TCPConn) (int64, error) {
			if tc != st.TCPConn() {
				t.Error("unexpected tcpConn passed to WithTXLock")
			}
			close(inFn)
			<-releaseFn
			return int64(2*maxRecordPayload + 1), nil // 3 records
		})
		if err != nil || n != int64(2*maxRecordPayload+1) {
			t.Errorf("WithTXLock returned (%d, %v)", n, err)
		}
	}()

	<-inFn
	if h.txMu.TryLock() {
		h.txMu.Unlock()
		close(releaseFn)
		t.Fatal("expected txMu to be held while WithTXLock callback runs")
	}
	close(releaseFn)
	wg.Wait()

	if got := h.writeRecords.Load(); got != 3 {
		t.Fatalf("expected writeRecords=3, got %d", got)
	}

	// Trigger proactive TX rotation via WithTXLock.
	h.writeRecords.Store(keyUpdateThreshold - 1)
	if n, err := st.WithTXLock(func(tc *net.TCPConn) (int64, error) {
		return maxRecordPayload, nil
	}); err != nil || n != maxRecordPayload {
		t.Fatalf("WithTXLock rotation = (%d, %v)", n, err)
	}
	if !rotated.Load() || h.writeRecords.Load() != 0 {
		t.Fatalf("expected inline proactive rotation (rotated=%v records=%d)", rotated.Load(), h.writeRecords.Load())
	}

	// On maxRotationFailures, WithTXLock marks txBroken, closes conn, and returns (n, rerr).
	wantErr := errors.New("splice rotation boom")
	h.sendRecordFn = func(byte, []byte) (bool, error) { return false, wantErr }
	h.rotationFailures.Store(maxRotationFailures - 1)
	h.writeRecords.Store(keyUpdateThreshold - 1)
	n, err := st.WithTXLock(func(tc *net.TCPConn) (int64, error) { return 100, nil })
	if n != 100 || !errors.Is(err, wantErr) || !h.txBroken.Load() || closes.Load() != 1 {
		t.Fatalf("unexpected WithTXLock exhaustion result: n=%d err=%v txBroken=%v closes=%d", n, err, h.txBroken.Load(), closes.Load())
	}

	// Subsequent WithTXLock rejects immediately without invoking fn.
	called := false
	if _, err := st.WithTXLock(func(*net.TCPConn) (int64, error) {
		called = true
		return 0, nil
	}); !errors.Is(err, net.ErrClosed) || called {
		t.Fatalf("expected net.ErrClosed and fn skipped, got err=%v called=%v", err, called)
	}
}

func TestKTLSState_UDSSpliceInterleavedWithControlRecords(t *testing.T) {
	var nilConn *Conn
	if nilConn.KTLSState() != nil {
		t.Fatal("expected nil KTLSState on nil *Conn")
	}
	unpromoted := &Conn{}
	if unpromoted.KTLSState() != nil {
		t.Fatal("expected nil KTLSState on unpromoted *Conn")
	}

	st, peer, h, closes := newTestKTLSState(t)
	promoted := &Conn{}
	promoted.ktls.Store(st)
	if promoted.KTLSState() != st {
		t.Fatalf("promoted.KTLSState() = %p, want %p", promoted.KTLSState(), st)
	}

	// Create AF_UNIX stream pair for kernel splice -> st.tcpConn.
	sockPath := filepath.Join(t.TempDir(), "ktls-ctrl.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *net.UnixConn, 1)
	go func() {
		c, _ := ln.AcceptUnix()
		srvCh <- c
	}()
	udsCli, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer udsCli.Close()
	udsSrv := <-srvCh
	if udsSrv == nil {
		t.Fatal("AcceptUnix returned nil")
	}
	defer udsSrv.Close()

	var kuRespCount atomic.Int32
	var setTXCount atomic.Int32
	h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
		if h.txMu.TryLock() {
			h.txMu.Unlock()
			t.Error("txMu must be held when sending KeyUpdate response")
		}
		if recordType == recordTypeHandshake && len(data) == 5 && data[0] == typeKeyUpdate {
			kuRespCount.Add(1)
		}
		return true, nil
	}
	h.setCryptoInfoFn = func(dir int, ver, suite uint16, key, iv, seq []byte) error {
		if dir == TLS_TX {
			setTXCount.Add(1)
		}
		return nil
	}

	// 1. Splice chunk 1 from UDS into kTLS TCPConn under WithTXLock.
	chunk1 := bytes.Repeat([]byte("A"), 8192)
	if _, err := udsCli.Write(chunk1); err != nil {
		t.Fatalf("udsCli.Write chunk1: %v", err)
	}
	n1, err := st.WithTXLock(func(tc *net.TCPConn) (int64, error) {
		return tc.ReadFrom(&io.LimitedReader{R: udsSrv, N: int64(len(chunk1))})
	})
	if err != nil || n1 != int64(len(chunk1)) {
		t.Fatalf("splice chunk1 = (%d, %v), want %d", n1, err, len(chunk1))
	}

	// 2. Interleave RX control records: NewSessionTicket, KeyUpdate(update_requested=1), close_notify.
	ctrlMsgs := []struct {
		recType byte
		data    []byte
	}{
		{recordTypeHandshake, []byte{typeNewSessionTicket, 0, 0, 4, 1, 2, 3, 4}},
		{recordTypeHandshake, []byte{typeKeyUpdate, 0, 0, 1, 1}},
		{recordTypeAlert, []byte{alertLevelWarning, alertCloseNotify}},
	}
	msgIdx := 0
	h.recvRecordFn = func(dst []byte) (byte, int, error) {
		m := ctrlMsgs[msgIdx]
		msgIdx++
		copy(dst, m.data)
		return m.recType, len(m.data), nil
	}

	// Pump NewSessionTicket + KeyUpdate(update_requested=1) -> EIO -> app data read.
	calls := 0
	nRead, rerr := st.readWith(make([]byte, 32), func(b []byte) (int, error) {
		calls++
		if calls <= 2 {
			return 0, unix.EIO
		}
		copy(b, []byte("rx-ok"))
		return 5, nil
	})
	if rerr != nil || nRead != 5 {
		t.Fatalf("readWith after NST + KeyUpdate = (%d, %v)", nRead, rerr)
	}
	if kuRespCount.Load() != 1 || setTXCount.Load() != 1 {
		t.Fatalf("expected 1 KeyUpdate TX response and 1 TX crypto update, got ku=%d tx=%d", kuRespCount.Load(), setTXCount.Load())
	}

	// 3. Second UDS splice succeeds seamlessly after KeyUpdate.
	chunk2 := bytes.Repeat([]byte("B"), 4096)
	if _, err := udsCli.Write(chunk2); err != nil {
		t.Fatalf("udsCli.Write chunk2: %v", err)
	}
	_ = udsCli.CloseWrite()
	n2, err := st.WithTXLock(func(tc *net.TCPConn) (int64, error) {
		return tc.ReadFrom(&io.LimitedReader{R: udsSrv, N: int64(len(chunk2))})
	})
	if err != nil || n2 != int64(len(chunk2)) {
		t.Fatalf("splice chunk2 = (%d, %v), want %d", n2, err, len(chunk2))
	}

	// 4. Verify peer receives exact concatenated spliced bytes (chunk1 + chunk2).
	_ = st.tcpConn.CloseWrite()
	gotPeer, err := io.ReadAll(peer)
	if err != nil {
		t.Fatalf("peer io.ReadAll: %v", err)
	}
	wantPeer := append(append([]byte(nil), chunk1...), chunk2...)
	if !bytes.Equal(gotPeer, wantPeer) {
		t.Fatalf("peer bytes mismatch: got %d, want %d", len(gotPeer), len(wantPeer))
	}

	// 5. Pump peer close_notify -> io.EOF cleanly without spurious socket close.
	_, eofErr := st.readWith(make([]byte, 16), func([]byte) (int, error) {
		return 0, unix.EIO
	})
	if !errors.Is(eofErr, io.EOF) {
		t.Fatalf("expected io.EOF on close_notify, got %v", eofErr)
	}
	if closes.Load() != 0 {
		t.Fatalf("unexpected forced socket closes: %d", closes.Load())
	}
	// record accounting: 8192 (1) + 4096 (1) = 2 records.
	if gotRec := h.writeRecords.Load(); gotRec != 2 {
		t.Fatalf("writeRecords = %d, want 2", gotRec)
	}
}

func TestDeriveKeysFromCapture_UnsupportedCipher(t *testing.T) {
	capture := &KeyCapture{
		clientSecret: make([]byte, 32),
		serverSecret: make([]byte, 32),
	}
	_, err := deriveKeysFromCapture(capture, 0xFFFF, true)
	if err == nil {
		t.Fatal("expected error for unsupported cipher suite")
	}
}

func TestDeriveKeysFromCapture_EmptySecrets(t *testing.T) {
	capture := &KeyCapture{}
	_, err := deriveKeysFromCapture(capture, 0x1301, true)
	if err == nil {
		t.Fatal("expected error for empty secrets")
	}
	// Only one secret populated must also error cleanly.
	capture.clientSecret = []byte{1, 2, 3, 4}
	_, err = deriveKeysFromCapture(capture, 0x1301, true)
	if err == nil {
		t.Fatal("expected error when server secret is empty")
	}
}

func TestDeriveKeysFromCapture_ValidSecrets(t *testing.T) {
	capture := &KeyCapture{
		clientSecret: make([]byte, 32),
		serverSecret: make([]byte, 32),
	}
	for i := range capture.clientSecret {
		capture.clientSecret[i] = byte(i)
	}
	for i := range capture.serverSecret {
		capture.serverSecret[i] = byte(i + 0x80)
	}

	tests := []struct {
		name     string
		suite    uint16
		isClient bool
	}{
		{"AES-128-GCM client", 0x1301, true},
		{"AES-128-GCM server", 0x1301, false},
		{"AES-256-GCM client", 0x1302, true},
		{"CHACHA20 client", 0x1303, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := deriveKeysFromCapture(capture, tc.suite, tc.isClient)
			if err != nil {
				t.Fatalf("deriveKeysFromCapture failed: %v", err)
			}
			defer keys.zero()
			if len(keys.txKey) == 0 || len(keys.rxKey) == 0 {
				t.Fatal("txKey or rxKey is empty")
			}
			if len(keys.txIV) != 12 || len(keys.rxIV) != 12 {
				t.Fatalf("IV lengths (%d, %d), want (12, 12)", len(keys.txIV), len(keys.rxIV))
			}
			if len(keys.txSeq) != 8 {
				t.Fatalf("txSeq length %d, want 8", len(keys.txSeq))
			}
		})
	}
}

func TestKeyCaptureWriteAndSecrets(t *testing.T) {
	kc := NewKeyCapture(nil)

	clientSecret := "0011223344556677889900aabbccddeeff0011223344556677889900aabbccddeeff"
	line := "CLIENT_TRAFFIC_SECRET_0 0000 " + clientSecret + "\n"
	n, err := kc.Write([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if n != len(line) {
		t.Fatalf("Write returned %d, want %d", n, len(line))
	}

	serverSecret := "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211"
	line = "SERVER_TRAFFIC_SECRET_0 0000 " + serverSecret + "\n"
	if _, err := kc.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}

	cs, ss := kc.secrets()
	wantClient, _ := hex.DecodeString(clientSecret)
	wantServer, _ := hex.DecodeString(serverSecret)
	if string(cs) != string(wantClient) {
		t.Fatalf("client secret mismatch")
	}
	if string(ss) != string(wantServer) {
		t.Fatalf("server secret mismatch")
	}
}

func TestKeyCaptureSecretsReturnsCopies(t *testing.T) {
	kc := &KeyCapture{
		clientSecret: []byte{1, 2, 3},
		serverSecret: []byte{4, 5, 6},
	}
	cs, ss := kc.secrets()
	cs[0] = 0xFF
	ss[0] = 0xFF
	if kc.clientSecret[0] == 0xFF {
		t.Fatal("secrets() returned a reference, not a copy")
	}
	if kc.serverSecret[0] == 0xFF {
		t.Fatal("secrets() returned a reference, not a copy")
	}
}

func TestKeyCaptureClear(t *testing.T) {
	rawClient := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	rawServer := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	kc := &KeyCapture{
		clientSecret: rawClient,
		serverSecret: rawServer,
	}
	kc.Clear()
	for i, b := range rawClient {
		if b != 0 {
			t.Fatalf("clientSecret byte %d not zeroed after Clear: %02x", i, b)
		}
	}
	for i, b := range rawServer {
		if b != 0 {
			t.Fatalf("serverSecret byte %d not zeroed after Clear: %02x", i, b)
		}
	}
	if cs, ss := kc.secrets(); cs != nil || ss != nil {
		t.Fatalf("expected secrets() to return nil after Clear, got (%v, %v)", cs, ss)
	}
	// Idempotent second call must not panic.
	kc.Clear()
}

func TestKeyCaptureChainOriginalWriter(t *testing.T) {
	var written []byte
	original := &testWriter{onWrite: func(p []byte) (int, error) {
		written = append(written, p...)
		return len(p), nil
	}}

	kc := NewKeyCapture(nil)
	kc.WrapKeyLogWriter(original)
	data := []byte("SOME_OTHER_LINE abc 123\n")
	n, err := kc.Write(data)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(data) {
		t.Fatalf("Write returned %d, want %d", n, len(data))
	}
	if string(written) != string(data) {
		t.Fatalf("original writer received %q, want %q", written, data)
	}
}

type testWriter struct {
	onWrite func([]byte) (int, error)
}

func (w *testWriter) Write(p []byte) (int, error) {
	return w.onWrite(p)
}

func TestSetupKeyCapture_NilConfig(t *testing.T) {
	c, kc := setupKeyCapture(nil)
	if c != nil || kc != nil {
		t.Fatal("expected nil returns for nil config")
	}
}

func TestTlsKeysZero(t *testing.T) {
	keys := &tlsKeys{
		txKey:    []byte{1, 2, 3},
		txIV:     []byte{4, 5, 6},
		rxKey:    []byte{7, 8, 9},
		rxIV:     []byte{10, 11, 12},
		txSecret: []byte{13, 14, 15},
		rxSecret: []byte{16, 17, 18},
	}
	keys.zero()
	checkAllZero := func(name string, b []byte) {
		for i, v := range b {
			if v != 0 {
				t.Fatalf("%s byte %d not zeroed: %02x", name, i, v)
			}
		}
	}
	checkAllZero("txKey", keys.txKey)
	checkAllZero("txIV", keys.txIV)
	checkAllZero("rxKey", keys.rxKey)
	checkAllZero("rxIV", keys.rxIV)
	checkAllZero("txSecret", keys.txSecret)
	checkAllZero("rxSecret", keys.rxSecret)
}

func TestIsKTLSCipherSuiteSupported(t *testing.T) {
	supported := []uint16{0x1301, 0x1302, 0x1303}
	for _, s := range supported {
		if !isKTLSCipherSuiteSupported(s) {
			t.Fatalf("expected TLS 1.3 cipher suite 0x%04x to be supported", s)
		}
	}
	unsupported := []uint16{
		0x0000, 0x002f, 0x1304, 0xFFFF,
		0xc02f, 0xc030, 0xcca8, 0xc02b, 0xc02c, 0xcca9,
	}
	for _, s := range unsupported {
		if isKTLSCipherSuiteSupported(s) {
			t.Fatalf("expected cipher suite 0x%04x to be unsupported", s)
		}
	}
}

func TestKtlsKeyLen(t *testing.T) {
	tests := []struct {
		suite   uint16
		wantLen int
		wantOK  bool
	}{
		{0x1301, 16, true},
		{0x1302, 32, true},
		{0x1303, 32, true},
		{0xc02f, 0, false},
		{0xc030, 0, false},
		{0xFFFF, 0, false},
	}
	for _, tc := range tests {
		kl, ok := ktlsKeyLen(tc.suite)
		if ok != tc.wantOK || kl != tc.wantLen {
			t.Fatalf("ktlsKeyLen(0x%04x): got (%d, %v), want (%d, %v)", tc.suite, kl, ok, tc.wantLen, tc.wantOK)
		}
	}
}

func TestSetKTLSCryptoInfo_InvalidIVAndSeqLength(t *testing.T) {
	key := make([]byte, 16)
	if err := setKTLSCryptoInfo(-1, TLS_TX, TLS_1_3_VERSION, 0x1301, key, make([]byte, 8), make([]byte, 8)); err == nil {
		t.Fatal("expected error for 8-byte IV")
	}
	if err := setKTLSCryptoInfo(-1, TLS_TX, TLS_1_3_VERSION, 0x1301, key, make([]byte, 16), make([]byte, 8)); err == nil {
		t.Fatal("expected error for 16-byte IV")
	}
	if err := setKTLSCryptoInfo(-1, TLS_TX, TLS_1_3_VERSION, 0x1301, key, make([]byte, 12), make([]byte, 4)); err == nil {
		t.Fatal("expected error for 4-byte RecSeq")
	}
}

func TestSetKTLSCryptoInfo_InvalidKeyLength(t *testing.T) {
	if err := setKTLSCryptoInfo(-1, TLS_TX, TLS_1_3_VERSION, 0x1301, make([]byte, 8), make([]byte, 12), make([]byte, 8)); err == nil {
		t.Fatal("expected error for invalid key length")
	}
}

func TestSetKTLSCryptoInfo_UnsupportedCipherSuite(t *testing.T) {
	if err := setKTLSCryptoInfo(-1, TLS_TX, TLS_1_3_VERSION, 0xFFFF, make([]byte, 32), make([]byte, 12), make([]byte, 8)); err == nil {
		t.Fatal("expected error for unsupported cipher suite")
	}
}

func TestCryptoInfoStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(cryptoInfoAESGCM128{}); got != 40 {
		t.Fatalf("cryptoInfoAESGCM128 size: got %d, want 40", got)
	}
	if got := unsafe.Sizeof(cryptoInfoAESGCM256{}); got != 56 {
		t.Fatalf("cryptoInfoAESGCM256 size: got %d, want 56", got)
	}
	if got := unsafe.Sizeof(cryptoInfoChaCha20Poly1305{}); got != 56 {
		t.Fatalf("cryptoInfoChaCha20Poly1305 size: got %d, want 56", got)
	}
}
