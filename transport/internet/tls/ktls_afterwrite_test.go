//go:build linux

package tls

import (
	"bytes"
	"crypto"
	"crypto/hkdf"
	"encoding/binary"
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
	h := newKTLSKeyUpdateHandler(nil, 0x1301, false, secret, secret)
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

	// Next write rotates pre-write (resetting rotationFailures to 0) and then sends "ok" (1 record under the new key).
	n, err = st.Write([]byte("ok"))
	if err != nil || n != 2 {
		t.Fatalf("expected (2, nil) on recovered rotation, got (%d, %v)", n, err)
	}
	if got := h.rotationFailures.Load(); got != 0 {
		t.Fatalf("expected rotationFailures reset to 0, got %d", got)
	}
	if got := h.writeRecords.Load(); got != 1 {
		t.Fatalf("expected writeRecords=1 for post-rotation write, got %d", got)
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
	h.isClient = true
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
	// record accounting: chunk1 (1) was reset to 0 on KeyUpdate(1) TX rotation,
	// followed by chunk2 (4096B = 1 record) under the new TX key.
	if gotRec := h.writeRecords.Load(); gotRec != 1 {
		t.Fatalf("writeRecords = %d, want 1", gotRec)
	}
}

func TestKTLSStateWithTXLock_PartialWriteWithErrorDoesNotRotate(t *testing.T) {
	st, _, h, closes := newTestKTLSState(t)

	var sendCalls, setCalls atomic.Int32
	h.sendRecordFn = func(byte, []byte) (bool, error) {
		sendCalls.Add(1)
		return true, nil
	}
	h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error {
		setCalls.Add(1)
		return nil
	}
	h.writeRecords.Store(keyUpdateThreshold - 1)

	n, err := st.WithTXLock(func(*net.TCPConn) (int64, error) {
		return maxRecordPayload, unix.EPIPE
	})
	if n != maxRecordPayload || !errors.Is(err, unix.EPIPE) {
		t.Fatalf("WithTXLock partial+err = (%d, %v), want (%d, EPIPE)", n, err, maxRecordPayload)
	}
	if sendCalls.Load() != 0 || setCalls.Load() != 0 {
		t.Fatalf("must not attempt TX rotation on err!=nil (sendCalls=%d setCalls=%d)", sendCalls.Load(), setCalls.Load())
	}
	if got := h.writeRecords.Load(); got != keyUpdateThreshold {
		t.Fatalf("writeRecords = %d, want %d", got, keyUpdateThreshold)
	}
	if h.txUnreconciledBytes != maxRecordPayload {
		t.Fatalf("txUnreconciledBytes = %d, want %d", h.txUnreconciledBytes, maxRecordPayload)
	}
	if h.txBroken.Load() || closes.Load() != 0 {
		t.Fatalf("unexpected txBroken=%v closes=%d", h.txBroken.Load(), closes.Load())
	}

	// Next WithTXLock rotates pre-write before invoking fn.
	var seq []string
	h.sendRecordFn = func(byte, []byte) (bool, error) {
		seq = append(seq, "SEND_KU")
		return true, nil
	}
	h.setCryptoInfoFn = func(dir int, _ uint16, _ uint16, _, _, _ []byte) error {
		if dir == TLS_TX {
			seq = append(seq, "SET_TX")
		}
		return nil
	}
	h.rotationFailures.Store(2)
	n, err = st.WithTXLock(func(*net.TCPConn) (int64, error) {
		seq = append(seq, "FN")
		return 10, nil
	})
	if err != nil || n != 10 {
		t.Fatalf("subsequent WithTXLock = (%d, %v), want (10, nil)", n, err)
	}
	if len(seq) != 3 || seq[0] != "SEND_KU" || seq[1] != "SET_TX" || seq[2] != "FN" {
		t.Fatalf("unexpected pre-write rotation order: %v", seq)
	}
	if h.rotationFailures.Load() != 0 {
		t.Fatalf("rotationFailures = %d, want 0", h.rotationFailures.Load())
	}
	if got := h.writeRecords.Load(); got != 1 {
		t.Fatalf("writeRecords = %d, want 1", got)
	}
}

func TestRotateTXLocked_ResetsRotationFailuresOnInitiateAndPeerKeyUpdate(t *testing.T) {
	st, _, h, _ := newTestKTLSState(t)
	h.sendRecordFn = func(byte, []byte) (bool, error) { return true, nil }
	h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error { return nil }

	h.rotationFailures.Store(2)
	if err := h.InitiateUpdate(); err != nil {
		t.Fatalf("InitiateUpdate: %v", err)
	}
	if got := h.rotationFailures.Load(); got != 0 {
		t.Fatalf("rotationFailures after InitiateUpdate = %d, want 0", got)
	}

	h.rotationFailures.Store(2)
	h.recvRecordFn = func(dst []byte) (byte, int, error) {
		msg := []byte{typeKeyUpdate, 0, 0, 1, 1}
		copy(dst, msg)
		return recordTypeHandshake, len(msg), nil
	}
	if err := h.Handle(); err != nil {
		t.Fatalf("Handle KeyUpdate(1): %v", err)
	}
	if got := h.rotationFailures.Load(); got != 0 {
		t.Fatalf("rotationFailures after peer KeyUpdate(1) = %d, want 0", got)
	}
	_ = st.Close(true)
}

func TestReadKTLSTXRecSeq_AllSuitesAndZeroing(t *testing.T) {
	wantSeq := uint64(0x0102030405060708)

	t.Run("AES-128-GCM", func(t *testing.T) {
		var captured []byte
		got, err := readKTLSTXRecSeq(0x1301, func(buf []byte) (int, error) {
			captured = buf
			var info cryptoInfoAESGCM128
			info.Version = TLS_1_3_VERSION
			info.CipherType = TLS_CIPHER_AES_GCM_128
			for i := range info.Key {
				info.Key[i] = 0xAA
			}
			for i := range info.IV {
				info.IV[i] = 0xBB
			}
			for i := range info.Salt {
				info.Salt[i] = 0xCC
			}
			binary.BigEndian.PutUint64(info.RecSeq[:], wantSeq)
			src := unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
			n := copy(buf, src)
			return n, nil
		})
		if err != nil || got != wantSeq {
			t.Fatalf("AES-128-GCM readKTLSTXRecSeq = (0x%x, %v), want (0x%x, nil)", got, err, wantSeq)
		}
		for i, b := range captured {
			if b != 0 {
				t.Fatalf("AES-128-GCM scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}
	})

	t.Run("AES-256-GCM", func(t *testing.T) {
		var captured []byte
		got, err := readKTLSTXRecSeq(0x1302, func(buf []byte) (int, error) {
			captured = buf
			var info cryptoInfoAESGCM256
			info.Version = TLS_1_3_VERSION
			info.CipherType = TLS_CIPHER_AES_GCM_256
			for i := range info.Key {
				info.Key[i] = 0x55
			}
			for i := range info.IV {
				info.IV[i] = 0x66
			}
			for i := range info.Salt {
				info.Salt[i] = 0x77
			}
			binary.BigEndian.PutUint64(info.RecSeq[:], wantSeq)
			src := unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
			return copy(buf, src), nil
		})
		if err != nil || got != wantSeq {
			t.Fatalf("AES-256-GCM readKTLSTXRecSeq = (0x%x, %v), want (0x%x, nil)", got, err, wantSeq)
		}
		for i, b := range captured {
			if b != 0 {
				t.Fatalf("AES-256-GCM scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}
	})

	t.Run("ChaCha20-Poly1305", func(t *testing.T) {
		var captured []byte
		got, err := readKTLSTXRecSeq(0x1303, func(buf []byte) (int, error) {
			captured = buf
			var info cryptoInfoChaCha20Poly1305
			info.Version = TLS_1_3_VERSION
			info.CipherType = TLS_CIPHER_CHACHA20_POLY1305
			for i := range info.Key {
				info.Key[i] = 0x99
			}
			for i := range info.IV {
				info.IV[i] = 0x88
			}
			binary.BigEndian.PutUint64(info.RecSeq[:], wantSeq)
			src := unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
			return copy(buf, src), nil
		})
		if err != nil || got != wantSeq {
			t.Fatalf("ChaCha20 readKTLSTXRecSeq = (0x%x, %v), want (0x%x, nil)", got, err, wantSeq)
		}
		for i, b := range captured {
			if b != 0 {
				t.Fatalf("ChaCha20 scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}
	})

	t.Run("error_and_mismatch_paths_zero_scratch", func(t *testing.T) {
		// 1. getsockopt error after writing partial secret bytes
		var capErr []byte
		if _, err := readKTLSTXRecSeq(0x1301, func(buf []byte) (int, error) {
			capErr = buf
			for i := range buf {
				buf[i] = 0xEE
			}
			return 0, unix.ENOPROTOOPT
		}); !errors.Is(err, unix.ENOPROTOOPT) {
			t.Fatalf("expected ENOPROTOOPT, got %v", err)
		}
		for i, b := range capErr {
			if b != 0 {
				t.Fatalf("error-path scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}

		// 2. short length
		var capShort []byte
		if _, err := readKTLSTXRecSeq(0x1301, func(buf []byte) (int, error) {
			capShort = buf
			for i := range buf {
				buf[i] = 0xDD
			}
			return len(buf) - 1, nil
		}); err == nil {
			t.Fatal("expected error on short getsockopt length")
		}
		for i, b := range capShort {
			if b != 0 {
				t.Fatalf("short-path scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}

		// 2b. oversized length
		var capLong []byte
		if _, err := readKTLSTXRecSeq(0x1301, func(buf []byte) (int, error) {
			capLong = buf
			for i := range buf {
				buf[i] = 0xCC
			}
			return len(buf) + 4, nil
		}); err == nil {
			t.Fatal("expected error on oversized getsockopt length")
		}
		for i, b := range capLong {
			if b != 0 {
				t.Fatalf("oversized-path scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}

		// 3. mismatched header (wrong cipher)
		var capMismatch []byte
		if _, err := readKTLSTXRecSeq(0x1301, func(buf []byte) (int, error) {
			capMismatch = buf
			for i := range buf {
				buf[i] = 0xFF
			}
			binary.NativeEndian.PutUint16(buf[0:2], TLS_1_3_VERSION)
			binary.NativeEndian.PutUint16(buf[2:4], TLS_CIPHER_AES_GCM_256)
			return len(buf), nil
		}); err == nil {
			t.Fatal("expected error on mismatched cipher header")
		}
		for i, b := range capMismatch {
			if b != 0 {
				t.Fatalf("mismatch-path scratch byte %d not zeroed: 0x%02x", i, b)
			}
		}

		// 4. unsupported suite
		if _, err := readKTLSTXRecSeq(0xFFFF, func([]byte) (int, error) {
			t.Fatal("getsockoptFn must not run for unsupported suite")
			return 0, nil
		}); err == nil {
			t.Fatal("expected error for unsupported suite")
		}
	})
}

func TestKTLSStateAfterWrite_ReconcilesKernelTXRecSeq(t *testing.T) {
	t.Run("high_kernel_rec_seq_on_byte_bound_triggers_rotation", func(t *testing.T) {
		st, _, h, _ := newTestKTLSState(t)

		var queries, rotations atomic.Int32
		h.getTXRecSeqFn = func() (uint64, error) {
			if h.txMu.TryLock() {
				h.txMu.Unlock()
				t.Error("txMu must be held during kernel rec_seq query")
			}
			queries.Add(1)
			return keyUpdateThreshold + 42, nil
		}
		h.sendRecordFn = func(byte, []byte) (bool, error) { return true, nil }
		h.setCryptoInfoFn = func(dir int, _ uint16, _ uint16, _, _, seq []byte) error {
			if dir == TLS_TX {
				rotations.Add(1)
				for i, b := range seq {
					if b != 0 {
						t.Errorf("expected zeroSeq on TX rotation, seq[%d]=%d", i, b)
					}
				}
			}
			return nil
		}

		// Small write under keyUpdateThreshold bytes must not query getsockopt.
		if _, err := st.WithTXLock(func(*net.TCPConn) (int64, error) {
			return 64 * 1024, nil
		}); err != nil {
			t.Fatalf("small WithTXLock: %v", err)
		}
		if queries.Load() != 0 {
			t.Fatalf("expected 0 queries before byte bound, got %d", queries.Load())
		}

		// Writing remaining >= keyUpdateThreshold - total bytes triggers reconciliation against kernel rec_seq >= threshold.
		needBytes := int64(keyUpdateThreshold) - int64(h.writeRecords.Load())
		n, err := st.WithTXLock(func(*net.TCPConn) (int64, error) {
			return needBytes, nil
		})
		if err != nil || n != needBytes {
			t.Fatalf("WithTXLock = (%d, %v)", n, err)
		}
		if queries.Load() != 1 || rotations.Load() != 1 {
			t.Fatalf("queries=%d rotations=%d, want 1 and 1", queries.Load(), rotations.Load())
		}
		if got := h.writeRecords.Load(); got != 0 {
			t.Fatalf("writeRecords after rotation = %d, want 0", got)
		}
		if h.txUnreconciledBytes != 0 {
			t.Fatalf("txUnreconciledBytes not reset: %d", h.txUnreconciledBytes)
		}
	})

	t.Run("byte_bound_fallback_on_error_and_monotonicity", func(t *testing.T) {
		st, _, h, _ := newTestKTLSState(t)

		var queryCount atomic.Int32
		h.getTXRecSeqFn = func() (uint64, error) {
			c := queryCount.Add(1)
			switch c {
			case 1:
				return 0, unix.ENOPROTOOPT // error -> fall back to estimate
			case 2:
				return 10, nil // smaller than estimate -> do not move backward
			default:
				return 5000, nil // larger than estimate -> adopt kernel seq
			}
		}

		// 1st bound crossing: ENOPROTOOPT keeps local record estimate.
		need := int64(keyUpdateThreshold)
		if _, err := st.WithTXLock(func(*net.TCPConn) (int64, error) { return need, nil }); err != nil {
			t.Fatalf("1st WithTXLock: %v", err)
		}
		want1 := uint64(need-1)/maxRecordPayload + 1
		if queryCount.Load() != 1 || h.writeRecords.Load() != want1 {
			t.Fatalf("after 1st bound: queries=%d records=%d (want %d)", queryCount.Load(), h.writeRecords.Load(), want1)
		}

		// 2nd bound crossing: smaller kernel seq must not move writeRecords backward.
		need2 := int64(keyUpdateThreshold - want1)
		if _, err := st.WithTXLock(func(*net.TCPConn) (int64, error) { return need2, nil }); err != nil {
			t.Fatalf("2nd WithTXLock: %v", err)
		}
		want2 := want1 + uint64(need2-1)/maxRecordPayload + 1
		if queryCount.Load() != 2 || h.writeRecords.Load() != want2 {
			t.Fatalf("after 2nd bound: queries=%d records=%d (want %d)", queryCount.Load(), h.writeRecords.Load(), want2)
		}

		// 3rd bound crossing: larger kernel seq updates writeRecords.
		need3 := int64(keyUpdateThreshold - want2)
		if _, err := st.WithTXLock(func(*net.TCPConn) (int64, error) { return need3, nil }); err != nil {
			t.Fatalf("3rd WithTXLock: %v", err)
		}
		if queryCount.Load() != 3 || h.writeRecords.Load() != 5000 {
			t.Fatalf("after 3rd bound: queries=%d records=%d, want 3 and 5000", queryCount.Load(), h.writeRecords.Load())
		}
	})
}

func TestKTLSState_CloseWritePreservesRXDuringPeerKeyUpdateRequested(t *testing.T) {
	t.Run("half_closed_tx_skips_keyupdate_response_and_keeps_rx_open", func(t *testing.T) {
		st, peer, h, _ := newTestKTLSState(t)

		var sendCalls int
		var txCryptoCalls int
		var rxCryptoCalls int
		h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
			sendCalls++
			if recordType != recordTypeAlert || !bytes.Equal(data, []byte{alertLevelWarning, alertCloseNotify}) {
				t.Fatalf("unexpected control record after CloseWrite: type=%d data=%x", recordType, data)
			}
			return true, nil
		}
		h.setCryptoInfoFn = func(dir int, _ uint16, _ uint16, _, _, _ []byte) error {
			switch dir {
			case TLS_TX:
				txCryptoCalls++
			case TLS_RX:
				rxCryptoCalls++
			}
			return nil
		}

		// Step 1: CloseWrite sends close_notify once and enters txHalfClosed.
		if err := st.CloseWrite(false); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		if !h.txHalfClosed.Load() || h.txBroken.Load() {
			t.Fatalf("expected txHalfClosed=true txBroken=false, got half=%v broken=%v", h.txHalfClosed.Load(), h.txBroken.Load())
		}
		if sendCalls != 1 {
			t.Fatalf("sendCalls = %d, want 1", sendCalls)
		}

		// (a) Subsequent TX operations fail closed with net.ErrClosed / error.
		if _, err := st.Write([]byte("after-fin")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after CloseWrite = %v, want net.ErrClosed", err)
		}
		if _, err := st.WithTXLock(func(*net.TCPConn) (int64, error) {
			t.Fatal("WithTXLock callback must not run after CloseWrite")
			return 0, nil
		}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WithTXLock after CloseWrite = %v, want net.ErrClosed", err)
		}
		if err := h.InitiateUpdate(); err == nil {
			t.Fatal("expected InitiateUpdate error after CloseWrite")
		}

		// (b) Peer sends KeyUpdate(update_requested=1) followed by application data on open RX.
		readStep := 0
		h.recvRecordFn = func(buf []byte) (byte, int, error) {
			readStep++
			if readStep == 1 {
				msg := []byte{typeKeyUpdate, 0, 0, 1, 1}
				copy(buf, msg)
				return recordTypeHandshake, len(msg), nil
			}
			return 0, 0, unix.EAGAIN
		}
		if _, err := peer.Write([]byte("uplink-after-half-close")); err != nil {
			t.Fatalf("peer.Write: %v", err)
		}
		rxCalls := 0
		out := make([]byte, 64)
		n, err := st.readWith(out, func(dst []byte) (int, error) {
			rxCalls++
			if rxCalls == 1 {
				return 0, unix.EIO // control record pending (KeyUpdate(1))
			}
			return st.tcpConn.Read(dst)
		})
		if err != nil || string(out[:n]) != "uplink-after-half-close" {
			t.Fatalf("st.readWith = (%q, %v), want (%q, nil)", string(out[:n]), err, "uplink-after-half-close")
		}
		if rxCryptoCalls != 1 || txCryptoCalls != 0 || sendCalls != 1 {
			t.Fatalf("unexpected rotations/sends: rx=%d tx=%d sends=%d, want 1/0/1", rxCryptoCalls, txCryptoCalls, sendCalls)
		}

		// (c) Subsequent Close must NOT send a duplicate close_notify.
		if err := st.Close(false); err != nil {
			t.Fatalf("st.Close: %v", err)
		}
		if sendCalls != 1 {
			t.Fatalf("expected no duplicate close_notify on Close, got sendCalls=%d", sendCalls)
		}
	})

	t.Run("tx_broken_still_rejects_peer_keyupdate_requested", func(t *testing.T) {
		st, _, h, _ := newTestKTLSState(t)
		h.txBroken.Store(true)
		var rxCryptoCalls int
		h.setCryptoInfoFn = func(dir int, _ uint16, _ uint16, _, _, _ []byte) error {
			if dir == TLS_RX {
				rxCryptoCalls++
			}
			return nil
		}
		h.recvRecordFn = func(buf []byte) (byte, int, error) {
			msg := []byte{typeKeyUpdate, 0, 0, 1, 1}
			copy(buf, msg)
			return recordTypeHandshake, len(msg), nil
		}
		if _, err := st.readWith(make([]byte, 16), func([]byte) (int, error) {
			return 0, unix.EIO
		}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed when txBroken, got %v", err)
		}
		if rxCryptoCalls != 1 {
			t.Fatalf("expected RX rotation before txBroken rejection, got %d", rxCryptoCalls)
		}
	})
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
	mustHex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("hex.DecodeString: %v", err)
		}
		return b
	}
	rfcExpand := func(h crypto.Hash, secret []byte, label string, length int) []byte {
		t.Helper()
		fullLabel := "tls13 " + label
		info := make([]byte, 0, 2+1+len(fullLabel)+1)
		info = append(info, byte(length>>8), byte(length), byte(len(fullLabel)))
		info = append(info, fullLabel...)
		info = append(info, 0)
		out, err := hkdf.Expand(h.New, secret, string(info), length)
		if err != nil {
			t.Fatalf("hkdf.Expand(%s): %v", label, err)
		}
		return out
	}

	// RFC 8448 §3 application traffic secrets (TLS_AES_128_GCM_SHA256).
	rfcCliSecret := mustHex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5")
	rfcCliKey := mustHex("17422dda596ed5d9acd890e3c63f5051")
	rfcCliIV := mustHex("5b78923dee08579033e523d9")
	rfcSrvSecret := mustHex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
	rfcSrvKey := mustHex("9f02283b6c9c07efc26bb9f2ac92e356")
	rfcSrvIV := mustHex("cf782b88dd83549aadf1e984")

	cliSecret48 := make([]byte, 48)
	srvSecret48 := make([]byte, 48)
	for i := range 48 {
		cliSecret48[i] = byte(i + 1)
		srvSecret48[i] = byte(0x80 + i)
	}
	cliSecret32 := make([]byte, 32)
	srvSecret32 := make([]byte, 32)
	for i := range 32 {
		cliSecret32[i] = byte(0x20 + i)
		srvSecret32[i] = byte(0xA0 + i)
	}

	tests := []struct {
		name      string
		suite     uint16
		hash      crypto.Hash
		isClient  bool
		cliSecret []byte
		srvSecret []byte
		wantTxKey []byte
		wantTxIV  []byte
		wantRxKey []byte
		wantRxIV  []byte
		wantLen   int
	}{
		{
			name:      "AES-128-GCM client (RFC 8448 §3)",
			suite:     0x1301,
			hash:      crypto.SHA256,
			isClient:  true,
			cliSecret: rfcCliSecret,
			srvSecret: rfcSrvSecret,
			wantTxKey: rfcCliKey,
			wantTxIV:  rfcCliIV,
			wantRxKey: rfcSrvKey,
			wantRxIV:  rfcSrvIV,
			wantLen:   16,
		},
		{
			name:      "AES-128-GCM server swap (RFC 8448 §3)",
			suite:     0x1301,
			hash:      crypto.SHA256,
			isClient:  false,
			cliSecret: rfcCliSecret,
			srvSecret: rfcSrvSecret,
			wantTxKey: rfcSrvKey,
			wantTxIV:  rfcSrvIV,
			wantRxKey: rfcCliKey,
			wantRxIV:  rfcCliIV,
			wantLen:   16,
		},
		{
			name:      "AES-256-GCM-SHA384 client (48B secret)",
			suite:     0x1302,
			hash:      crypto.SHA384,
			isClient:  true,
			cliSecret: cliSecret48,
			srvSecret: srvSecret48,
			wantTxKey: rfcExpand(crypto.SHA384, cliSecret48, "key", 32),
			wantTxIV:  rfcExpand(crypto.SHA384, cliSecret48, "iv", 12),
			wantRxKey: rfcExpand(crypto.SHA384, srvSecret48, "key", 32),
			wantRxIV:  rfcExpand(crypto.SHA384, srvSecret48, "iv", 12),
			wantLen:   32,
		},
		{
			name:      "AES-256-GCM-SHA384 server swap (48B secret)",
			suite:     0x1302,
			hash:      crypto.SHA384,
			isClient:  false,
			cliSecret: cliSecret48,
			srvSecret: srvSecret48,
			wantTxKey: rfcExpand(crypto.SHA384, srvSecret48, "key", 32),
			wantTxIV:  rfcExpand(crypto.SHA384, srvSecret48, "iv", 12),
			wantRxKey: rfcExpand(crypto.SHA384, cliSecret48, "key", 32),
			wantRxIV:  rfcExpand(crypto.SHA384, cliSecret48, "iv", 12),
			wantLen:   32,
		},
		{
			name:      "CHACHA20-POLY1305-SHA256 client",
			suite:     0x1303,
			hash:      crypto.SHA256,
			isClient:  true,
			cliSecret: cliSecret32,
			srvSecret: srvSecret32,
			wantTxKey: rfcExpand(crypto.SHA256, cliSecret32, "key", 32),
			wantTxIV:  rfcExpand(crypto.SHA256, cliSecret32, "iv", 12),
			wantRxKey: rfcExpand(crypto.SHA256, srvSecret32, "key", 32),
			wantRxIV:  rfcExpand(crypto.SHA256, srvSecret32, "iv", 12),
			wantLen:   32,
		},
		{
			name:      "CHACHA20-POLY1305-SHA256 server swap",
			suite:     0x1303,
			hash:      crypto.SHA256,
			isClient:  false,
			cliSecret: cliSecret32,
			srvSecret: srvSecret32,
			wantTxKey: rfcExpand(crypto.SHA256, srvSecret32, "key", 32),
			wantTxIV:  rfcExpand(crypto.SHA256, srvSecret32, "iv", 12),
			wantRxKey: rfcExpand(crypto.SHA256, cliSecret32, "key", 32),
			wantRxIV:  rfcExpand(crypto.SHA256, cliSecret32, "iv", 12),
			wantLen:   32,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			capture := &KeyCapture{
				clientSecret: append([]byte(nil), tc.cliSecret...),
				serverSecret: append([]byte(nil), tc.srvSecret...),
			}
			keys, err := deriveKeysFromCapture(capture, tc.suite, tc.isClient)
			if err != nil {
				t.Fatalf("deriveKeysFromCapture failed: %v", err)
			}
			defer keys.zero()
			if len(keys.txKey) != tc.wantLen || len(keys.rxKey) != tc.wantLen {
				t.Fatalf("key lengths (%d, %d), want (%d, %d)", len(keys.txKey), len(keys.rxKey), tc.wantLen, tc.wantLen)
			}
			if !bytes.Equal(keys.txKey, tc.wantTxKey) || !bytes.Equal(keys.txIV, tc.wantTxIV) {
				t.Fatalf("tx key/iv mismatch: got (%x, %x), want (%x, %x)", keys.txKey, keys.txIV, tc.wantTxKey, tc.wantTxIV)
			}
			if !bytes.Equal(keys.rxKey, tc.wantRxKey) || !bytes.Equal(keys.rxIV, tc.wantRxIV) {
				t.Fatalf("rx key/iv mismatch: got (%x, %x), want (%x, %x)", keys.rxKey, keys.rxIV, tc.wantRxKey, tc.wantRxIV)
			}
			// Verify RFC 8446 §7.2 "traffic upd" next-generation traffic secret vector.
			gotUpd, err := expandLabel(tc.hash, keys.txSecret, "traffic upd", nil, tc.hash.Size())
			if err != nil {
				t.Fatalf("expandLabel traffic upd: %v", err)
			}
			wantUpd := rfcExpand(tc.hash, keys.txSecret, "traffic upd", tc.hash.Size())
			if !bytes.Equal(gotUpd, wantUpd) {
				t.Fatalf("traffic upd mismatch: got %x, want %x", gotUpd, wantUpd)
			}
		})
	}

	// Reject mismatched secret lengths (e.g. 32B secret for SHA-384, 48B for SHA-256).
	t.Run("rejects wrong secret lengths", func(t *testing.T) {
		bad := []struct {
			suite uint16
			cli   []byte
			srv   []byte
		}{
			{0x1302, cliSecret32, srvSecret32},
			{0x1302, cliSecret32, srvSecret48},
			{0x1302, cliSecret48, srvSecret32},
			{0x1301, cliSecret48, srvSecret48},
			{0x1303, cliSecret48, srvSecret32},
		}
		for _, tc := range bad {
			kc := &KeyCapture{clientSecret: tc.cli, serverSecret: tc.srv}
			if _, err := deriveKeysFromCapture(kc, tc.suite, false); err == nil {
				t.Fatalf("expected error for suite 0x%04x with lens (%d, %d)", tc.suite, len(tc.cli), len(tc.srv))
			}
		}
	})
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

func TestAfterWriteLockedSkipsWhenTXBroken(t *testing.T) {
	st, _, h, _ := newTestKTLSState(t)
	h.writeRecords.Store(keyUpdateThreshold)
	h.txBroken.Store(true)

	var sendCalls atomic.Int32
	h.sendRecordFn = func(byte, []byte) (bool, error) {
		sendCalls.Add(1)
		return false, errors.New("unexpected sendmsg after txBroken")
	}

	h.txMu.Lock()
	err := st.afterWriteLocked(10, false)
	h.txMu.Unlock()
	if err != nil {
		t.Fatalf("afterWriteLocked when txBroken returned err=%v, want nil", err)
	}
	if got := sendCalls.Load(); got != 0 {
		t.Fatalf("sendRecordFn calls = %d, want 0", got)
	}
	if got := h.writeRecords.Load(); got != keyUpdateThreshold {
		t.Fatalf("writeRecords mutated on txBroken: got %d, want %d", got, keyUpdateThreshold)
	}
}

func TestFailClosedTXSetsRXBrokenAndRejectsRead(t *testing.T) {
	st, _, h, closes := newTestKTLSState(t)
	h.pendingPlaintext = []byte("buffered-plaintext")

	h.failClosedTX()
	if !h.rxBroken.Load() || !h.txBroken.Load() {
		t.Fatalf("expected both rxBroken and txBroken true, got rx=%v tx=%v", h.rxBroken.Load(), h.txBroken.Load())
	}
	if h.txKeyUpdatePending.Load() {
		t.Fatal("expected txKeyUpdatePending=false after failClosedTX")
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("close count = %d, want 1", got)
	}
	if _, err := st.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after failClosedTX = %v, want net.ErrClosed", err)
	}
}

func TestMarkTXKeyUpdatePendingDoesNotResurrectInTerminalStates(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakFn func(h *KTLSKeyUpdateHandler)
	}{
		{name: "closed", breakFn: func(h *KTLSKeyUpdateHandler) { h.closed.Store(true) }},
		{name: "txBroken", breakFn: func(h *KTLSKeyUpdateHandler) { h.txBroken.Store(true) }},
		{name: "txHalfClosed", breakFn: func(h *KTLSKeyUpdateHandler) { h.txHalfClosed.Store(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, h, _ := newTestKTLSState(t)
			h.txKeyUpdatePending.Store(true)
			h.sendRecordFn = func(byte, []byte) (bool, error) {
				return false, errors.New("send failed")
			}
			tc.breakFn(h)

			h.txMu.Lock()
			wireSent, err := h.rotateTXLockedMode(false)
			h.txMu.Unlock()
			if err == nil || wireSent {
				t.Fatalf("rotateTXLockedMode = (%v, %v), want (false, err)", wireSent, err)
			}
			if h.txKeyUpdatePending.Load() {
				t.Fatalf("%s: txKeyUpdatePending resurrected on !wireSent rollback", tc.name)
			}

			h.markTXKeyUpdatePending()
			if h.txKeyUpdatePending.Load() {
				t.Fatalf("%s: markTXKeyUpdatePending set pending in terminal state", tc.name)
			}
		})
	}
}
