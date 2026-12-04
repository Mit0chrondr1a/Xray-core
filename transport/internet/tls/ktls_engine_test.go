//go:build linux

package tls

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/pires/go-proxyproto"
	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/sys/unix"
)

func TestKTLSDisabledEnv(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"", false},
		{"1", false},
		{"true", false},
		{"0", true},
		{"false", true},
		{"FALSE", true},
		{"off", true},
		{" off ", true},
	}
	for _, tc := range cases {
		t.Setenv("XRAY_KTLS", tc.val)
		if got := KTLSDisabled(); got != tc.want {
			t.Fatalf("KTLSDisabled(%q): got %v, want %v", tc.val, got, tc.want)
		}
	}

	t.Setenv("XRAY_KTLS", "0")
	cfg := &gotls.Config{MinVersion: gotls.VersionTLS13}
	gotCfg, capture := setupKeyCapture(cfg)
	if gotCfg != cfg || capture != nil {
		t.Fatal("expected setupKeyCapture to skip clone/capture when XRAY_KTLS=0")
	}

	cert := generateTestCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sc := gotls.Server(c, &gotls.Config{Certificates: []gotls.Certificate{cert}})
		_ = sc.Handshake()
		_ = sc.Close()
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cc := gotls.Client(raw, &gotls.Config{InsecureSkipVerify: true})
	conn := &Conn{Conn: cc, isClient: true}
	_ = conn.HandshakeContext(context.Background())
	if st := TryEnableKTLS(conn); st.Enabled {
		t.Fatal("expected TryEnableKTLS to stay disabled when XRAY_KTLS=0")
	}
}

type fakeTCPProvider struct {
	net.Conn
	tcp *net.TCPConn
	ok  bool
}

func (f fakeTCPProvider) UnderlyingTCPConn() (*net.TCPConn, bool) {
	return f.tcp, f.ok
}

func TestUnwrapTCPConn_ProxyProto(t *testing.T) {
	if tc, ok := UnwrapTCPConn(nil); ok || tc != nil {
		t.Fatal("expected nil conn to return false")
	}
	var typedNil *net.TCPConn
	if tc, ok := UnwrapTCPConn(typedNil); ok || tc != nil {
		t.Fatal("expected typed-nil *net.TCPConn to return false")
	}
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	if tc, ok := UnwrapTCPConn(p1); ok || tc != nil {
		t.Fatal("expected net.Pipe to return false")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvCh <- c
		}
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cliTCP := cli.(*net.TCPConn)
	if got, ok := UnwrapTCPConn(cliTCP); !ok || got != cliTCP {
		t.Fatal("expected raw *net.TCPConn to unwrap directly")
	}
	if got, ok := UnwrapTCPConn(fakeTCPProvider{tcp: cliTCP, ok: true}); !ok || got != cliTCP {
		t.Fatal("expected UnderlyingTCPConn provider to unwrap")
	}

	srv := <-srvCh
	defer srv.Close()

	// Fresh unread *proxyproto.Conn must fail closed.
	pc := proxyproto.NewConn(srv)
	if tc, ok := UnwrapTCPConn(pc); ok || tc != nil {
		t.Fatal("expected unread proxyproto.Conn to fail closed")
	}

	// Send coalesced PROXY v1 header + 5-byte payload.
	if _, err := cli.Write([]byte("PROXY TCP4 203.0.113.9 198.51.100.2 12345 443\r\nHELLO")); err != nil {
		t.Fatal(err)
	}

	buf2 := make([]byte, 2)
	if _, err := io.ReadFull(pc, buf2); err != nil {
		t.Fatal(err)
	}
	// bufReader still holds "LLO" -> must fail closed.
	if tc, ok := UnwrapTCPConn(pc); ok || tc != nil {
		t.Fatal("expected partially drained proxyproto.Conn to fail closed")
	}

	buf3 := make([]byte, 3)
	if _, err := io.ReadFull(pc, buf3); err != nil {
		t.Fatal(err)
	}
	if string(buf2)+string(buf3) != "HELLO" {
		t.Fatalf("unexpected payload: %q", string(buf2)+string(buf3))
	}

	// Now bufReader is nil while RemoteAddr() preserves the PROXY source address.
	gotTCP, ok := UnwrapTCPConn(pc)
	if !ok || gotTCP != srv.(*net.TCPConn) {
		t.Fatalf("expected drained proxyproto.Conn to unwrap to underlying *net.TCPConn (ok=%v)", ok)
	}
	if !strings.HasPrefix(pc.RemoteAddr().String(), "203.0.113.9:") {
		t.Fatalf("expected PROXY RemoteAddr 203.0.113.9:..., got %s", pc.RemoteAddr())
	}
}

func TestExtractTLSRecordState_GoTLS(t *testing.T) {
	cert := generateTestCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErrCh := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer raw.Close()
		s := gotls.Server(raw, &gotls.Config{
			Certificates: []gotls.Certificate{cert},
			MinVersion:   gotls.VersionTLS13,
			MaxVersion:   gotls.VersionTLS13,
		})
		if err := s.Handshake(); err != nil {
			srvErrCh <- err
			return
		}
		// Write a post-handshake application record so client.input can be tested.
		_, err = s.Write([]byte("POST_HS_BYTES"))
		srvErrCh <- err
	}()

	rawCli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	c := gotls.Client(rawCli, &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
		MaxVersion:         gotls.VersionTLS13,
	})
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-srvErrCh; err != nil {
		t.Fatal(err)
	}

	// Read 4 bytes so crypto/tls buffers the remaining 9 bytes inside conn.input!
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if string(head) != "POST" {
		t.Fatalf("unexpected head: %q", head)
	}

	st, err := ExtractTLSRecordState(c)
	if err != nil {
		t.Fatalf("ExtractTLSRecordState failed: %v", err)
	}
	if len(st.TxSeq) != 8 || len(st.RxSeq) != 8 {
		t.Fatalf("unexpected seq lengths: tx=%d rx=%d", len(st.TxSeq), len(st.RxSeq))
	}
	if len(st.inTrafficSecret) == 0 || len(st.outTrafficSecret) == 0 {
		t.Fatal("expected non-empty traffic secrets")
	}
	if st.inputReader.Len() != 9 {
		t.Fatalf("expected inputReader.Len()==9 before drainInput, got %d", st.inputReader.Len())
	}

	drained := st.drainInput()
	if string(drained) != "_HS_BYTES" {
		t.Fatalf("unexpected drained input: %q", drained)
	}
	if st.inputReader.Len() != 0 {
		t.Fatalf("expected inputReader.Len()==0 after drainInput, got %d", st.inputReader.Len())
	}

	// Verify fail-closed checks on non-empty rawInput / hand / buffering / sendBuf.
	base := reflect.ValueOf(c).UnsafePointer()
	layout := getTLSRecordLayout(reflect.TypeOf(c).Elem())
	rawInput := (*bytes.Buffer)(unsafe.Add(base, layout.rawInputOff))
	rawInput.WriteString("unread")
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error for non-empty rawInput")
	}
	rawInput.Reset()

	hand := (*bytes.Buffer)(unsafe.Add(base, layout.handOff))
	hand.WriteByte(0x16)
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error for non-empty hand")
	}
	hand.Reset()

	bufferingPtr := (*bool)(unsafe.Add(base, layout.bufferingOff))
	*bufferingPtr = true
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error when buffering=true")
	}
	*bufferingPtr = false

	sendBufPtr := (*[]byte)(unsafe.Add(base, layout.sendBufOff))
	*sendBufPtr = []byte{1, 2, 3}
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error for non-empty sendBuf")
	}
	*sendBufPtr = nil
}

func TestExtractTLSRecordState_RealityLayout(t *testing.T) {
	rc := &goreality.Conn{}
	st, err := ExtractTLSRecordState(rc)
	if err != nil {
		t.Fatalf("ExtractTLSRecordState(&goreality.Conn{}) failed: %v", err)
	}
	if len(st.TxSeq) != 8 || len(st.RxSeq) != 8 {
		t.Fatal("expected 8-byte seq slices")
	}

	base := reflect.ValueOf(rc).UnsafePointer()
	layout := getTLSRecordLayout(reflect.TypeOf(rc).Elem())
	if !layout.rawInputPtr || !layout.hasSmallInput || !layout.handPtr {
		t.Fatalf("unexpected reality.Conn layout flags: %+v", layout)
	}

	*(*(*bytes.Buffer))(unsafe.Add(base, layout.rawInputOff)) = bytes.NewBufferString("cipher")
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on non-empty reality rawInput")
	}
	*(*(*bytes.Buffer))(unsafe.Add(base, layout.rawInputOff)) = nil

	*(*(*bytes.Buffer))(unsafe.Add(base, layout.smallInputOff)) = bytes.NewBufferString("hdr")
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on non-empty reality smallInput")
	}
	*(*(*bytes.Buffer))(unsafe.Add(base, layout.smallInputOff)) = nil

	*(*(*bytes.Buffer))(unsafe.Add(base, layout.handOff)) = bytes.NewBufferString("hs")
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on non-empty reality hand")
	}
}

func TestInstallKTLSDirections_AllOrNothing(t *testing.T) {
	t.Run("ULP error aborts before RX and TX", func(t *testing.T) {
		var order []string
		rxInstalled, err := installKTLSDirections(
			func() error { order = append(order, "ULP"); return errors.New("no ulp") },
			func() error { order = append(order, "RX"); return nil },
			func() error { order = append(order, "TX"); return nil },
		)
		if err == nil || rxInstalled || len(order) != 1 || order[0] != "ULP" {
			t.Fatalf("unexpected result: rxInstalled=%v err=%v order=%v", rxInstalled, err, order)
		}
	})

	t.Run("RX error aborts before TX", func(t *testing.T) {
		var order []string
		rxInstalled, err := installKTLSDirections(
			func() error { order = append(order, "ULP"); return nil },
			func() error { order = append(order, "RX"); return errors.New("no rx") },
			func() error { order = append(order, "TX"); return nil },
		)
		if err == nil || rxInstalled || len(order) != 2 || order[1] != "RX" {
			t.Fatalf("unexpected result: rxInstalled=%v err=%v order=%v", rxInstalled, err, order)
		}
	})

	t.Run("TX error after RX marks rxInstalled", func(t *testing.T) {
		var order []string
		rxInstalled, err := installKTLSDirections(
			func() error { order = append(order, "ULP"); return nil },
			func() error { order = append(order, "RX"); return nil },
			func() error { order = append(order, "TX"); return errors.New("tx fail") },
		)
		if err == nil || !rxInstalled || len(order) != 3 || order[2] != "TX" {
			t.Fatalf("unexpected result: rxInstalled=%v err=%v order=%v", rxInstalled, err, order)
		}
	})

	t.Run("full success", func(t *testing.T) {
		rxInstalled, err := installKTLSDirections(
			func() error { return nil },
			func() error { return nil },
			func() error { return nil },
		)
		if err != nil || !rxInstalled {
			t.Fatalf("unexpected result: rxInstalled=%v err=%v", rxInstalled, err)
		}
	})
}

func makeHandshakeMsg(msgType byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = msgType
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func newMockHandler() *KTLSKeyUpdateHandler {
	rx := make([]byte, 32)
	tx := make([]byte, 32)
	for i := range rx {
		rx[i] = byte(0x10 + i)
		tx[i] = byte(0x80 + i)
	}
	return newKTLSKeyUpdateHandler(nil, gotls.TLS_AES_128_GCM_SHA256, rx, tx)
}

func TestControlRecordPump_RFC8446(t *testing.T) {
	t.Run("close_notify alert returns io.EOF", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{1, alertCloseNotify})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	})

	t.Run("fatal alert returns error", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{2, 20}) // fatal bad_record_mac
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("expected fatal alert error, got %v", err)
		}
	})

	t.Run("clean TCP FIN returns io.EOF", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			return 0, 0, io.EOF
		}
		if err := h.Handle(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	})

	t.Run("large 4KiB NewSessionTicket skipped cleanly and coalesced with KeyUpdate", func(t *testing.T) {
		h := newMockHandler()
		origRX := append([]byte(nil), h.rxSecret...)
		origTX := append([]byte(nil), h.txSecret...)
		t1 := makeHandshakeMsg(typeNewSessionTicket, make([]byte, 4096))
		t2 := makeHandshakeMsg(typeNewSessionTicket, make([]byte, 512))
		ku := makeHandshakeMsg(typeKeyUpdate, []byte{0})

		records := []struct {
			typ byte
			msg []byte
		}{
			{recordTypeHandshake, t1},
			{recordTypeHandshake, append(append([]byte{}, t2...), ku...)},
		}
		idx := 0
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			rec := records[idx]
			idx++
			copy(dst, rec.msg)
			return rec.typ, len(rec.msg), nil
		}
		rxOps := 0
		h.setCryptoInfoFn = func(dir int, ver, suite uint16, key, iv, seq []byte) error {
			if dir != TLS_RX {
				t.Fatalf("unexpected direction %d", dir)
			}
			rxOps++
			return nil
		}
		h.sendRecordFn = func(byte, []byte) error {
			t.Fatal("KeyUpdate(0) must not send response")
			return nil
		}

		if err := h.Handle(); err != nil {
			t.Fatalf("ticket 1 failed: %v", err)
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("coalesced ticket+KeyUpdate failed: %v", err)
		}
		if rxOps != 1 {
			t.Fatalf("expected 1 RX rotation, got %d", rxOps)
		}
		if bytes.Equal(h.rxSecret, origRX) || !bytes.Equal(h.txSecret, origTX) {
			t.Fatal("expected only rxSecret to rotate")
		}
	})

	t.Run("fragmented NewSessionTicket across two records and interleaved appdata error", func(t *testing.T) {
		h := newMockHandler()
		ticket := makeHandshakeMsg(typeNewSessionTicket, make([]byte, 200))
		part1, part2 := ticket[:100], ticket[100:]
		step := 0
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			step++
			if step == 1 {
				copy(dst, part1)
				return recordTypeHandshake, len(part1), nil
			}
			copy(dst, part2)
			return recordTypeHandshake, len(part2), nil
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("fragment 1 failed: %v", err)
		}
		if len(h.handBuf) != 100 {
			t.Fatalf("expected 100 buffered handshake bytes, got %d", len(h.handBuf))
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("fragment 2 failed: %v", err)
		}
		if h.handBuf != nil {
			t.Fatal("expected handBuf to be cleared after reassembly")
		}

		// Now interleave ApplicationData mid-fragment.
		step = 0
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			step++
			if step == 1 {
				copy(dst, part1)
				return recordTypeHandshake, len(part1), nil
			}
			copy(dst, []byte("hello"))
			return recordTypeApplicationData, 5, nil
		}
		if err := h.Handle(); err != nil {
			t.Fatal(err)
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for interleaved ApplicationData during handshake fragment")
		}
	})

	t.Run("KeyUpdate(1) rotates RX, sends response, and rotates TX", func(t *testing.T) {
		h := newMockHandler()
		ku := makeHandshakeMsg(typeKeyUpdate, []byte{1})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, ku)
			return recordTypeHandshake, len(ku), nil
		}
		var order []string
		h.setCryptoInfoFn = func(dir int, ver, suite uint16, key, iv, seq []byte) error {
			if dir == TLS_RX {
				order = append(order, "RX")
			} else {
				order = append(order, "TX")
			}
			return nil
		}
		h.sendRecordFn = func(typ byte, data []byte) error {
			order = append(order, "SEND")
			if typ != recordTypeHandshake || !bytes.Equal(data, []byte{typeKeyUpdate, 0, 0, 1, 0}) {
				t.Fatalf("unexpected KeyUpdate response: typ=%d data=%x", typ, data)
			}
			return nil
		}
		if err := h.Handle(); err != nil {
			t.Fatal(err)
		}
		if strings.Join(order, ",") != "RX,SEND,TX" {
			t.Fatalf("unexpected operation order: %v", order)
		}
	})

	t.Run("invalid KeyUpdate update_requested, trailing bytes, rate limit", func(t *testing.T) {
		h := newMockHandler()
		kuInvalid := makeHandshakeMsg(typeKeyUpdate, []byte{2})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, kuInvalid)
			return recordTypeHandshake, len(kuInvalid), nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for update_requested=2")
		}

		h = newMockHandler()
		kuTrailing := append(makeHandshakeMsg(typeKeyUpdate, []byte{0}), makeHandshakeMsg(typeNewSessionTicket, []byte{1})...)
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, kuTrailing)
			return recordTypeHandshake, len(kuTrailing), nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for trailing message after KeyUpdate in same record")
		}

		h = newMockHandler()
		now := time.Unix(1000, 0)
		h.nowFn = func() time.Time { return now }
		h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error { return nil }
		kuValid := makeHandshakeMsg(typeKeyUpdate, []byte{0})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, kuValid)
			return recordTypeHandshake, len(kuValid), nil
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("first KeyUpdate failed: %v", err)
		}
		now = now.Add(50 * time.Millisecond)
		if err := h.Handle(); err == nil {
			t.Fatal("expected rate-limit failure within 100ms")
		}
		now = now.Add(60 * time.Millisecond)
		if err := h.Handle(); err != nil {
			t.Fatalf("KeyUpdate after >=100ms should succeed: %v", err)
		}
	})

	t.Run("KeyUpdate(1) EBUSY on TLS_TX fails closed with desync", func(t *testing.T) {
		h := newMockHandler()
		closed := false
		h.closeConn = func() error { closed = true; return nil }
		ku := makeHandshakeMsg(typeKeyUpdate, []byte{1})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, ku)
			return recordTypeHandshake, len(ku), nil
		}
		h.sendRecordFn = func(byte, []byte) error { return nil }
		h.setCryptoInfoFn = func(dir int, ver, suite uint16, key, iv, seq []byte) error {
			if dir == TLS_TX {
				return unix.EBUSY
			}
			return nil
		}
		err := h.Handle()
		if err == nil || !isKeyRotationDesync(err) || !errors.Is(err, unix.EBUSY) {
			t.Fatalf("expected keyRotationDesyncError wrapping EBUSY, got %v", err)
		}
		if !closed || !h.txBroken.Load() {
			t.Fatalf("expected socket close and txBroken=true (closed=%v txBroken=%v)", closed, h.txBroken.Load())
		}

		st := KTLSState{Enabled: true, TxReady: true, RxReady: true, tcpConn: &net.TCPConn{}, keyUpdateHandler: h}
		var wr, rf = 0, 0
		_ = wr
		_ = rf
		if _, werr := st.write([]byte("x"), nil, nil); !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on txBroken write, got %v", werr)
		}
	})

	t.Run("ApplicationData overflow saved and drained completely", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte("ABCDEFGHIJ"))
			return recordTypeApplicationData, 10, nil
		}
		h.rxMu.Lock()
		smallDst := make([]byte, 4)
		n, err := h.handleControlRecordLocked(smallDst)
		h.rxMu.Unlock()
		if err != nil || n != 4 || string(smallDst) != "ABCD" {
			t.Fatalf("got n=%d err=%v dst=%q", n, err, smallDst)
		}
		if string(h.pendingPlaintext) != "EFGHIJ" {
			t.Fatalf("unexpected pendingPlaintext: %q", h.pendingPlaintext)
		}

		st := KTLSState{Enabled: true, TxReady: true, RxReady: true, tcpConn: &net.TCPConn{}, keyUpdateHandler: h}
		rem := make([]byte, 6)
		rn, rerr := st.read(rem)
		if rerr != nil || rn != 6 || string(rem) != "EFGHIJ" {
			t.Fatalf("drain got n=%d err=%v rem=%q", rn, rerr, rem)
		}
		if h.pendingPlaintext != nil {
			t.Fatal("expected pendingPlaintext to be nil after full drain")
		}
	})

	t.Run("empty handshake, ChangeCipherSpec, unknown type, oversized length, Close zeroes secrets", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func([]byte) (byte, int, error) { return recordTypeHandshake, 0, nil }
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for empty handshake record")
		}
		h.recvRecordFn = func(dst []byte) (byte, int, error) { dst[0] = 1; return recordTypeChangeCipherSpec, 1, nil }
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for CCS")
		}
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			m := makeHandshakeMsg(13, []byte{1})
			copy(dst, m)
			return recordTypeHandshake, len(m), nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for unknown handshake msgType")
		}
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			var hdr [4]byte
			hdr[0] = typeNewSessionTicket
			binary.BigEndian.PutUint32(hdr[:], 0x04020000) // >64KiB
			copy(dst, hdr[:])
			return recordTypeHandshake, 4, nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for oversized handshake length")
		}

		h.pendingPlaintext = []byte("secret-tail")
		h.handBuf = []byte("secret-hand")
		rawPlain := h.pendingPlaintext
		rawHand := h.handBuf
		rawRX := h.rxSecret
		rawTX := h.txSecret
		h.markClosed()
		h.Close()
		for _, slice := range [][]byte{rawPlain, rawHand, rawRX, rawTX} {
			for i, b := range slice {
				if b != 0 {
					t.Fatalf("byte %d not zeroed on Close: %02x", i, b)
				}
			}
		}
	})
}

func TestKTLSKeyUpdate_TXMuSerialization(t *testing.T) {
	h := newMockHandler()
	inSend := make(chan struct{})
	releaseSend := make(chan struct{})

	h.sendRecordFn = func(recordType byte, data []byte) error {
		close(inSend)
		<-releaseSend
		return nil
	}
	h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error {
		if h.txMu.TryLock() {
			h.txMu.Unlock()
			return errors.New("txMu was not held during setCryptoInfo")
		}
		return nil
	}

	var wg sync.WaitGroup
	wg.Add(1)
	var initErr error
	go func() {
		defer wg.Done()
		initErr = h.InitiateUpdate()
	}()

	<-inSend
	if h.txMu.TryLock() {
		h.txMu.Unlock()
		close(releaseSend)
		t.Fatal("txMu should be held across sendRecord -> setCryptoInfo(TLS_TX)")
	}
	close(releaseSend)
	wg.Wait()
	if initErr != nil {
		t.Fatalf("InitiateUpdate failed: %v", initErr)
	}
}

type mockCoalesceWriter struct {
	calls     [][]byte
	failAt    int // 1-indexed write call to fail
	callCount int
}

func (w *mockCoalesceWriter) Write(p []byte) (int, error) {
	w.callCount++
	if w.failAt > 0 && w.callCount == w.failAt {
		return 0, errors.New("write error")
	}
	w.calls = append(w.calls, append([]byte(nil), p...))
	return len(p), nil
}

func TestWriteCoalesced(t *testing.T) {
	t.Run("empty MultiBuffer", func(t *testing.T) {
		mw := &mockCoalesceWriter{}
		if err := WriteCoalesced(mw, nil); err != nil {
			t.Fatal(err)
		}
		if len(mw.calls) != 0 {
			t.Fatalf("expected 0 writes, got %d", len(mw.calls))
		}
	})

	t.Run("single non-empty buffer", func(t *testing.T) {
		mw := &mockCoalesceWriter{}
		b0 := buf.New()
		b1 := buf.New()
		b1.WriteString("single")
		if err := WriteCoalesced(mw, buf.MultiBuffer{b0, b1}); err != nil {
			t.Fatal(err)
		}
		if len(mw.calls) != 1 || string(mw.calls[0]) != "single" {
			t.Fatalf("unexpected calls: %+v", mw.calls)
		}
	})

	t.Run("mux 4x(20+1200) coalesced into single 4880B write", func(t *testing.T) {
		mw := &mockCoalesceWriter{}
		var mb buf.MultiBuffer
		var expected []byte
		for i := range 4 {
			hdr := buf.NewWithSize(1024)
			hdrBytes := bytes.Repeat([]byte{byte('A' + i)}, 20)
			hdr.Write(hdrBytes)
			payload := buf.New()
			payBytes := bytes.Repeat([]byte{byte('a' + i)}, 1200)
			payload.Write(payBytes)
			mb = append(mb, hdr, payload)
			expected = append(expected, hdrBytes...)
			expected = append(expected, payBytes...)
		}
		if err := WriteCoalesced(mw, mb); err != nil {
			t.Fatal(err)
		}
		if len(mw.calls) != 1 || !bytes.Equal(mw.calls[0], expected) {
			t.Fatalf("expected 1 write of %d bytes, got %d writes", len(expected), len(mw.calls))
		}
	})

	t.Run("mux 4x(20+8192) split cleanly on 16384B TLS record boundary", func(t *testing.T) {
		mw := &mockCoalesceWriter{}
		var mb buf.MultiBuffer
		var expected []byte
		for i := range 4 {
			hdr := buf.NewWithSize(1024)
			hdrBytes := bytes.Repeat([]byte{byte(i + 1)}, 20)
			hdr.Write(hdrBytes)
			payload := buf.New()
			payBytes := bytes.Repeat([]byte{byte(i + 0x40)}, 8192)
			payload.Write(payBytes)
			mb = append(mb, hdr, payload)
			expected = append(expected, hdrBytes...)
			expected = append(expected, payBytes...)
		}
		if err := WriteCoalesced(mw, mb); err != nil {
			t.Fatal(err)
		}
		if len(mw.calls) != 3 {
			t.Fatalf("expected 3 writes (16384, 16384, 80), got %d", len(mw.calls))
		}
		if len(mw.calls[0]) != 16384 || len(mw.calls[1]) != 16384 || len(mw.calls[2]) != 80 {
			t.Fatalf("unexpected chunk sizes: %d, %d, %d", len(mw.calls[0]), len(mw.calls[1]), len(mw.calls[2]))
		}
		got := bytes.Join(mw.calls, nil)
		if !bytes.Equal(got, expected) {
			t.Fatal("coalesced stream content mismatch")
		}
	})

	t.Run("error mid-stream", func(t *testing.T) {
		mw := &mockCoalesceWriter{failAt: 2}
		var mb buf.MultiBuffer
		for range 3 {
			b := buf.NewWithSize(8192)
			b.Write(make([]byte, 8192))
			mb = append(mb, b)
		}
		if err := WriteCoalesced(mw, mb); err == nil {
			t.Fatal("expected write error on 2nd chunk")
		}
	})
}
