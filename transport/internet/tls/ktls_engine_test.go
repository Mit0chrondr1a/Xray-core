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
	"sync/atomic"
	"syscall"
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

	// Verify fail-closed checks on isHandshakeComplete, in.err, out.err, closeNotifySent.
	hsComplete := (*atomic.Bool)(unsafe.Add(base, layout.handshakeCompleteOff))
	hsComplete.Store(false)
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error when isHandshakeComplete=false")
	}
	hsComplete.Store(true)

	inErrPtr := (*error)(unsafe.Add(base, layout.inErrOff))
	*inErrPtr = io.EOF
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error when in.err != nil")
	}
	*inErrPtr = nil

	outErrPtr := (*error)(unsafe.Add(base, layout.outErrOff))
	*outErrPtr = errors.New("write failed")
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error when out.err != nil")
	}
	*outErrPtr = nil

	cnSentPtr := (*bool)(unsafe.Add(base, layout.closeNotifySentOff))
	*cnSentPtr = true
	if _, err := ExtractTLSRecordState(c); err == nil {
		t.Fatal("expected error when closeNotifySent=true")
	}
	*cnSentPtr = false

	if _, err := ExtractTLSRecordState(c); err != nil {
		t.Fatalf("expected ExtractTLSRecordState to succeed once restored, got %v", err)
	}
}

func TestExtractTLSRecordState_RealityLayout(t *testing.T) {
	rc := &goreality.Conn{}
	// Fresh zero-value reality.Conn has isHandshakeComplete=false -> must fail closed.
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on reality.Conn with isHandshakeComplete=false")
	}

	base := reflect.ValueOf(rc).UnsafePointer()
	layout := getTLSRecordLayout(reflect.TypeOf(rc).Elem())
	if !layout.rawInputPtr || !layout.hasSmallInput || !layout.handPtr {
		t.Fatalf("unexpected reality.Conn layout flags: %+v", layout)
	}
	(*atomic.Bool)(unsafe.Add(base, layout.handshakeCompleteOff)).Store(true)

	st, err := ExtractTLSRecordState(rc)
	if err != nil {
		t.Fatalf("ExtractTLSRecordState(&goreality.Conn{}) failed: %v", err)
	}
	if len(st.TxSeq) != 8 || len(st.RxSeq) != 8 {
		t.Fatal("expected 8-byte seq slices")
	}

	*(*error)(unsafe.Add(base, layout.inErrOff)) = io.EOF
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on reality in.err != nil")
	}
	*(*error)(unsafe.Add(base, layout.inErrOff)) = nil

	*(*error)(unsafe.Add(base, layout.outErrOff)) = errors.New("out err")
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on reality out.err != nil")
	}
	*(*error)(unsafe.Add(base, layout.outErrOff)) = nil

	*(*bool)(unsafe.Add(base, layout.closeNotifySentOff)) = true
	if _, err := ExtractTLSRecordState(rc); err == nil {
		t.Fatal("expected fail-closed on reality closeNotifySent=true")
	}
	*(*bool)(unsafe.Add(base, layout.closeNotifySentOff)) = false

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
		h.sendRecordFn = func(byte, []byte) (bool, error) {
			t.Fatal("KeyUpdate(0) must not send response")
			return false, nil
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
		h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
			order = append(order, "SEND")
			if typ != recordTypeHandshake || !bytes.Equal(data, []byte{typeKeyUpdate, 0, 0, 1, 0}) {
				t.Fatalf("unexpected KeyUpdate response: typ=%d data=%x", typ, data)
			}
			return true, nil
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
		h.sendRecordFn = func(byte, []byte) (bool, error) { return true, nil }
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
		if _, werr := st.Write([]byte("x")); !errors.Is(werr, net.ErrClosed) {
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
		rn, rerr := st.Read(rem)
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

	h.sendRecordFn = func(recordType byte, data []byte) (bool, error) {
		close(inSend)
		<-releaseSend
		return true, nil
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

type fakeRawConn struct {
	readCalls  int
	writeCalls int
	readFalse  int
	writeFalse int
}

func (f *fakeRawConn) Control(fn func(fd uintptr)) error {
	fn(99)
	return nil
}

func (f *fakeRawConn) Read(fn func(fd uintptr) bool) error {
	for {
		f.readCalls++
		if fn(99) {
			return nil
		}
		f.readFalse++
		if f.readFalse > 8 {
			return errors.New("too many read waits")
		}
	}
}

func (f *fakeRawConn) Write(fn func(fd uintptr) bool) error {
	for {
		f.writeCalls++
		if fn(99) {
			return nil
		}
		f.writeFalse++
		if f.writeFalse > 8 {
			return errors.New("too many write waits")
		}
	}
}

func TestControlRecord_EINTRLoopsWithoutParking(t *testing.T) {
	rc := &fakeRawConn{}
	recvAttempts := 0
	buf := make([]byte, 16)
	typ, n, err := recvControlRecordWith(rc, buf, func(fd int, p, oob []byte, flags int) (int, int, int, syscall.Sockaddr, error) {
		recvAttempts++
		if recvAttempts <= 2 {
			return -1, 0, 0, nil, syscall.EINTR
		}
		if recvAttempts == 3 {
			return -1, 0, 0, nil, syscall.EAGAIN
		}
		if recvAttempts == 4 {
			return -1, 0, 0, nil, syscall.EINTR
		}
		cmsg := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
		cmsg.Level = SOL_TLS
		cmsg.Type = TLS_GET_RECORD_TYPE
		cmsg.SetLen(syscall.CmsgLen(1))
		oob[syscall.CmsgLen(0)] = recordTypeAlert
		p[0], p[1] = alertLevelWarning, alertCloseNotify
		return 2, syscall.CmsgSpace(1), 0, nil, nil
	})
	if err != nil || typ != recordTypeAlert || n != 2 {
		t.Fatalf("got (typ=%d, n=%d, err=%v)", typ, n, err)
	}
	if recvAttempts != 5 {
		t.Fatalf("expected 5 recvmsg attempts, got %d", recvAttempts)
	}
	// Closure must return false ONLY for the single EAGAIN, never for EINTR.
	if rc.readFalse != 1 || rc.readCalls != 2 {
		t.Fatalf("expected readFalse=1 readCalls=2 (EINTR must not park), got readFalse=%d readCalls=%d", rc.readFalse, rc.readCalls)
	}

	sendAttempts := 0
	wireSent, err := sendControlRecordWith(rc, recordTypeHandshake, []byte{1, 2, 3, 4, 5}, func(fd int, p, oob []byte, to unix.Sockaddr, flags int) (int, error) {
		sendAttempts++
		if sendAttempts <= 2 {
			return -1, syscall.EINTR
		}
		if sendAttempts == 3 {
			return -1, syscall.EWOULDBLOCK
		}
		if sendAttempts == 4 {
			return -1, syscall.EINTR
		}
		return len(p), nil
	})
	if err != nil || !wireSent {
		t.Fatalf("got (wireSent=%v, err=%v)", wireSent, err)
	}
	if sendAttempts != 5 {
		t.Fatalf("expected 5 sendmsg attempts, got %d", sendAttempts)
	}
	if rc.writeFalse != 1 || rc.writeCalls != 2 {
		t.Fatalf("expected writeFalse=1 writeCalls=2 (EINTR must not park), got writeFalse=%d writeCalls=%d", rc.writeFalse, rc.writeCalls)
	}
}

func TestControlRecord_PartialSendAndFailClosedKeyUpdates(t *testing.T) {
	t.Run("partial sendControlRecord returns wireSent=true and fails closed in rotateTXLocked", func(t *testing.T) {
		rc := &fakeRawConn{}
		sent, err := sendControlRecordWith(rc, recordTypeHandshake, []byte{1, 2, 3, 4, 5}, func(int, []byte, []byte, unix.Sockaddr, int) (int, error) {
			return 2, nil
		})
		if !sent || !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("expected (true, ErrShortWrite) for partial send, got (%v, %v)", sent, err)
		}

		sentZero, errZero := sendControlRecordWith(rc, recordTypeHandshake, []byte{1, 2, 3, 4, 5}, func(int, []byte, []byte, unix.Sockaddr, int) (int, error) {
			return 0, nil
		})
		if sentZero || !errors.Is(errZero, io.ErrShortWrite) {
			t.Fatalf("expected (false, ErrShortWrite) for zero-byte send, got (%v, %v)", sentZero, errZero)
		}

		h := newMockHandler()
		var closed int
		h.closeConn = func() error { closed++; return nil }
		h.sendRecordFn = func(byte, []byte) (bool, error) {
			return true, io.ErrShortWrite
		}
		err = h.InitiateUpdate()
		if err == nil || !isKeyRotationDesync(err) || !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("expected desync wrapping ErrShortWrite, got %v", err)
		}
		if !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected txBroken=true and closed=1, got txBroken=%v closed=%d", h.txBroken.Load(), closed)
		}
	})

	t.Run("peer KeyUpdate(1) pre-wire TX error fails closed", func(t *testing.T) {
		h := newMockHandler()
		var closed int
		h.closeConn = func() error { closed++; return nil }
		ku := makeHandshakeMsg(typeKeyUpdate, []byte{1})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, ku)
			return recordTypeHandshake, len(ku), nil
		}
		h.setCryptoInfoFn = func(dir int, ver, suite uint16, key, iv, seq []byte) error {
			return nil
		}
		timeoutErr := errors.New("write deadline exceeded")
		h.sendRecordFn = func(byte, []byte) (bool, error) {
			return false, timeoutErr
		}
		err := h.Handle()
		if !errors.Is(err, timeoutErr) {
			t.Fatalf("expected %v, got %v", timeoutErr, err)
		}
		if !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected txBroken=true and closed=1, got txBroken=%v closed=%d", h.txBroken.Load(), closed)
		}
		st := &KTLSState{Enabled: true, TxReady: true, RxReady: true, tcpConn: &net.TCPConn{}, keyUpdateHandler: h}
		if _, werr := st.Write([]byte("plaintext")); !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on subsequent Write, got %v", werr)
		}
	})

	t.Run("rotateRXLocked failure preserves lastKeyUpdate and fails closed RX+TX", func(t *testing.T) {
		h := newMockHandler()
		var closed int
		h.closeConn = func() error { closed++; return nil }
		prev := time.Unix(1000, 0)
		h.lastKeyUpdate = prev
		h.nowFn = func() time.Time { return prev.Add(time.Second) }
		ku := makeHandshakeMsg(typeKeyUpdate, []byte{0})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, ku)
			return recordTypeHandshake, len(ku), nil
		}
		h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error {
			return unix.EBUSY
		}
		if err := h.Handle(); !errors.Is(err, unix.EBUSY) {
			t.Fatalf("expected EBUSY, got %v", err)
		}
		if !h.lastKeyUpdate.Equal(prev) {
			t.Fatalf("expected lastKeyUpdate unchanged (%v), got %v", prev, h.lastKeyUpdate)
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected rxBroken=true txBroken=true closed=1, got rx=%v tx=%v closed=%d", h.rxBroken.Load(), h.txBroken.Load(), closed)
		}
		if err := h.Handle(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on subsequent Handle, got %v", err)
		}
		st := &KTLSState{Enabled: true, TxReady: true, RxReady: true, tcpConn: &net.TCPConn{}, keyUpdateHandler: h}
		if _, rerr := st.Read(make([]byte, 8)); !errors.Is(rerr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on subsequent Read, got %v", rerr)
		}
		if _, werr := st.Write([]byte("x")); !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on subsequent Write, got %v", werr)
		}
	})
}

func TestControlRecord_AlertsFragmentBoundsAndZeroing(t *testing.T) {
	t.Run("warning user_canceled(90) ignored when idle, rejected mid-fragment; fatal and close_notify work mid-fragment", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{alertLevelWarning, alertUserCanceled})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("expected warning user_canceled to be ignored, got %v", err)
		}

		// Fatal user_canceled must still return error.
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{2, alertUserCanceled})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected fatal user_canceled to return error")
		}

		// Warning user_canceled mid-handshake-fragment must fail and clear handBuf.
		frag := make([]byte, 10)
		for i := range frag {
			frag[i] = 0x5A
		}
		h.handBuf = frag
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{alertLevelWarning, alertUserCanceled})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected interleaved user_canceled during handshake fragment to fail")
		}
		if h.handBuf != nil || frag[0] != 0 {
			t.Fatal("expected handBuf cleared and zeroed on interleaved warning alert")
		}

		// close_notify mid-fragment still returns io.EOF cleanly and clears handBuf.
		frag2 := []byte{0x11, 0x22, 0x33}
		h.handBuf = frag2
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{alertLevelWarning, alertCloseNotify})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF for close_notify mid-fragment, got %v", err)
		}
		if h.handBuf != nil || frag2[0] != 0 {
			t.Fatal("expected handBuf cleared and zeroed on close_notify")
		}

		// Fatal alert mid-fragment returns alert error and clears handBuf.
		frag3 := []byte{0xAA, 0xBB}
		h.handBuf = frag3
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{2, 20})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("expected fatal alert error mid-fragment, got %v", err)
		}
		if h.handBuf != nil || frag3[0] != 0 {
			t.Fatal("expected handBuf cleared and zeroed on fatal alert")
		}
	})

	t.Run("maxHandshakeFragmentBytes off-by-4 boundary and handBuf zeroing", func(t *testing.T) {
		for _, msgLen := range []int{maxHandshakeFragmentBytes, maxHandshakeFragmentBytes - 3} {
			h := newMockHandler()
			h.recvRecordFn = func(dst []byte) (byte, int, error) {
				dst[0] = typeNewSessionTicket
				dst[1] = byte(msgLen >> 16)
				dst[2] = byte(msgLen >> 8)
				dst[3] = byte(msgLen)
				return recordTypeHandshake, 4, nil
			}
			if err := h.Handle(); err == nil {
				t.Fatalf("expected error for msgLen=%d (4+msgLen > %d)", msgLen, maxHandshakeFragmentBytes)
			}
			if h.handBuf != nil {
				t.Fatalf("expected handBuf cleared on oversized msgLen=%d", msgLen)
			}
		}

		// msgLen == maxHandshakeFragmentBytes - 4 fits exactly in maxHandshakeFragmentBytes.
		h := newMockHandler()
		exactLen := maxHandshakeFragmentBytes - 4
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			dst[0] = typeNewSessionTicket
			dst[1] = byte(exactLen >> 16)
			dst[2] = byte(exactLen >> 8)
			dst[3] = byte(exactLen)
			return recordTypeHandshake, 4, nil
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("expected msgLen=%d to be accepted as partial fragment, got %v", exactLen, err)
		}
		if len(h.handBuf) != 4 {
			t.Fatalf("expected 4 buffered bytes, got %d", len(h.handBuf))
		}
	})

	t.Run("handleControlRecordLocked zeroes pooled scratch buffer", func(t *testing.T) {
		h := newMockHandler()
		var capturedScratch []byte
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			capturedScratch = dst
			copy(dst, []byte("SENSITIVE_PLAINTEXT_12345"))
			return recordTypeApplicationData, 25, nil
		}
		if err := h.Handle(); err != nil {
			t.Fatal(err)
		}
		for i := range 25 {
			if capturedScratch[i] != 0 {
				t.Fatalf("scratch byte %d not zeroed before returning to pool: 0x%02x", i, capturedScratch[i])
			}
		}
	})
}

func TestKTLSStateRead_ZeroLenPumpsControlRecords(t *testing.T) {
	t.Run("EIO with close_notify returns io.EOF on len(b)==0", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{alertLevelWarning, alertCloseNotify})
			return recordTypeAlert, 2, nil
		}
		st := &KTLSState{Enabled: true, TxReady: true, RxReady: true, keyUpdateHandler: h}
		n, err := st.readWith(nil, func([]byte) (int, error) {
			return 0, unix.EIO
		})
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("expected (0, io.EOF), got (%d, %v)", n, err)
		}
	})

	t.Run("EKEYEXPIRED with ApplicationData buffers into pendingPlaintext on len(b)==0", func(t *testing.T) {
		h := newMockHandler()
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte("buffered"))
			return recordTypeApplicationData, 8, nil
		}
		st := &KTLSState{Enabled: true, TxReady: true, RxReady: true, keyUpdateHandler: h}
		n, err := st.readWith([]byte{}, func([]byte) (int, error) {
			return 0, unix.EKEYEXPIRED
		})
		if n != 0 || err != nil {
			t.Fatalf("expected (0, nil), got (%d, %v)", n, err)
		}
		out := make([]byte, 8)
		rn, rerr := st.readWith(out, func([]byte) (int, error) {
			t.Fatal("should drain pendingPlaintext without calling socket read")
			return 0, nil
		})
		if rerr != nil || rn != 8 || string(out) != "buffered" {
			t.Fatalf("got (%d, %v, %q)", rn, rerr, out)
		}
	})
}

type readCountConn struct {
	net.Conn
	onRead func(int)
}

func (c *readCountConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.onRead != nil {
		c.onRead(n)
	}
	return n, err
}

func TestConnCloseWrite_KTLSAndUserspace(t *testing.T) {
	t.Run("kTLS CloseWrite sends close_notify under txMu and half-closes TCP", func(t *testing.T) {
		st, peer, h, _ := newTestKTLSState(t)
		var sentType byte
		var sentBody []byte
		var sendCalls int
		h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
			if h.txMu.TryLock() {
				h.txMu.Unlock()
				t.Error("txMu must be held while sending close_notify")
			}
			sendCalls++
			sentType = typ
			sentBody = append([]byte(nil), data...)
			return true, nil
		}

		c := &Conn{}
		c.ktls.Store(st)
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite failed: %v", err)
		}
		if sendCalls != 1 || sentType != recordTypeAlert || !bytes.Equal(sentBody, []byte{alertLevelWarning, alertCloseNotify}) {
			t.Fatalf("unexpected alert sent: calls=%d typ=%d body=%x", sendCalls, sentType, sentBody)
		}

		// Peer should observe TCP FIN (io.EOF).
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		one := make([]byte, 1)
		if _, err := peer.Read(one); !errors.Is(err, io.EOF) {
			t.Fatalf("expected peer EOF after tcpConn.CloseWrite, got %v", err)
		}

		// Second CloseWrite and subsequent Write must fail closed without re-sending close_notify.
		if err := c.CloseWrite(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on second CloseWrite, got %v", err)
		}
		if sendCalls != 1 {
			t.Fatalf("expected close_notify sent only once, got %d", sendCalls)
		}
		if _, err := c.Write([]byte("after")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on Write after CloseWrite, got %v", err)
		}
	})

	t.Run("kTLS CloseWrite respects suppressCloseNotify", func(t *testing.T) {
		st, peer, h, _ := newTestKTLSState(t)
		h.sendRecordFn = func(byte, []byte) (bool, error) {
			t.Fatal("close_notify must be suppressed")
			return false, nil
		}
		c := &Conn{}
		c.SuppressCloseNotify()
		c.ktls.Store(st)
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite failed: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected peer EOF, got %v", err)
		}
	})

	t.Run("kTLS CloseWrite rejects txBroken", func(t *testing.T) {
		st, _, h, _ := newTestKTLSState(t)
		h.txBroken.Store(true)
		h.sendRecordFn = func(byte, []byte) (bool, error) {
			t.Fatal("must not send close_notify when txBroken")
			return false, nil
		}
		if err := st.CloseWrite(false); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed, got %v", err)
		}
	})

	t.Run("nil Conn CloseWrite returns ErrClosed", func(t *testing.T) {
		var nilConn *Conn
		if err := nilConn.CloseWrite(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("nil (*Conn).CloseWrite = %v, want net.ErrClosed", err)
		}
	})

	t.Run("non-kTLS CloseWrite respects suppressCloseNotify", func(t *testing.T) {
		cert := generateTestCert(t)
		cliRaw, srvRaw := mustLoopbackTCPPair(t)
		var afterHandshakeReadBytes atomic.Int64
		var countReads atomic.Bool
		srvSpy := &readCountConn{
			Conn: srvRaw,
			onRead: func(n int) {
				if countReads.Load() {
					afterHandshakeReadBytes.Add(int64(n))
				}
			},
		}
		srv := Server(srvSpy, &gotls.Config{
			Certificates: []gotls.Certificate{cert},
			MinVersion:   gotls.VersionTLS13,
		}).(*Conn)
		cli := Client(cliRaw, &gotls.Config{
			InsecureSkipVerify: true,
			MinVersion:         gotls.VersionTLS13,
		}).(*Conn)
		defer srv.Close()
		defer cli.Close()

		srvHandshakeDone := make(chan error, 1)
		go func() {
			srvHandshakeDone <- srv.Handshake()
		}()
		if err := cli.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-srvHandshakeDone; err != nil {
			t.Fatalf("srv.Handshake failed: %v", err)
		}
		if _, err := cli.Write([]byte("ping")); err != nil {
			t.Fatalf("cli.Write ping: %v", err)
		}
		pingBuf := make([]byte, 4)
		if _, err := io.ReadFull(srv, pingBuf); err != nil {
			t.Fatalf("srv.ReadFull ping: %v", err)
		}
		countReads.Store(true)
		cli.SuppressCloseNotify()
		if err := cli.CloseWrite(); err != nil {
			t.Fatalf("userspace suppressed CloseWrite failed: %v", err)
		}
		_ = srv.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := srv.Read(make([]byte, 16)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected peer io.EOF from TCP FIN, got %v", err)
		}
		if got := afterHandshakeReadBytes.Load(); got != 0 {
			t.Fatalf("suppressed userspace CloseWrite sent %d wire bytes, want 0", got)
		}
	})

	t.Run("non-kTLS CloseWrite delegates to crypto/tls.Conn.CloseWrite", func(t *testing.T) {
		cert := generateTestCert(t)
		cliRaw, srvRaw := mustLoopbackTCPPair(t)
		srv := Server(srvRaw, &gotls.Config{
			Certificates: []gotls.Certificate{cert},
			MinVersion:   gotls.VersionTLS13,
		}).(*Conn)
		cli := Client(cliRaw, &gotls.Config{
			InsecureSkipVerify: true,
			MinVersion:         gotls.VersionTLS13,
		}).(*Conn)
		defer srv.Close()
		defer cli.Close()

		srvErr := make(chan error, 1)
		go func() {
			if err := srv.Handshake(); err != nil {
				srvErr <- err
				return
			}
			_, err := srv.Read(make([]byte, 16))
			srvErr <- err
		}()
		if err := cli.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := cli.CloseWrite(); err != nil {
			t.Fatalf("userspace CloseWrite failed: %v", err)
		}
		if err := <-srvErr; !errors.Is(err, io.EOF) {
			t.Fatalf("expected peer io.EOF from userspace close_notify, got %v", err)
		}
	})
}

func TestKTLSStateClose_NonBlockingWhenTXBusy(t *testing.T) {
	st, _, h, _ := newTestKTLSState(t)
	h.sendRecordFn = func(byte, []byte) (bool, error) {
		t.Fatal("Close must not send close_notify while txMu is held")
		return false, nil
	}
	rawRX := h.rxSecret
	rawTX := h.txSecret

	h.txMu.Lock()
	closedCh := make(chan error, 1)
	go func() {
		closedCh <- st.Close(false)
	}()
	// Wait briefly until Close sets h.closed, proving it did not block on txMu before tcpConn.Close.
	deadline := time.Now().Add(time.Second)
	for !h.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !h.closed.Load() {
		h.txMu.Unlock()
		t.Fatal("Close did not mark handler closed while txMu was held")
	}
	h.txMu.Unlock()

	if err := <-closedCh; err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	for i, b := range rawRX {
		if b != 0 {
			t.Fatalf("rxSecret[%d] not zeroed: 0x%02x", i, b)
		}
	}
	for i, b := range rawTX {
		if b != 0 {
			t.Fatalf("txSecret[%d] not zeroed: 0x%02x", i, b)
		}
	}
}

func TestConnClose_ClearsCaptureAndRacesSafelyWithPromotion(t *testing.T) {
	t.Run("Close clears capture on non-kTLS connection", func(t *testing.T) {
		cert := generateTestCert(t)
		cliRaw, srvRaw := mustLoopbackTCPPair(t)
		srv := Server(srvRaw, &gotls.Config{
			Certificates: []gotls.Certificate{cert},
			MinVersion:   gotls.VersionTLS13,
		}).(*Conn)
		cli := Client(cliRaw, &gotls.Config{
			InsecureSkipVerify: true,
			MinVersion:         gotls.VersionTLS13,
		}).(*Conn)

		errCh := make(chan error, 1)
		go func() { errCh <- srv.Handshake() }()
		if err := cli.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		// Snapshot backing slices directly before Close().
		cli.capture.mu.Lock()
		rawCliC := cli.capture.clientSecret
		rawCliS := cli.capture.serverSecret
		cli.capture.mu.Unlock()
		if len(rawCliC) == 0 || len(rawCliS) == 0 {
			t.Fatal("expected captured secrets after TLS 1.3 handshake")
		}

		_ = cli.Close()
		_ = srv.Close()

		for i, b := range rawCliC {
			if b != 0 {
				t.Fatalf("clientSecret[%d] not zeroed after Close: 0x%02x", i, b)
			}
		}
		for i, b := range rawCliS {
			if b != 0 {
				t.Fatalf("serverSecret[%d] not zeroed after Close: 0x%02x", i, b)
			}
		}
		if cs, ss := cli.capture.secrets(); cs != nil || ss != nil {
			t.Fatal("expected nil secrets after Close")
		}
	})

	t.Run("concurrent Close winning before publish zeroes promoted state", func(t *testing.T) {
		st, _, h, _ := newTestKTLSState(t)
		rawRX := h.rxSecret
		rawTX := h.txSecret

		p1, p2 := net.Pipe()
		defer p2.Close()
		c := &Conn{
			Conn:    gotls.Client(p1, &gotls.Config{InsecureSkipVerify: true}),
			capture: NewKeyCapture(nil),
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		var promoteErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, promoteErr = c.promoteKTLSWith(func(*Conn) (*KTLSState, error) {
				close(entered)
				<-release
				return st, nil
			})
		}()

		<-entered
		// Close runs while promotion is in flight (promoting==true, ktls==nil).
		_ = c.Close()
		close(release)
		wg.Wait()

		if !errors.Is(promoteErr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed when Close won race, got %v", promoteErr)
		}
		if !h.IsClosed() {
			t.Fatal("expected promoted handler to be closed and zeroed when Close won race")
		}
		for i, b := range rawRX {
			if b != 0 {
				t.Fatalf("rxSecret[%d] not zeroed: 0x%02x", i, b)
			}
		}
		for i, b := range rawTX {
			if b != 0 {
				t.Fatalf("txSecret[%d] not zeroed: 0x%02x", i, b)
			}
		}
	})

	t.Run("concurrent getters and Close vs promoteKTLSWith under -race", func(t *testing.T) {
		for range 32 {
			st, _, h, _ := newTestKTLSState(t)
			p1, p2 := net.Pipe()
			c := &Conn{
				Conn:    gotls.Client(p1, &gotls.Config{InsecureSkipVerify: true}),
				capture: NewKeyCapture(nil),
			}
			c.SuppressCloseNotify()

			var enabled atomic.Bool
			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				_, _ = c.promoteKTLSWith(func(*Conn) (*KTLSState, error) {
					enabled.Store(true)
					return st, nil
				})
			}()
			go func() {
				defer wg.Done()
				_ = c.Close()
			}()
			go func() {
				defer wg.Done()
				_ = c.KTLSActive()
				_ = c.KTLSEnabled()
				_ = c.KTLSKeyUpdateHandler()
			}()
			go func() {
				defer wg.Done()
				_ = c.CloseWrite()
			}()
			wg.Wait()
			_ = p2.Close()
			if enabled.Load() && !h.IsClosed() {
				t.Fatal("handler leaked unclosed after concurrent Close + promotion")
			}
			if !enabled.Load() {
				h.Close()
			}
		}
	})
}

func TestPromoteTLS13Conn_PrePromotionGuardsClearCapture(t *testing.T) {
	makeCap := func() (*KeyCapture, []byte) {
		raw := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		return &KeyCapture{clientSecret: raw, serverSecret: append([]byte(nil), raw...)}, raw
	}

	kc, raw := makeCap()
	st, err := PromoteTLS13Conn(nil, nil, gotls.TLS_AES_128_GCM_SHA256, false, kc)
	if st != nil || err != nil || raw[0] != 0 {
		t.Fatalf("nil tlsConn: st=%v err=%v raw0=%d", st, err, raw[0])
	}

	kc, raw = makeCap()
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	st, err = PromoteTLS13Conn(&gotls.Conn{}, p1, gotls.TLS_AES_128_GCM_SHA256, false, kc)
	if st != nil || err != nil || raw[0] != 0 {
		t.Fatalf("non-TCP conn: st=%v err=%v raw0=%d", st, err, raw[0])
	}

	kc, raw = makeCap()
	cli, _ := mustLoopbackTCPPair(t)
	st, err = PromoteTLS13Conn(&gotls.Conn{}, cli, 0xFFFF, false, kc)
	if st != nil || err != nil || raw[0] != 0 {
		t.Fatalf("unsupported suite: st=%v err=%v raw0=%d", st, err, raw[0])
	}

	t.Setenv("XRAY_KTLS", "0")
	kc, raw = makeCap()
	st, err = PromoteTLS13Conn(&gotls.Conn{}, cli, gotls.TLS_AES_128_GCM_SHA256, false, kc)
	if st != nil || err != nil || raw[0] != 0 {
		t.Fatalf("XRAY_KTLS=0: st=%v err=%v raw0=%d", st, err, raw[0])
	}
}

func handshakedTLS13Pair(t *testing.T, cert gotls.Certificate) (cli, srv *Conn) {
	t.Helper()
	cliRaw, srvRaw := mustLoopbackTCPPair(t)
	srv = Server(srvRaw, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
	}).(*Conn)
	cli = Client(cliRaw, &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	}).(*Conn)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	return cli, srv
}

func goTLSCloseNotifySent(c *gotls.Conn) bool {
	layout := getTLSRecordLayout(reflect.TypeOf(c).Elem())
	return *(*bool)(unsafe.Add(reflect.ValueOf(c).UnsafePointer(), layout.closeNotifySentOff))
}

func TestConnCloseWrite_PromotionAtomicityOnHandshakedConn(t *testing.T) {
	cert := generateTestCert(t)

	t.Run("CloseWrite before promotion declines cleanly and clears capture", func(t *testing.T) {
		cli, srv := handshakedTLS13Pair(t, cert)
		defer cli.Close()
		defer srv.Close()

		srvErr := make(chan error, 1)
		go func() {
			_, err := srv.Read(make([]byte, 16))
			srvErr <- err
		}()

		cli.capture.mu.Lock()
		rawSecret := cli.capture.clientSecret
		cli.capture.mu.Unlock()
		if len(rawSecret) == 0 {
			t.Fatal("expected captured client secret")
		}

		if err := cli.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite failed: %v", err)
		}
		if !goTLSCloseNotifySent(cli.Conn) {
			t.Fatal("expected userspace close_notify to be sent before promotion")
		}

		enableCalled := false
		st, err := cli.promoteKTLSWith(func(*Conn) (*KTLSState, error) {
			enableCalled = true
			return nil, nil
		})
		if st != nil || err != nil || enableCalled {
			t.Fatalf("expected clean fallback without calling enableFn, got st=%v err=%v called=%v", st, err, enableCalled)
		}
		if rawSecret[0] != 0 {
			t.Fatal("expected capture secret zeroed when promotion declined after CloseWrite")
		}
		if err := <-srvErr; !errors.Is(err, io.EOF) {
			t.Fatalf("expected server io.EOF from userspace close_notify, got %v", err)
		}
	})

	t.Run("CloseWrite during in-flight promotion routes to KTLSState.CloseWrite", func(t *testing.T) {
		cli, srv := handshakedTLS13Pair(t, cert)
		defer cli.Close()
		defer srv.Close()

		st, ktlsPeer, h, _ := newTestKTLSState(t)
		var ktlsAlerts atomic.Int32
		h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
			if typ == recordTypeAlert && bytes.Equal(data, []byte{alertLevelWarning, alertCloseNotify}) {
				ktlsAlerts.Add(1)
			}
			return true, nil
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		promoteDone := make(chan error, 1)
		go func() {
			_, err := cli.promoteKTLSWith(func(c *Conn) (*KTLSState, error) {
				if _, rerr := ExtractTLSRecordState(c.Conn); rerr != nil {
					return nil, rerr
				}
				close(entered)
				<-release
				return st, nil
			})
			promoteDone <- err
		}()

		<-entered
		cwDone := make(chan error, 1)
		go func() {
			cwDone <- cli.CloseWrite()
		}()

		// Wait until CloseWrite has published writeClosed and blocked on promoteMu.
		deadline := time.Now().Add(time.Second)
		for !cli.writeClosed.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !cli.writeClosed.Load() {
			close(release)
			t.Fatal("CloseWrite did not set writeClosed")
		}
		// Give CloseWrite a moment to hit promoteMu; it must not finish before release.
		select {
		case err := <-cwDone:
			close(release)
			t.Fatalf("CloseWrite returned early while promotion was active: %v", err)
		case <-time.After(10 * time.Millisecond):
		}

		close(release)
		if err := <-promoteDone; err != nil {
			t.Fatalf("promoteKTLSWith failed: %v", err)
		}
		if err := <-cwDone; err != nil {
			t.Fatalf("CloseWrite failed: %v", err)
		}
		if ktlsAlerts.Load() != 1 {
			t.Fatalf("expected 1 kTLS close_notify alert, got %d", ktlsAlerts.Load())
		}
		if goTLSCloseNotifySent(cli.Conn) {
			t.Fatal("userspace crypto/tls close_notify must NOT be sent after kTLS promotion")
		}
		_ = ktlsPeer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := ktlsPeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on kTLS peer after CloseWrite, got %v", err)
		}
	})

	t.Run("CloseWrite after promotion routes to KTLSState.CloseWrite", func(t *testing.T) {
		cli, srv := handshakedTLS13Pair(t, cert)
		defer cli.Close()
		defer srv.Close()

		st, ktlsPeer, h, _ := newTestKTLSState(t)
		var ktlsAlerts atomic.Int32
		h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
			if typ == recordTypeAlert && bytes.Equal(data, []byte{alertLevelWarning, alertCloseNotify}) {
				ktlsAlerts.Add(1)
			}
			return true, nil
		}
		got, err := cli.promoteKTLSWith(func(*Conn) (*KTLSState, error) { return st, nil })
		if err != nil || got != st {
			t.Fatalf("promoteKTLSWith = (%v, %v)", got, err)
		}
		if err := cli.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite failed: %v", err)
		}
		if ktlsAlerts.Load() != 1 {
			t.Fatalf("expected 1 kTLS close_notify alert, got %d", ktlsAlerts.Load())
		}
		if goTLSCloseNotifySent(cli.Conn) {
			t.Fatal("userspace crypto/tls close_notify must NOT be sent when kTLS is active")
		}
		_ = ktlsPeer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := ktlsPeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on kTLS peer, got %v", err)
		}
	})

	t.Run("handshaked concurrent promoteKTLSWith (ExtractTLSRecordState) vs CloseWrite under -race", func(t *testing.T) {
		for range 32 {
			cli, srv := handshakedTLS13Pair(t, cert)
			st, _, h, _ := newTestKTLSState(t)
			var ktlsAlerts atomic.Int32
			h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
				if typ == recordTypeAlert && bytes.Equal(data, []byte{alertLevelWarning, alertCloseNotify}) {
					ktlsAlerts.Add(1)
				}
				return true, nil
			}

			var promoted atomic.Bool
			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				got, err := cli.promoteKTLSWith(func(c *Conn) (*KTLSState, error) {
					// Exercises unsynchronized reads of closeNotifySent / out.seq / out.err
					// under -race to verify Dekker writeClosed prevents concurrent c.Conn.CloseWrite().
					if _, rerr := ExtractTLSRecordState(c.Conn); rerr != nil {
						return nil, rerr
					}
					return st, nil
				})
				if err == nil && got != nil && got.Enabled {
					promoted.Store(true)
				}
			}()
			go func() {
				defer wg.Done()
				_ = cli.CloseWrite()
			}()
			go func() {
				defer wg.Done()
				_ = cli.KTLSActive()
				_ = cli.KTLSEnabled()
			}()
			wg.Wait()

			if promoted.Load() {
				if goTLSCloseNotifySent(cli.Conn) {
					t.Fatal("userspace close_notify sent despite kTLS promotion succeeding")
				}
				if ktlsAlerts.Load() != 1 {
					t.Fatalf("expected kTLS close_notify when promoted, got %d", ktlsAlerts.Load())
				}
			} else {
				if !goTLSCloseNotifySent(cli.Conn) {
					t.Fatal("expected userspace close_notify when promotion declined")
				}
				if ktlsAlerts.Load() != 0 {
					t.Fatalf("unexpected kTLS close_notify when not promoted: %d", ktlsAlerts.Load())
				}
				h.Close()
			}
			_ = cli.Close()
			_ = srv.Close()
		}
	})
}
