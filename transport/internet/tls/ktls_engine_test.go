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
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/pires/go-proxyproto"
	utls "github.com/refraction-networking/utls"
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
	if st, err := TryEnableKTLS(conn); err != nil || st.Enabled {
		t.Fatalf("expected TryEnableKTLS to stay disabled when XRAY_KTLS=0, got st=%+v err=%v", st, err)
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

func newMockHandlerWithRole(isClient bool) *KTLSKeyUpdateHandler {
	rx := make([]byte, 32)
	tx := make([]byte, 32)
	for i := range rx {
		rx[i] = byte(0x10 + i)
		tx[i] = byte(0x80 + i)
	}
	return newKTLSKeyUpdateHandler(nil, gotls.TLS_AES_128_GCM_SHA256, isClient, rx, tx)
}

func newMockHandler() *KTLSKeyUpdateHandler {
	return newMockHandlerWithRole(true)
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
		var closed int
		h.closeConn = func() error { closed++; return nil }
		kuInvalid := makeHandshakeMsg(typeKeyUpdate, []byte{2})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, kuInvalid)
			return recordTypeHandshake, len(kuInvalid), nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for update_requested=2")
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected fail-closed on invalid update_requested, got rx=%v tx=%v closed=%d", h.rxBroken.Load(), h.txBroken.Load(), closed)
		}

		h = newMockHandler()
		closed = 0
		h.closeConn = func() error { closed++; return nil }
		kuTrailing := append(makeHandshakeMsg(typeKeyUpdate, []byte{0}), makeHandshakeMsg(typeNewSessionTicket, []byte{1})...)
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, kuTrailing)
			return recordTypeHandshake, len(kuTrailing), nil
		}
		if err := h.Handle(); err == nil {
			t.Fatal("expected error for trailing message after KeyUpdate in same record")
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected fail-closed on trailing data after KeyUpdate, got rx=%v tx=%v closed=%d", h.rxBroken.Load(), h.txBroken.Load(), closed)
		}

		h = newMockHandler()
		closed = 0
		h.closeConn = func() error { closed++; return nil }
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
		if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected terminal fail-closed on KeyUpdate rate limit, got rx=%v tx=%v closed=%d", h.rxBroken.Load(), h.txBroken.Load(), closed)
		}
		// Even after waiting past minKeyUpdateInterval, handler remains terminally closed.
		now = now.Add(60 * time.Millisecond)
		if err := h.Handle(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed after rate-limit fail-closed, got %v", err)
		}
		st := &KTLSState{Enabled: true, TxReady: true, RxReady: true, tcpConn: &net.TCPConn{}, keyUpdateHandler: h}
		if _, err := st.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on Read after rate-limit fail-closed, got %v", err)
		}
		if _, err := st.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on Write after rate-limit fail-closed, got %v", err)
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
		assertFailsClosed := func(label string, fn func(dst []byte) (byte, int, error)) {
			t.Helper()
			h := newMockHandler()
			var closed int
			h.closeConn = func() error { closed++; return nil }
			h.recvRecordFn = fn
			err := h.Handle()
			if err == nil || errors.Is(err, net.ErrClosed) {
				t.Fatalf("%s: expected protocol error, got %v", label, err)
			}
			if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
				t.Fatalf("%s: expected fail-closed, got rx=%v tx=%v closed=%d", label, h.rxBroken.Load(), h.txBroken.Load(), closed)
			}
		}
		assertFailsClosed("empty handshake", func([]byte) (byte, int, error) {
			return recordTypeHandshake, 0, nil
		})
		assertFailsClosed("CCS", func(dst []byte) (byte, int, error) {
			dst[0] = 1
			return recordTypeChangeCipherSpec, 1, nil
		})
		assertFailsClosed("unknown handshake msgType", func(dst []byte) (byte, int, error) {
			m := makeHandshakeMsg(13, []byte{1})
			copy(dst, m)
			return recordTypeHandshake, len(m), nil
		})
		assertFailsClosed("oversized handshake length", func(dst []byte) (byte, int, error) {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], 0x04020000) // >64KiB
			copy(dst, hdr[:])
			return recordTypeHandshake, 4, nil
		})
		assertFailsClosed("unknown record type", func(dst []byte) (byte, int, error) {
			dst[0] = 1
			return 99, 1, nil
		})
		assertFailsClosed("malformed alert length", func(dst []byte) (byte, int, error) {
			dst[0] = 2
			return recordTypeAlert, 1, nil
		})

		h := newMockHandler()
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
	controlCalls int
	readCalls    int
	writeCalls   int
	readFalse    int
	writeFalse   int
}

func (f *fakeRawConn) Control(fn func(fd uintptr)) error {
	f.controlCalls++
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

		// Fatal user_canceled must fail closed.
		var closed int
		h.closeConn = func() error { closed++; return nil }
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{2, alertUserCanceled})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil || errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected fatal user_canceled error, got %v", err)
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected fail-closed on fatal user_canceled, got rx=%v tx=%v closed=%d", h.rxBroken.Load(), h.txBroken.Load(), closed)
		}

		// Warning user_canceled mid-handshake-fragment must fail closed and clear handBuf.
		h = newMockHandler()
		closed = 0
		h.closeConn = func() error { closed++; return nil }
		frag := make([]byte, 10)
		for i := range frag {
			frag[i] = 0x5A
		}
		h.handBuf = frag
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{alertLevelWarning, alertUserCanceled})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil || errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected interleaved user_canceled error, got %v", err)
		}
		if h.handBuf != nil || frag[0] != 0 || !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatal("expected handBuf zeroed and fail-closed on interleaved warning alert")
		}

		// close_notify mid-fragment returns io.EOF, latches rxEOF, and clears handBuf without failing TX.
		h = newMockHandler()
		closed = 0
		h.closeConn = func() error { closed++; return nil }
		frag2 := []byte{0x11, 0x22, 0x33}
		h.handBuf = frag2
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{alertLevelWarning, alertCloseNotify})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF for close_notify mid-fragment, got %v", err)
		}
		if h.handBuf != nil || frag2[0] != 0 || !h.rxEOF.Load() || h.txBroken.Load() || closed != 0 {
			t.Fatal("expected handBuf zeroed, rxEOF latched, and TX open on close_notify")
		}

		// Fatal alert mid-fragment fails closed and clears handBuf.
		h = newMockHandler()
		closed = 0
		h.closeConn = func() error { closed++; return nil }
		frag3 := []byte{0xAA, 0xBB}
		h.handBuf = frag3
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{2, 20})
			return recordTypeAlert, 2, nil
		}
		if err := h.Handle(); err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected fatal alert error mid-fragment, got %v", err)
		}
		if h.handBuf != nil || frag3[0] != 0 || !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatal("expected handBuf zeroed and fail-closed on fatal alert")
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
		cli := clientWithKeyCaptureForTest(cliRaw, &gotls.Config{
			InsecureSkipVerify: true,
			MinVersion:         gotls.VersionTLS13,
		})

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
	cli = clientWithKeyCaptureForTest(cliRaw, &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	})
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

type fakeTCPProviderPtr struct {
	net.Conn
	tcp *net.TCPConn
	ok  bool
}

func (f *fakeTCPProviderPtr) UnderlyingTCPConn() (*net.TCPConn, bool) {
	return f.tcp, f.ok
}

type fakeUnwrapConn struct {
	net.Conn
	inner net.Conn
}

func (f *fakeUnwrapConn) UnwrapConn() net.Conn {
	return f.inner
}

func TestUnwrapTCPConn_Hardening(t *testing.T) {
	var nilPtrProvider *fakeTCPProviderPtr
	if tc, ok := UnwrapTCPConn(nilPtrProvider); ok || tc != nil {
		t.Fatal("expected typed-nil *fakeTCPProviderPtr to return (nil, false)")
	}
	var nilUnwrap *fakeUnwrapConn
	if tc, ok := UnwrapTCPConn(nilUnwrap); ok || tc != nil {
		t.Fatal("expected typed-nil *fakeUnwrapConn to return (nil, false)")
	}
	var nilProxy *proxyproto.Conn
	if tc, ok := UnwrapTCPConn(nilProxy); ok || tc != nil {
		t.Fatal("expected typed-nil *proxyproto.Conn to return (nil, false)")
	}
	if tc, ok := UnwrapTCPConn(fakeTCPProvider{tcp: nil, ok: true}); ok || tc != nil {
		t.Fatal("expected (nil, true) provider to return (nil, false)")
	}

	// Self-cycle and 2-node cycle terminate safely within bound.
	self := &fakeUnwrapConn{}
	self.inner = self
	if tc, ok := UnwrapTCPConn(self); ok || tc != nil {
		t.Fatal("expected self-cycle to return (nil, false)")
	}
	a := &fakeUnwrapConn{}
	b := &fakeUnwrapConn{inner: a}
	a.inner = b
	if tc, ok := UnwrapTCPConn(a); ok || tc != nil {
		t.Fatal("expected 2-node cycle to return (nil, false)")
	}

	cli, srv := mustLoopbackTCPPair(t)

	// Depth > 8 terminates fail-closed.
	var deep net.Conn = cli
	for range 9 {
		deep = &fakeUnwrapConn{inner: deep}
	}
	if tc, ok := UnwrapTCPConn(deep); ok || tc != nil {
		t.Fatal("expected wrapper chain depth > 8 to return (nil, false)")
	}

	// Valid UnwrapConn wrapping proxyproto.Conn fails closed before drain and succeeds after.
	pc := proxyproto.NewConn(srv)
	wrapped := &fakeUnwrapConn{inner: pc}
	if tc, ok := UnwrapTCPConn(wrapped); ok || tc != nil {
		t.Fatal("expected unread proxyproto inside UnwrapConn to fail closed")
	}
	if tc, ok := unwrapRawTCPConn(wrapped); !ok || tc != srv {
		t.Fatalf("expected unwrapRawTCPConn to reach underlying *net.TCPConn, got (%p, %v)", tc, ok)
	}
	if _, err := cli.Write([]byte("PROXY TCP4 198.51.100.1 198.51.100.2 1234 443\r\nX")); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(pc, one); err != nil {
		t.Fatal(err)
	}
	if tc, ok := UnwrapTCPConn(wrapped); !ok || tc != srv {
		t.Fatalf("expected drained proxyproto inside UnwrapConn to unwrap, got (%p, %v)", tc, ok)
	}
}

func TestControlRecord_StickyEOF_MidFragmentFIN_AndFloodFailClosed(t *testing.T) {
	t.Run("post close_notify Read and Handle return sticky io.EOF without calling socket Read", func(t *testing.T) {
		st, peer, h, closes := newTestKTLSState(t)
		go io.Copy(io.Discard, peer)

		recvCalls := 0
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			recvCalls++
			if recvCalls == 1 {
				copy(dst, []byte{alertLevelWarning, alertCloseNotify})
				return recordTypeAlert, 2, nil
			}
			t.Fatal("recvRecord must not be called after close_notify")
			return 0, 0, nil
		}
		readCalls := 0
		_, err := st.readWith(make([]byte, 16), func([]byte) (int, error) {
			readCalls++
			if readCalls == 1 {
				return 0, unix.EIO
			}
			t.Fatal("readConn must not be called after close_notify")
			return 0, nil
		})
		if !errors.Is(err, io.EOF) {
			t.Fatalf("first readWith = %v, want io.EOF", err)
		}
		// Post-close_notify plaintext on wire must never be delivered.
		n, err := st.readWith(make([]byte, 16), func(dst []byte) (int, error) {
			t.Fatal("readConn called after close_notify")
			copy(dst, "smuggled")
			return 8, nil
		})
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("second readWith = (%d, %v), want (0, io.EOF)", n, err)
		}
		if err := h.Handle(); !errors.Is(err, io.EOF) {
			t.Fatalf("Handle after close_notify = %v, want io.EOF", err)
		}
		// TX remains open for half-close (RFC 8446 §6.1).
		if closes.Load() != 0 || h.txBroken.Load() {
			t.Fatalf("expected TX open after close_notify, got closes=%d txBroken=%v", closes.Load(), h.txBroken.Load())
		}
		if wn, werr := st.Write([]byte("still-writable")); werr != nil || wn != len("still-writable") {
			t.Fatalf("Write after peer close_notify = (%d, %v)", wn, werr)
		}
	})

	t.Run("fatal alert fails closed for subsequent Read, Write, and Handle", func(t *testing.T) {
		st, _, h, closes := newTestKTLSState(t)
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, []byte{2, 20}) // bad_record_mac
			return recordTypeAlert, 2, nil
		}
		_, err := st.readWith(make([]byte, 16), func([]byte) (int, error) { return 0, unix.EIO })
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("expected fatal alert error, got %v", err)
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closes.Load() != 1 {
			t.Fatalf("expected rxBroken/txBroken/closed=1, got %v/%v/%d", h.rxBroken.Load(), h.txBroken.Load(), closes.Load())
		}
		if _, err := st.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after fatal alert = %v, want net.ErrClosed", err)
		}
		if _, err := st.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after fatal alert = %v, want net.ErrClosed", err)
		}
		if err := h.Handle(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Handle after fatal alert = %v, want net.ErrClosed", err)
		}
	})

	t.Run("TCP FIN mid-fragment zeroes handBuf, fails closed, returns ErrUnexpectedEOF", func(t *testing.T) {
		h := newMockHandler()
		var closed int
		h.closeConn = func() error { closed++; return nil }
		frag := []byte{typeNewSessionTicket, 0, 0, 50, 0xAA, 0xBB, 0xCC}
		h.handBuf = frag
		h.recvRecordFn = func([]byte) (byte, int, error) {
			return 0, 0, io.EOF
		}
		err := h.Handle()
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
		}
		if h.handBuf != nil || !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected cleared handBuf and fail-closed, got handBuf=%v rx=%v tx=%v closed=%d",
				h.handBuf, h.rxBroken.Load(), h.txBroken.Load(), closed)
		}
		for i, b := range frag {
			if b != 0 {
				t.Fatalf("frag[%d] not zeroed: 0x%02x", i, b)
			}
		}
	})

	t.Run("maxConsecutiveControlRecords zeroes handBuf and fails closed", func(t *testing.T) {
		st, _, h, closes := newTestKTLSState(t)
		h.isClient = true
		rawFrag := make([]byte, 0, 128)
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			if len(h.handBuf) == 0 {
				hdr := []byte{typeNewSessionTicket, 0, 0, 100, 0x5A}
				copy(dst, hdr)
				return recordTypeHandshake, len(hdr), nil
			}
			rawFrag = h.handBuf
			dst[0] = 0x5A
			return recordTypeHandshake, 1, nil
		}
		_, err := st.readWith(make([]byte, 16), func([]byte) (int, error) {
			return 0, unix.EIO
		})
		if err == nil || !strings.Contains(err.Error(), "consecutive control records") {
			t.Fatalf("expected consecutive control records error, got %v", err)
		}
		if h.handBuf != nil || !h.rxBroken.Load() || !h.txBroken.Load() || closes.Load() != 1 {
			t.Fatalf("expected handBuf cleared and fail-closed, got handBuf=%v rx=%v tx=%v closes=%d",
				h.handBuf, h.rxBroken.Load(), h.txBroken.Load(), closes.Load())
		}
		for i, b := range rawFrag {
			if b != 0 {
				t.Fatalf("rawFrag[%d] not zeroed: 0x%02x", i, b)
			}
		}
	})

	t.Run("Read(nil) pumps mid-fragment handshake immediately", func(t *testing.T) {
		st, _, h, closes := newTestKTLSState(t)
		h.isClient = true
		h.handBuf = []byte{typeNewSessionTicket, 0, 0, 20, 1, 2}
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, "interleaved")
			return recordTypeApplicationData, 11, nil
		}
		_, err := st.readWith(nil, func([]byte) (int, error) {
			t.Fatal("readConn must not be called while handBuf is non-empty on Read(nil)")
			return 0, nil
		})
		if err == nil || !strings.Contains(err.Error(), "interleaved") {
			t.Fatalf("expected interleaved appdata error on Read(nil), got %v", err)
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closes.Load() != 1 {
			t.Fatalf("expected fail-closed, got rx=%v tx=%v closes=%d", h.rxBroken.Load(), h.txBroken.Load(), closes.Load())
		}
	})

	t.Run("appendHandBuf zeroes old backing slice on growth", func(t *testing.T) {
		h := newMockHandler()
		first := []byte{typeNewSessionTicket, 0, 0, 100, 0xDE, 0xAD}
		h.handBuf = make([]byte, len(first), len(first))
		copy(h.handBuf, first)
		oldBacking := h.handBuf
		h.appendHandBuf([]byte{0xBE, 0xEF, 0x01, 0x02})
		for i, b := range oldBacking {
			if b != 0 {
				t.Fatalf("oldBacking[%d] not zeroed on growth: 0x%02x", i, b)
			}
		}
		if len(h.handBuf) != len(first)+4 || h.handBuf[len(first)] != 0xBE {
			t.Fatalf("unexpected grown handBuf: %x", h.handBuf)
		}
	})
}

func TestControlRecord_NewSessionTicketRejectedOnServer(t *testing.T) {
	t.Run("server rejects complete client NewSessionTicket and fails closed", func(t *testing.T) {
		h := newMockHandlerWithRole(false)
		var closed int
		h.closeConn = func() error { closed++; return nil }
		nst := makeHandshakeMsg(typeNewSessionTicket, []byte{1, 2, 3, 4})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, nst)
			return recordTypeHandshake, len(nst), nil
		}
		err := h.Handle()
		if err == nil || !strings.Contains(err.Error(), "NewSessionTicket") {
			t.Fatalf("expected NewSessionTicket error on server, got %v", err)
		}
		if h.handBuf != nil || !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected fail-closed on server NST, got handBuf=%v rx=%v tx=%v closed=%d",
				h.handBuf, h.rxBroken.Load(), h.txBroken.Load(), closed)
		}
	})

	t.Run("server rejects fragmented client NewSessionTicket immediately", func(t *testing.T) {
		h := newMockHandlerWithRole(false)
		var closed int
		h.closeConn = func() error { closed++; return nil }
		frag := []byte{typeNewSessionTicket, 0, 1, 0, 0xAA, 0xBB}
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, frag)
			return recordTypeHandshake, len(frag), nil
		}
		if err := h.Handle(); err == nil || !strings.Contains(err.Error(), "NewSessionTicket") {
			t.Fatalf("expected immediate NewSessionTicket rejection on fragmented header, got %v", err)
		}
		if h.handBuf != nil || !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
			t.Fatalf("expected fail-closed, got handBuf=%v rx=%v tx=%v closed=%d",
				h.handBuf, h.rxBroken.Load(), h.txBroken.Load(), closed)
		}
	})

	t.Run("client allows server NewSessionTicket", func(t *testing.T) {
		h := newMockHandlerWithRole(true)
		nst := makeHandshakeMsg(typeNewSessionTicket, []byte{1, 2, 3, 4})
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			copy(dst, nst)
			return recordTypeHandshake, len(nst), nil
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("client should allow NewSessionTicket, got %v", err)
		}
		if h.rxBroken.Load() || h.txBroken.Load() {
			t.Fatal("client handler should stay open after NewSessionTicket")
		}
	})
}

func TestControlRecord_DeferredKeyUpdate1(t *testing.T) {
	t.Run("defers when txMu held and flushes before next Write and WithTXLock", func(t *testing.T) {
		for _, mode := range []string{"Write", "WithTXLock"} {
			t.Run(mode, func(t *testing.T) {
				st, peer, h, closes := newTestKTLSState(t)
				go io.Copy(io.Discard, peer)

				var events []string
				var mu sync.Mutex
				record := func(e string) {
					mu.Lock()
					events = append(events, e)
					mu.Unlock()
				}
				h.recvRecordFn = func(dst []byte) (byte, int, error) {
					ku := makeHandshakeMsg(typeKeyUpdate, []byte{1})
					copy(dst, ku)
					return recordTypeHandshake, len(ku), nil
				}
				h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
					if typ == recordTypeHandshake && bytes.Equal(data, []byte{typeKeyUpdate, 0, 0, 1, 0}) {
						record("SEND_KU0")
					}
					return true, nil
				}
				h.setCryptoInfoFn = func(dir int, _ uint16, _ uint16, _, _, _ []byte) error {
					if dir == TLS_RX {
						record("ROTATE_RX")
					} else {
						record("ROTATE_TX")
					}
					return nil
				}

				// Hold txMu simulating a blocked TX write/splice.
				h.txMu.Lock()
				done := make(chan error, 1)
				go func() { done <- h.Handle() }()
				select {
				case err := <-done:
					if err != nil {
						h.txMu.Unlock()
						t.Fatalf("Handle while txMu held failed: %v", err)
					}
				case <-time.After(time.Second):
					h.txMu.Unlock()
					t.Fatal("Handle blocked on txMu during peer KeyUpdate(1)")
				}
				if !h.txKeyUpdatePending.Load() {
					h.txMu.Unlock()
					t.Fatal("expected txKeyUpdatePending=true when txMu busy")
				}
				h.txMu.Unlock()

				if mode == "Write" {
					if n, err := st.Write([]byte("after-ku")); err != nil || n != 8 {
						t.Fatalf("Write = (%d, %v)", n, err)
					}
					record("APP_DONE")
				} else {
					if n, err := st.WithTXLock(func(tc *net.TCPConn) (int64, error) {
						record("APP_FN")
						wn, werr := tc.Write([]byte("after-ku"))
						return int64(wn), werr
					}); err != nil || n != 8 {
						t.Fatalf("WithTXLock = (%d, %v)", n, err)
					}
				}
				if h.txKeyUpdatePending.Load() {
					t.Fatal("expected txKeyUpdatePending cleared after flush")
				}
				if closes.Load() != 0 {
					t.Fatalf("unexpected closes=%d", closes.Load())
				}
				want := "ROTATE_RX,SEND_KU0,ROTATE_TX,APP_DONE"
				if mode == "WithTXLock" {
					want = "ROTATE_RX,SEND_KU0,ROTATE_TX,APP_FN"
				}
				if got := strings.Join(events, ","); got != want {
					t.Fatalf("events = %s, want %s", got, want)
				}
			})
		}
	})

	t.Run("0-byte EAGAIN leaves txKeyUpdatePending set without parking or failing RX", func(t *testing.T) {
		rc := &fakeRawConn{}
		var gotFlags int
		sent, err := sendControlRecordNonBlockWith(rc, recordTypeHandshake, []byte{typeKeyUpdate, 0, 0, 1, 0}, func(_ int, _, _ []byte, _ unix.Sockaddr, flags int) (int, error) {
			gotFlags = flags
			return -1, syscall.EAGAIN
		})
		if sent || !errors.Is(err, errWouldBlock) {
			t.Fatalf("got (%v, %v), want (false, errWouldBlock)", sent, err)
		}
		if rc.controlCalls != 1 || rc.writeCalls != 0 || rc.writeFalse != 0 {
			t.Fatalf("non-blocking send must use RawConn.Control without RawConn.Write (control=%d write=%d writeFalse=%d)",
				rc.controlCalls, rc.writeCalls, rc.writeFalse)
		}
		if gotFlags&unix.MSG_DONTWAIT == 0 {
			t.Fatalf("expected MSG_DONTWAIT flag, got 0x%x", gotFlags)
		}

		// Verify real TCP socket parked inside RawConn.Write (holding poll.FD writeLock)
		// does NOT block sendControlRecordNonBlock.
		cli, _ := mustLoopbackTCPPair(t)
		rawTCP, err := cli.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		parked := make(chan struct{})
		release := make(chan struct{})
		parkDone := make(chan struct{})
		go func() {
			defer close(parkDone)
			_ = rawTCP.Write(func(uintptr) bool {
				close(parked)
				<-release
				return true
			})
		}()
		<-parked
		nbDone := make(chan struct{})
		go func() {
			defer close(nbDone)
			_, _ = sendControlRecordNonBlock(rawTCP, recordTypeHandshake, []byte{typeKeyUpdate, 0, 0, 1, 0})
		}()
		select {
		case <-nbDone:
		case <-time.After(time.Second):
			close(release)
			<-parkDone
			t.Fatal("sendControlRecordNonBlock blocked while RawConn.Write held poll.FD writeLock")
		}
		close(release)
		<-parkDone

		// Partial write (n > 0) with EAGAIN still reports wireSent=true and fails closed TX.
		sentPartial, errPartial := sendControlRecordNonBlockWith(rc, recordTypeHandshake, []byte{typeKeyUpdate, 0, 0, 1, 0}, func(int, []byte, []byte, unix.Sockaddr, int) (int, error) {
			return 2, syscall.EAGAIN
		})
		if !sentPartial || errPartial == nil {
			t.Fatalf("partial non-block send = (%v, %v), want (true, non-nil)", sentPartial, errPartial)
		}

		st, peer, h, closes := newTestKTLSState(t)
		go io.Copy(io.Discard, peer)
		sendAttempt := 0
		h.sendRecordFn = func(byte, []byte) (bool, error) {
			sendAttempt++
			if sendAttempt == 1 {
				return false, errWouldBlock
			}
			return true, nil
		}
		txRotations := 0
		h.setCryptoInfoFn = func(dir int, _ uint16, _ uint16, _, _, _ []byte) error {
			if dir == TLS_TX {
				txRotations++
			}
			return nil
		}
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			ku := makeHandshakeMsg(typeKeyUpdate, []byte{1})
			copy(dst, ku)
			return recordTypeHandshake, len(ku), nil
		}
		if err := h.Handle(); err != nil {
			t.Fatalf("Handle on EAGAIN must not fail RX, got %v", err)
		}
		if !h.txKeyUpdatePending.Load() || h.rxBroken.Load() || h.txBroken.Load() || closes.Load() != 0 {
			t.Fatalf("unexpected state after EAGAIN: pending=%v rx=%v tx=%v closes=%d",
				h.txKeyUpdatePending.Load(), h.rxBroken.Load(), h.txBroken.Load(), closes.Load())
		}
		if _, err := st.Write([]byte("flush")); err != nil {
			t.Fatalf("Write flush failed: %v", err)
		}
		if sendAttempt != 2 || txRotations != 1 || h.txKeyUpdatePending.Load() {
			t.Fatalf("expected flush on Write: sendAttempt=%d txRotations=%d pending=%v",
				sendAttempt, txRotations, h.txKeyUpdatePending.Load())
		}
	})

	t.Run("CloseWrite and Close clear txKeyUpdatePending without sending KeyUpdate(0)", func(t *testing.T) {
		st, _, h, _ := newTestKTLSState(t)
		h.txKeyUpdatePending.Store(true)
		h.sendRecordFn = func(typ byte, data []byte) (bool, error) {
			if typ == recordTypeHandshake {
				t.Fatal("CloseWrite must not send KeyUpdate(0)")
			}
			return true, nil
		}
		if err := st.CloseWrite(false); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		if h.txKeyUpdatePending.Load() {
			t.Fatal("expected txKeyUpdatePending cleared on CloseWrite")
		}

		st2, _, h2, _ := newTestKTLSState(t)
		h2.txKeyUpdatePending.Store(true)
		h2.sendRecordFn = func(typ byte, _ []byte) (bool, error) {
			if typ == recordTypeHandshake {
				t.Fatal("Close must not send KeyUpdate(0)")
			}
			return true, nil
		}
		if err := st2.Close(true); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if h2.txKeyUpdatePending.Load() {
			t.Fatal("expected txKeyUpdatePending cleared on Close")
		}
	})

	t.Run("partial KeyUpdate(1) send fails closed TX", func(t *testing.T) {
		h := newMockHandler()
		var closed int
		h.closeConn = func() error { closed++; return nil }
		h.recvRecordFn = func(dst []byte) (byte, int, error) {
			ku := makeHandshakeMsg(typeKeyUpdate, []byte{1})
			copy(dst, ku)
			return recordTypeHandshake, len(ku), nil
		}
		h.setCryptoInfoFn = func(int, uint16, uint16, []byte, []byte, []byte) error { return nil }
		h.sendRecordFn = func(byte, []byte) (bool, error) { return true, io.ErrShortWrite }
		err := h.Handle()
		if !isKeyRotationDesync(err) || !h.txBroken.Load() || closed != 1 || h.txKeyUpdatePending.Load() {
			t.Fatalf("expected desync fail-closed on partial send, got err=%v txBroken=%v closed=%d pending=%v",
				err, h.txBroken.Load(), closed, h.txKeyUpdatePending.Load())
		}
	})
}

func TestControlRecord_RecvNegativeCases(t *testing.T) {
	rc := &fakeRawConn{}
	buf := make([]byte, 16)

	for _, tc := range []struct {
		name string
		fn   func(fd int, p, oob []byte, flags int) (int, int, int, syscall.Sockaddr, error)
	}{
		{
			name: "MSG_TRUNC",
			fn: func(int, []byte, []byte, int) (int, int, int, syscall.Sockaddr, error) {
				return 4, 0, syscall.MSG_TRUNC, nil, nil
			},
		},
		{
			name: "MSG_CTRUNC",
			fn: func(int, []byte, []byte, int) (int, int, int, syscall.Sockaddr, error) {
				return 4, 0, syscall.MSG_CTRUNC, nil, nil
			},
		},
		{
			name: "malformed cmsg len too small",
			fn: func(_ int, _, oob []byte, _ int) (int, int, int, syscall.Sockaddr, error) {
				hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
				hdr.Level = SOL_TLS
				hdr.Type = TLS_GET_RECORD_TYPE
				hdr.SetLen(1)
				return 2, syscall.CmsgSpace(1), 0, nil, nil
			},
		},
		{
			name: "missing TLS_GET_RECORD_TYPE",
			fn: func(_ int, _, oob []byte, _ int) (int, int, int, syscall.Sockaddr, error) {
				hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
				hdr.Level = syscall.SOL_SOCKET
				hdr.Type = 99
				hdr.SetLen(syscall.CmsgLen(1))
				return 2, syscall.CmsgSpace(1), 0, nil, nil
			},
		},
		{
			name: "recordType zero",
			fn: func(_ int, _, oob []byte, _ int) (int, int, int, syscall.Sockaddr, error) {
				hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
				hdr.Level = SOL_TLS
				hdr.Type = TLS_GET_RECORD_TYPE
				hdr.SetLen(syscall.CmsgLen(1))
				oob[syscall.CmsgLen(0)] = 0
				return 2, syscall.CmsgSpace(1), 0, nil, nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := recvControlRecordWith(rc, buf, tc.fn)
			if err == nil || !isControlRecordProtocolError(err) {
				t.Fatalf("expected controlRecordProtocolError, got %v", err)
			}
			h := newMockHandler()
			var closed int
			h.closeConn = func() error { closed++; return nil }
			h.recvRecordFn = func([]byte) (byte, int, error) { return 0, 0, err }
			if herr := h.Handle(); herr == nil {
				t.Fatal("expected Handle error")
			}
			if !h.rxBroken.Load() || !h.txBroken.Load() || closed != 1 {
				t.Fatalf("expected fail-closed on %s, got rx=%v tx=%v closed=%d", tc.name, h.rxBroken.Load(), h.txBroken.Load(), closed)
			}
		})
	}

	t.Run("0-byte ApplicationData with valid cmsg returns (0, nil)", func(t *testing.T) {
		typ, n, err := recvControlRecordWith(rc, buf, func(_ int, _, oob []byte, _ int) (int, int, int, syscall.Sockaddr, error) {
			hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
			hdr.Level = SOL_TLS
			hdr.Type = TLS_GET_RECORD_TYPE
			hdr.SetLen(syscall.CmsgLen(1))
			oob[syscall.CmsgLen(0)] = recordTypeApplicationData
			return 0, syscall.CmsgSpace(1), 0, nil, nil
		})
		if err != nil || typ != recordTypeApplicationData || n != 0 {
			t.Fatalf("got (%d, %d, %v), want (23, 0, nil)", typ, n, err)
		}
	})

	t.Run("read deadline timeout does not fail closed", func(t *testing.T) {
		h := newMockHandler()
		var closed int
		h.closeConn = func() error { closed++; return nil }
		h.recvRecordFn = func([]byte) (byte, int, error) { return 0, 0, os.ErrDeadlineExceeded }
		if err := h.Handle(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected ErrDeadlineExceeded, got %v", err)
		}
		if h.rxBroken.Load() || h.txBroken.Load() || closed != 0 {
			t.Fatalf("timeout must not fail closed: rx=%v tx=%v closed=%d", h.rxBroken.Load(), h.txBroken.Load(), closed)
		}
	})
}

func TestConnCloseWrite_SuppressedProxyProtoConcurrentWithRead(t *testing.T) {
	cert := generateTestCert(t)
	cliRaw, srvRaw := mustLoopbackTCPPair(t)

	// Wrap server TCPConn in *proxyproto.Conn and coalesce PROXY v1 header + TLS bytes.
	pc := proxyproto.NewConn(srvRaw)
	srv := Server(pc, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
	}).(*Conn)
	defer srv.Close()

	if _, err := cliRaw.Write([]byte("PROXY TCP4 203.0.113.10 198.51.100.1 40000 443\r\n")); err != nil {
		t.Fatal(err)
	}
	cli := Client(cliRaw, &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	}).(*Conn)
	defer cli.Close()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("cli.Handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("srv.Handshake: %v", err)
	}

	// Also verify CloseWrite sends FIN even when a fresh *proxyproto.Conn has unread bufReader.
	cliRaw2, srvRaw2 := mustLoopbackTCPPair(t)
	pc2 := proxyproto.NewConn(srvRaw2)
	c2 := &Conn{Conn: gotls.Server(pc2, &gotls.Config{Certificates: []gotls.Certificate{cert}})}
	c2.SuppressCloseNotify()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = cliRaw2.Write([]byte("PROXY TCP4 203.0.113.11 198.51.100.1 40001 443\r\nHELLO"))
		_ = pc2.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 5)
		_, _ = io.ReadFull(pc2, buf)
	}()
	var cwErr error
	go func() {
		defer wg.Done()
		cwErr = c2.CloseWrite()
	}()
	wg.Wait()
	if cwErr != nil {
		t.Fatalf("suppressed CloseWrite on *proxyproto.Conn failed: %v", cwErr)
	}
	_ = cliRaw2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := cliRaw2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected peer io.EOF (TCP FIN) from suppressed CloseWrite on unread *proxyproto.Conn, got %v", err)
	}

	// Race suppressed CloseWrite vs Read on the handshaked TLS *proxyproto.Conn.
	srv.SuppressCloseNotify()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_ = srv.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = srv.Read(make([]byte, 16))
	}()
	if err := srv.CloseWrite(); err != nil {
		t.Fatalf("srv.CloseWrite: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := cli.Read(make([]byte, 16)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected cli io.EOF from srv TCP FIN, got %v", err)
	}
	<-readDone
}

type stalledWriteConn struct {
	net.Conn
	stallWrite atomic.Bool
	closed     chan struct{}
	closeOnce  sync.Once
}

func newStalledWriteConn(inner net.Conn) *stalledWriteConn {
	return &stalledWriteConn{Conn: inner, closed: make(chan struct{})}
}

func (c *stalledWriteConn) Write(p []byte) (int, error) {
	if c.stallWrite.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *stalledWriteConn) SetWriteDeadline(time.Time) error {
	// Intentionally ignore write deadline to simulate crypto/tls overwriting it to 5s.
	return nil
}

func (c *stalledWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestUserspaceClose_BoundedBy250msAfterFunc(t *testing.T) {
	cert := generateTestCert(t)

	t.Run("Conn.Close", func(t *testing.T) {
		cliRaw, srvRaw := mustLoopbackTCPPair(t)
		stalled := newStalledWriteConn(cliRaw)
		srv := gotls.Server(srvRaw, &gotls.Config{Certificates: []gotls.Certificate{cert}})
		cli := Client(stalled, &gotls.Config{InsecureSkipVerify: true}).(*Conn)
		defer srv.Close()

		errCh := make(chan error, 1)
		go func() { errCh <- srv.Handshake() }()
		if err := cli.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		stalled.stallWrite.Store(true)
		start := time.Now()
		_ = cli.Close()
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("Conn.Close took %v (expected ~%v, not 5s)", elapsed, tlsCloseTimeout)
		}
		if elapsed < tlsCloseTimeout/2 {
			t.Fatalf("Conn.Close returned unexpectedly fast (%v) while stalled", elapsed)
		}
	})

	t.Run("UConn.Close", func(t *testing.T) {
		cliRaw, srvRaw := mustLoopbackTCPPair(t)
		stalled := newStalledWriteConn(cliRaw)
		srv := gotls.Server(srvRaw, &gotls.Config{Certificates: []gotls.Certificate{cert}})
		ucli := UClient(stalled, &gotls.Config{InsecureSkipVerify: true}, &utls.HelloGolang).(*UConn)
		defer srv.Close()

		errCh := make(chan error, 1)
		go func() { errCh <- srv.Handshake() }()
		if err := ucli.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		stalled.stallWrite.Store(true)
		start := time.Now()
		_ = ucli.Close()
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("UConn.Close took %v (expected ~%v, not 5s)", elapsed, tlsCloseTimeout)
		}
		if elapsed < tlsCloseTimeout/2 {
			t.Fatalf("UConn.Close returned unexpectedly fast (%v) while stalled", elapsed)
		}
	})
}

func TestKeyCaptureGating_ClientStockAndServerGated(t *testing.T) {
	// Ensure ktlsSupportOnce has run before reading/mutating ktlsSupportOK.
	origSupported := KTLSSupportedCached()
	t.Cleanup(func() { ktlsSupportOK.Store(origSupported) })

	cliRaw, srvRaw := mustLoopbackTCPPair(t)
	cfg := &gotls.Config{InsecureSkipVerify: true, MinVersion: gotls.VersionTLS13}

	// Even when kTLS is marked supported, Client() stays stock with no KeyCapture.
	ktlsSupportOK.Store(true)
	cc := Client(cliRaw, cfg).(*Conn)
	if cc.capture != nil {
		t.Fatal("Client() must not install KeyCapture")
	}

	// Server() installs KeyCapture when kTLS is supported and conn is TCP-backed
	// (including unread *proxyproto.Conn wrapping *net.TCPConn).
	sc := Server(srvRaw, cfg).(*Conn)
	if sc.capture == nil {
		t.Fatal("Server() on *net.TCPConn should install KeyCapture when kTLS supported")
	}
	sc.capture.clientSecret = []byte{1, 2, 3, 4}
	rawSec := sc.capture.clientSecret
	sc.ClearKeyCapture()
	if rawSec[0] != 0 {
		t.Fatal("ClearKeyCapture must zero captured secrets")
	}
	if cs, ss := sc.capture.secrets(); cs != nil || ss != nil {
		t.Fatal("expected nil secrets after ClearKeyCapture")
	}

	pc := proxyproto.NewConn(srvRaw)
	scPP := Server(pc, cfg).(*Conn)
	if scPP.capture == nil {
		t.Fatal("Server() on unread *proxyproto.Conn wrapping *net.TCPConn should install KeyCapture")
	}
	scPP.ClearKeyCapture()

	// Server() skips KeyCapture on non-TCP connections.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	scPipe := Server(p1, cfg).(*Conn)
	if scPipe.capture != nil {
		t.Fatal("Server() on non-TCP pipe must not install KeyCapture")
	}

	// Server() skips KeyCapture when kTLS is unsupported.
	ktlsSupportOK.Store(false)
	scNoKTLS := Server(srvRaw, cfg).(*Conn)
	if scNoKTLS.capture != nil {
		t.Fatal("Server() must not install KeyCapture when KTLSSupportedCached() is false")
	}
}

func TestNilReceivers_AndLayoutValidation(t *testing.T) {
	var nilConn *Conn
	if _, err := nilConn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Conn.Read = %v, want ErrClosed", err)
	}
	if _, err := nilConn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil Conn.Write = %v, want ErrClosed", err)
	}
	nilConn.SuppressCloseNotify()
	nilConn.ClearKeyCapture()
	if err := nilConn.Close(); err != nil {
		t.Fatalf("nil Conn.Close = %v, want nil", err)
	}
	if nilConn.KTLSKeyUpdateHandler() != nil {
		t.Fatal("nil Conn.KTLSKeyUpdateHandler must be nil")
	}
	if st := nilConn.KTLSEnabled(); st.Enabled {
		t.Fatal("nil Conn.KTLSEnabled must be empty")
	}
	var nilUConn *UConn
	nilUConn.SuppressCloseNotify()
	if err := nilUConn.Close(); err != nil {
		t.Fatalf("nil UConn.Close = %v, want nil", err)
	}
	var nilHandler *KTLSKeyUpdateHandler
	if nilHandler.CipherSuiteID() != 0 {
		t.Fatal("nil handler CipherSuiteID must be 0")
	}
	closedConn := &Conn{Conn: &gotls.Conn{}}
	closedConn.closed.Store(true)
	if st, err := TryEnableKTLS(closedConn); st.Enabled || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("TryEnableKTLS on closed conn = (%+v, %v), want (empty, net.ErrClosed)", st, err)
	}

	// Missing trafficSecret must fail layout validation.
	type badHalfConnNoSecret struct {
		err error
		seq [8]byte
	}
	type badTLSConnNoSecret struct {
		isHandshakeComplete atomic.Bool
		closeNotifySent     bool
		in, out             badHalfConnNoSecret
		input               bytes.Reader
		rawInput            bytes.Buffer
		hand                bytes.Buffer
	}
	if _, err := ExtractTLSRecordState(&badTLSConnNoSecret{}); err == nil {
		t.Fatal("expected layout error when trafficSecret is missing")
	}

	// Promoted (embedded, len(Index) > 1) trafficSecret must fail layout validation.
	type embeddedSecret struct {
		trafficSecret []byte
	}
	type badHalfConnEmbedded struct {
		err error
		seq [8]byte
		embeddedSecret
	}
	type badTLSConnEmbedded struct {
		isHandshakeComplete atomic.Bool
		closeNotifySent     bool
		in, out             badHalfConnEmbedded
		input               bytes.Reader
		rawInput            bytes.Buffer
		hand                bytes.Buffer
	}
	if _, err := ExtractTLSRecordState(&badTLSConnEmbedded{}); err == nil {
		t.Fatal("expected layout error when trafficSecret is promoted via embedding")
	}

	// drainInput calls inputReader.Reset(nil) even when already empty.
	r := bytes.NewReader([]byte("abc"))
	_, _ = io.ReadAll(r)
	if r.Size() != 3 {
		t.Fatalf("expected Size()==3 before drainInput, got %d", r.Size())
	}
	st := TLSRecordState{inputReader: r}
	if got := st.drainInput(); got != nil {
		t.Fatalf("expected nil from empty drainInput, got %q", got)
	}
	if r.Size() != 0 {
		t.Fatalf("expected inputReader.Reset(nil) (Size()==0), got %d", r.Size())
	}
}
