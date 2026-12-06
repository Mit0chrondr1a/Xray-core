package reality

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
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	gonet "net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/reality"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func overrideKTLSSupported(t *testing.T, supported bool) {
	t.Helper()
	t.Cleanup(OverrideKTLSSupportedForTest(func() bool { return supported }))
}

func mustLoopbackTCPPair(t *testing.T) (*gonet.TCPConn, *gonet.TCPConn) {
	t.Helper()
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan gonet.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		srvCh <- c
	}()

	cli, err := gonet.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout: %v", err)
	}

	var srv gonet.Conn
	select {
	case srv = <-srvCh:
	case aerr := <-errCh:
		_ = cli.Close()
		t.Fatalf("Accept: %v", aerr)
	case <-time.After(5 * time.Second):
		_ = cli.Close()
		t.Fatal("Accept timed out")
	}

	cliTCP := cli.(*gonet.TCPConn)
	srvTCP := srv.(*gonet.TCPConn)
	deadline := time.Now().Add(5 * time.Second)
	_ = cliTCP.SetDeadline(deadline)
	_ = srvTCP.SetDeadline(deadline)
	t.Cleanup(func() {
		_ = cliTCP.Close()
		_ = srvTCP.Close()
	})
	return cliTCP, srvTCP
}

func makeTLSRecord(ct byte, ver uint16, payload []byte) []byte {
	rec := make([]byte, tlsRecordHeaderLen+len(payload))
	rec[0] = ct
	binary.BigEndian.PutUint16(rec[1:3], ver)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[tlsRecordHeaderLen:], payload)
	return rec
}

func TestRecordCapConn_ExactRecordBoundaries(t *testing.T) {
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	if capConn == nil {
		t.Fatal("expected non-nil recordCapConn for *net.TCPConn")
	}
	capConn.EnableCap()

	recs := [][]byte{
		makeTLSRecord(20, 0x0303, []byte{1}),
		makeTLSRecord(22, 0x0303, bytes.Repeat([]byte("f"), 53)),
		makeTLSRecord(23, 0x0303, bytes.Repeat([]byte("a"), 415)),
		makeTLSRecord(23, 0x0303, bytes.Repeat([]byte("b"), 1395)),
	}
	var coalesced bytes.Buffer
	for _, r := range recs {
		coalesced.Write(r)
	}
	if _, err := cli.Write(coalesced.Bytes()); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	_ = cli.CloseWrite()

	scratch := make([]byte, 8192)
	for i, wantRec := range recs {
		nHdr, err := capConn.Read(scratch)
		if err != nil {
			t.Fatalf("record %d header Read: %v", i, err)
		}
		if nHdr != tlsRecordHeaderLen {
			t.Fatalf("record %d header Read = %d bytes, want %d", i, nHdr, tlsRecordHeaderLen)
		}
		wantBody := len(wantRec) - tlsRecordHeaderLen
		nBody, err := capConn.Read(scratch[nHdr:])
		if err != nil {
			t.Fatalf("record %d body Read: %v", i, err)
		}
		if nBody != wantBody {
			t.Fatalf("record %d body Read = %d bytes, want %d", i, nBody, wantBody)
		}
		if !bytes.Equal(scratch[:nHdr+nBody], wantRec) {
			t.Fatalf("record %d payload mismatch", i)
		}
	}

	n, err := capConn.Read(scratch)
	if n != 0 || err != io.EOF {
		t.Fatalf("after all records Read = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestRecordCapConn_SmallCallerBuffersAndEmptyRead(t *testing.T) {
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	capConn.EnableCap()

	rec1 := makeTLSRecord(23, 0x0303, []byte("hello-world!"))
	rec2 := makeTLSRecord(23, 0x0303, []byte("next"))
	if _, err := cli.Write(append(append([]byte(nil), rec1...), rec2...)); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	_ = cli.CloseWrite()

	if n, err := capConn.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty Read = (%d, %v), want (0, nil)", n, err)
	}

	// Read header byte-by-byte, then body 2 bytes at a time, using a large final buffer
	// on the last chunk of rec1 to verify it still stops at rec1's boundary.
	var got []byte
	one := make([]byte, 1)
	for range tlsRecordHeaderLen {
		n, err := io.ReadFull(capConn, one)
		if err != nil || n != 1 {
			t.Fatalf("1-byte header ReadFull = (%d, %v)", n, err)
		}
		got = append(got, one...)
	}
	two := make([]byte, 2)
	for len(got) < len(rec1)-1 {
		n, err := capConn.Read(two)
		if err != nil {
			t.Fatalf("partial body Read: %v", err)
		}
		got = append(got, two[:n]...)
	}
	if len(got) < len(rec1) {
		big := make([]byte, 4096)
		n, err := capConn.Read(big)
		if err != nil {
			t.Fatalf("final rec1 body Read: %v", err)
		}
		got = append(got, big[:n]...)
	}
	if !bytes.Equal(got, rec1) {
		t.Fatalf("rec1 = %q, want %q", got, rec1)
	}

	// Now rec2's header must come next cleanly.
	big := make([]byte, 4096)
	nHdr, err := capConn.Read(big)
	if err != nil || nHdr != tlsRecordHeaderLen {
		t.Fatalf("rec2 header = (%d, %v), want (%d, nil)", nHdr, err, tlsRecordHeaderLen)
	}
	nBody, err := capConn.Read(big[nHdr:])
	if err != nil || !bytes.Equal(big[:nHdr+nBody], rec2) {
		t.Fatalf("rec2 = (%q, %v), want %q", big[:nHdr+nBody], err, rec2)
	}
}

func TestRecordCapConn_ZeroLengthRecord(t *testing.T) {
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	capConn.EnableCap()

	rec0 := makeTLSRecord(23, 0x0303, nil)
	rec1 := makeTLSRecord(23, 0x0303, []byte("after-zero"))
	if _, err := cli.Write(append(append([]byte(nil), rec0...), rec1...)); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	_ = cli.CloseWrite()

	buf := make([]byte, 128)
	n, err := capConn.Read(buf)
	if err != nil || n != tlsRecordHeaderLen || !bytes.Equal(buf[:n], rec0) {
		t.Fatalf("zero record Read = (%d, %v, %x)", n, err, buf[:n])
	}
	nHdr, err := capConn.Read(buf)
	if err != nil || nHdr != tlsRecordHeaderLen {
		t.Fatalf("rec1 header = (%d, %v)", nHdr, err)
	}
	nBody, err := capConn.Read(buf[nHdr:])
	if err != nil || !bytes.Equal(buf[:nHdr+nBody], rec1) {
		t.Fatalf("rec1 = (%x, %v), want %x", buf[:nHdr+nBody], err, rec1)
	}
}

func TestRecordCapConn_InvalidHeaderAutoDisablesWithoutDroppingBytes(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{
			name: "http_get",
			data: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		},
		{
			name: "bad_major_version",
			data: []byte{0x17, 0x02, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5},
		},
		{
			name: "bad_minor_version_01",
			data: []byte{0x17, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5},
		},
		{
			name: "bad_minor_version_02",
			data: []byte{0x17, 0x03, 0x02, 0x00, 0x05, 1, 2, 3, 4, 5},
		},
		{
			name: "bad_minor_version_04",
			data: []byte{0x17, 0x03, 0x04, 0x00, 0x05, 1, 2, 3, 4, 5},
		},
		{
			name: "bad_minor_version_05",
			data: []byte{0x17, 0x03, 0x05, 0x00, 0x05, 1, 2, 3, 4, 5},
		},
		{
			name: "oversized_tls13_record",
			data: func() []byte {
				b := make([]byte, 32)
				b[0], b[1], b[2] = 0x17, 0x03, 0x03
				binary.BigEndian.PutUint16(b[3:5], 16384+256+1)
				return b
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := mustLoopbackTCPPair(t)
			capConn := newRecordCapConn(srv)
			var autoCalls atomic.Int32
			capConn.onAutoDisable = func() { autoCalls.Add(1) }
			capConn.EnableCap()

			if _, err := cli.Write(tc.data); err != nil {
				t.Fatalf("cli.Write: %v", err)
			}
			_ = cli.CloseWrite()

			got, err := io.ReadAll(capConn)
			if err != nil {
				t.Fatalf("io.ReadAll: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("bytes mismatch: got %x, want %x", got, tc.data)
			}
			if capConn.IsCapped() {
				t.Fatal("expected capping to auto-disable on invalid header")
			}
			if autoCalls.Load() != 1 {
				t.Fatalf("onAutoDisable calls = %d, want 1", autoCalls.Load())
			}
		})
	}
}

func TestRecordCapConn_MaxCappedRecordsAutoDisablesAndClearsCapture(t *testing.T) {
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	var autoCalls atomic.Int32
	kc := tls.NewKeyCapture(capConn.EnableCap)
	capConn.onAutoDisable = func() {
		autoCalls.Add(1)
		kc.Clear()
	}

	if _, err := kc.Write([]byte("CLIENT_TRAFFIC_SECRET_0 deadbeef aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")); err != nil {
		t.Fatalf("kc.Write client secret: %v", err)
	}
	if _, err := kc.Write([]byte("SERVER_TRAFFIC_SECRET_0 deadbeef bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n")); err != nil {
		t.Fatalf("kc.Write server secret: %v", err)
	}
	if !capConn.IsCapped() {
		t.Fatal("expected capConn to arm synchronously on SERVER_TRAFFIC_SECRET_0")
	}

	var payload bytes.Buffer
	for range maxCappedRecords + 2 {
		payload.Write(makeTLSRecord(23, 0x0303, []byte("0123456789")))
	}
	if _, err := cli.Write(payload.Bytes()); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	_ = cli.CloseWrite()

	scratch := make([]byte, 4096)
	var all []byte
	for i := range maxCappedRecords {
		nHdr, err := capConn.Read(scratch)
		if err != nil || nHdr != tlsRecordHeaderLen {
			t.Fatalf("record %d header = (%d, %v)", i, nHdr, err)
		}
		all = append(all, scratch[:nHdr]...)
		nBody, err := capConn.Read(scratch)
		if err != nil || nBody != 10 {
			t.Fatalf("record %d body = (%d, %v)", i, nBody, err)
		}
		all = append(all, scratch[:nBody]...)
	}

	if capConn.IsCapped() {
		t.Fatal("expected capConn to auto-disable after maxCappedRecords")
	}
	if autoCalls.Load() != 1 {
		t.Fatalf("onAutoDisable calls = %d, want 1", autoCalls.Load())
	}

	// Remaining 2 records should now read coalesced in a single un-capped Read.
	rest, err := io.ReadAll(capConn)
	if err != nil {
		t.Fatalf("io.ReadAll rest: %v", err)
	}
	all = append(all, rest...)
	if !bytes.Equal(all, payload.Bytes()) {
		t.Fatalf("total stream mismatch: got %d bytes, want %d bytes", len(all), payload.Len())
	}
}

func TestRecordCapConn_DisableLatchAndMidRecordDisable(t *testing.T) {
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	capConn.DisableCap()
	capConn.EnableCap()
	if capConn.IsCapped() {
		t.Fatal("expected DisableCap latch to permanently prevent EnableCap")
	}

	cli2, srv2 := mustLoopbackTCPPair(t)
	capConn2 := newRecordCapConn(srv2)
	capConn2.EnableCap()
	rec1 := makeTLSRecord(23, 0x0303, bytes.Repeat([]byte("x"), 64))
	rec2 := makeTLSRecord(23, 0x0303, []byte("tail"))
	want := append(append([]byte(nil), rec1...), rec2...)
	if _, err := cli2.Write(want); err != nil {
		t.Fatalf("cli2.Write: %v", err)
	}
	_ = cli2.CloseWrite()

	// Read header + 10 bytes of rec1 while capped, then DisableCap mid-record.
	hdr := make([]byte, tlsRecordHeaderLen)
	if _, err := io.ReadFull(capConn2, hdr); err != nil {
		t.Fatalf("hdr ReadFull: %v", err)
	}
	part := make([]byte, 10)
	if _, err := io.ReadFull(capConn2, part); err != nil {
		t.Fatalf("part ReadFull: %v", err)
	}
	capConn2.DisableCap()
	rem, err := io.ReadAll(capConn2)
	if err != nil {
		t.Fatalf("rem ReadAll: %v", err)
	}
	var got []byte
	got = append(got, hdr...)
	got = append(got, part...)
	got = append(got, rem...)
	if !bytes.Equal(got, want) {
		t.Fatalf("mid-record disable stream mismatch: got %d, want %d", len(got), len(want))
	}
	_ = cli.Close()
}

func TestRecordCapConn_TLS13HandshakeAndExtractRecordState(t *testing.T) {
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	cert := newSelfSignedTestCert(t)

	kc := tls.NewKeyCapture(capConn.EnableCap)
	defer kc.Clear()

	srvTLS := gotls.Server(capConn, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
		MaxVersion:   gotls.VersionTLS13,
		KeyLogWriter: kc,
	})
	cliTLS := gotls.Client(cli, &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
		MaxVersion:         gotls.VersionTLS13,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- cliTLS.Handshake() }()
	if err := srvTLS.Handshake(); err != nil {
		t.Fatalf("srvTLS.Handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("cliTLS.Handshake: %v", err)
	}
	if !capConn.IsCapped() {
		t.Fatal("expected KeyLogWriter SERVER_TRAFFIC_SECRET_0 to arm recordCapConn")
	}

	// Send two application records back-to-back from client so they arrive pipelined.
	if _, err := cliTLS.Write([]byte("first-pipelined-record")); err != nil {
		t.Fatalf("cliTLS.Write #1: %v", err)
	}
	if _, err := cliTLS.Write([]byte("second-pipelined-record")); err != nil {
		t.Fatalf("cliTLS.Write #2: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	buf := make([]byte, 128)
	n, err := srvTLS.Read(buf)
	if err != nil {
		t.Fatalf("srvTLS.Read #1: %v", err)
	}
	if string(buf[:n]) != "first-pipelined-record" {
		t.Fatalf("first read = %q, want %q", buf[:n], "first-pipelined-record")
	}

	if runtime.GOOS == "linux" {
		if _, err := tls.ExtractTLSRecordState(srvTLS); err != nil {
			t.Fatalf("ExtractTLSRecordState right after 1st pipelined record failed: %v", err)
		}
	}

	capConn.DisableCap()
	n, err = srvTLS.Read(buf)
	if err != nil {
		t.Fatalf("srvTLS.Read #2: %v", err)
	}
	if string(buf[:n]) != "second-pipelined-record" {
		t.Fatalf("second read = %q, want %q", buf[:n], "second-pipelined-record")
	}
}

func TestRecordCapConn_ProxyProtoPassthroughAndCapping(t *testing.T) {
	t.Run("unread_proxyproto_fails_closed_and_writes_passthrough", func(t *testing.T) {
		cli, srv := mustLoopbackTCPPair(t)
		pc := proxyproto.NewConn(srv)
		capConn := newRecordCapConn(pc)
		if capConn == nil {
			t.Fatal("expected non-nil recordCapConn for *proxyproto.Conn over *net.TCPConn")
		}

		// Send PROXY v1 header + body in one TCP write so pc buffers trailer bytes.
		body := "probe-passthrough-body"
		msg := fmt.Sprintf("PROXY TCP4 198.51.100.10 203.0.113.20 51234 443\r\n%s", body)
		if _, err := cli.Write([]byte(msg)); err != nil {
			t.Fatalf("cli.Write: %v", err)
		}
		_ = cli.CloseWrite()

		if gotIP := pc.RemoteAddr().String(); gotIP != "198.51.100.10:51234" {
			t.Fatalf("pc.RemoteAddr() = %q, want 198.51.100.10:51234", gotIP)
		}

		// Before draining pc.bufReader, UnderlyingTCPConn must fail closed.
		if _, ok := capConn.UnderlyingTCPConn(); ok {
			t.Fatal("expected UnderlyingTCPConn to return false while proxyproto.Conn still has buffered bytes")
		}

		// Uncapped WriteTo must drain trailer + socket without dropping bytes.
		var out bytes.Buffer
		if _, err := capConn.WriteTo(&out); err != nil {
			t.Fatalf("capConn.WriteTo uncapped: %v", err)
		}
		if out.String() != body {
			t.Fatalf("WriteTo output = %q, want %q", out.String(), body)
		}
		if tc, ok := capConn.UnderlyingTCPConn(); !ok || tc != srv {
			t.Fatalf("expected UnderlyingTCPConn() == (%p, true) after drain, got (%p, %v)", srv, tc, ok)
		}
	})

	t.Run("uncapped_ReadFrom_and_capped_WriteTo", func(t *testing.T) {
		cli, srv := mustLoopbackTCPPair(t)
		capConn := newRecordCapConn(srv)

		// Uncapped ReadFrom writes to srv -> read from cli.
		in := bytes.NewBufferString("mirror-downlink")
		n, err := capConn.ReadFrom(in)
		if err != nil || n != int64(len("mirror-downlink")) {
			t.Fatalf("capConn.ReadFrom = (%d, %v)", n, err)
		}
		_ = srv.CloseWrite()
		got, err := io.ReadAll(cli)
		if err != nil || string(got) != "mirror-downlink" {
			t.Fatalf("cli ReadAll = (%q, %v)", got, err)
		}

		// Capped WriteTo falls back through capped Read.
		cli2, srv2 := mustLoopbackTCPPair(t)
		capConn2 := newRecordCapConn(srv2)
		capConn2.EnableCap()
		rec := makeTLSRecord(23, 0x0303, []byte("capped-wt"))
		if _, err := cli2.Write(rec); err != nil {
			t.Fatalf("cli2.Write: %v", err)
		}
		_ = cli2.CloseWrite()
		var out2 bytes.Buffer
		if _, err := capConn2.WriteTo(&out2); err != nil {
			t.Fatalf("capConn2.WriteTo capped: %v", err)
		}
		if !bytes.Equal(out2.Bytes(), rec) {
			t.Fatalf("capped WriteTo = %x, want %x", out2.Bytes(), rec)
		}
	})
}

func TestRecordCapConn_NonTCPAndUnwrap(t *testing.T) {
	if got := newRecordCapConn(nil); got != nil {
		t.Fatal("expected nil for nil conn")
	}
	p1, p2 := gonet.Pipe()
	defer p1.Close()
	defer p2.Close()
	if got := newRecordCapConn(p1); got != nil {
		t.Fatal("expected nil for net.Pipe")
	}

	if runtime.GOOS == "linux" {
		sockPath := filepath.Join(t.TempDir(), "test.sock")
		uln, err := gonet.ListenUnix("unix", &gonet.UnixAddr{Name: sockPath, Net: "unix"})
		if err != nil {
			t.Fatalf("ListenUnix: %v", err)
		}
		defer uln.Close()

		uConnCh := make(chan gonet.Conn, 1)
		go func() {
			uc, _ := uln.Accept()
			uConnCh <- uc
		}()
		uCli, err := gonet.DialUnix("unix", nil, &gonet.UnixAddr{Name: sockPath, Net: "unix"})
		if err != nil {
			t.Fatalf("DialUnix: %v", err)
		}
		defer uCli.Close()
		uSrv := <-uConnCh
		if uSrv != nil {
			defer uSrv.Close()
		}
		if got := newRecordCapConn(uCli); got != nil {
			t.Fatal("expected nil for *net.UnixConn")
		}
	}

	if got := UnwrapRecordCapConn(nil); got != nil {
		t.Fatal("expected nil for UnwrapRecordCapConn(nil)")
	}
	if got := UnwrapRecordCapConn(p1); got != p1 {
		t.Fatal("expected UnwrapRecordCapConn to preserve non-wrapped conn")
	}
	rc := &recordCapConn{Conn: &recordCapConn{Conn: p1}}
	if got := UnwrapRecordCapConn(rc); got != p1 {
		t.Fatal("expected UnwrapRecordCapConn to peel nested recordCapConn")
	}
	if rc.UnwrapConn() == nil {
		t.Fatal("expected UnwrapConn to return wrapped conn")
	}
}

func TestRealityConn_KTLSLifecycle(t *testing.T) {
	t.Run("nil_and_zero_value_safety", func(t *testing.T) {
		var nilConn *Conn
		if nilConn.KTLSActive() || nilConn.KTLSState() != nil {
			t.Fatal("nil KTLSActive must be false and KTLSState nil")
		}
		nilConn.DisableRecordCap()
		nilConn.SuppressCloseNotify()
		var nilUConn *UConn
		nilUConn.SuppressCloseNotify()
		if err := nilUConn.Close(); err != nil {
			t.Fatalf("nil UConn.Close = %v", err)
		}
		if err := (&UConn{}).Close(); err != nil {
			t.Fatalf("zero UConn.Close = %v", err)
		}
		var nilCap *recordCapConn
		if tc, ok := nilCap.UnderlyingTCPConn(); tc != nil || ok {
			t.Fatalf("nil recordCapConn.UnderlyingTCPConn = (%v, %v), want (nil, false)", tc, ok)
		}
		if got := nilCap.UnwrapConn(); got != nil {
			t.Fatalf("nil recordCapConn.UnwrapConn = %v, want nil", got)
		}
		if err := nilCap.CloseWrite(); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("nil recordCapConn.CloseWrite = %v, want ErrClosed", err)
		}
		if err := nilConn.EnableKTLS(); err != nil {
			t.Fatalf("nil EnableKTLS = %v", err)
		}
		if err := nilConn.Close(); err != nil {
			t.Fatalf("nil Close = %v", err)
		}
		if err := nilConn.CloseWrite(); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("nil CloseWrite = %v, want ErrClosed", err)
		}
		if _, err := nilConn.Read(make([]byte, 4)); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("nil Read = %v, want ErrClosed", err)
		}
		if _, err := nilConn.Write([]byte("x")); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("nil Write = %v, want ErrClosed", err)
		}

		zero := &Conn{}
		if zero.KTLSActive() || zero.KTLSState() != nil {
			t.Fatal("zero KTLSActive must be false and KTLSState nil")
		}
		zero.DisableRecordCap()
		if err := zero.EnableKTLS(); err != nil {
			t.Fatalf("zero EnableKTLS = %v", err)
		}
		if err := zero.CloseWrite(); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("zero CloseWrite = %v, want ErrClosed", err)
		}
		if _, err := zero.Read(make([]byte, 4)); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("zero Read = %v, want ErrClosed", err)
		}
		if _, err := zero.Write([]byte("x")); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("zero Write = %v, want ErrClosed", err)
		}
		if err := zero.Close(); err != nil {
			t.Fatalf("zero Close = %v", err)
		}

		// KTLSActive must require full bidirectional Enabled && TxReady && RxReady.
		partial := &Conn{}
		partial.ktls.Store(&tls.KTLSState{Enabled: true, TxReady: true, RxReady: false})
		if partial.KTLSActive() {
			t.Fatal("KTLSActive must be false for partial TX-only state")
		}
		partial.ktls.Store(&tls.KTLSState{Enabled: false, TxReady: true, RxReady: true})
		if partial.KTLSActive() {
			t.Fatal("KTLSActive must be false when Enabled=false")
		}
	})

	t.Run("idempotent_promotion_and_close", func(t *testing.T) {
		cli, srv := mustLoopbackTCPPair(t)
		_ = cli
		capConn := newRecordCapConn(srv)
		kc := tls.NewKeyCapture(capConn.EnableCap)
		_, _ = kc.Write([]byte("SERVER_TRAFFIC_SECRET_0 01 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"))

		c := &Conn{capture: kc, recordCap: capConn}
		var calls int
		fn := func(*Conn) (*tls.KTLSState, error) {
			calls++
			return &tls.KTLSState{Enabled: true, TxReady: true, RxReady: true}, nil
		}
		st1, err := c.enableKTLSWith(fn)
		if err != nil || st1 == nil || !c.KTLSActive() || c.KTLSState() != st1 {
			t.Fatalf("first enableKTLSWith = (%v, %v), active=%v, state=%p", st1, err, c.KTLSActive(), c.KTLSState())
		}
		if capConn.IsCapped() {
			t.Fatal("expected recordCapConn to be disarmed after promotion")
		}
		st2, err := c.enableKTLSWith(fn)
		if err != nil || st2 != st1 || calls != 1 {
			t.Fatalf("second enableKTLSWith = (%v, %v), calls=%d", st2, err, calls)
		}
		c.SuppressCloseNotify()
		if err := c.Close(); err != nil {
			t.Fatalf("Close after KTLSState: %v", err)
		}
	})

	t.Run("userspace_fallback_and_fatal_error_disarm_cap", func(t *testing.T) {
		cli, srv := mustLoopbackTCPPair(t)
		_ = cli
		capConn := newRecordCapConn(srv)
		capConn.EnableCap()
		c := &Conn{capture: tls.NewKeyCapture(nil), recordCap: capConn}

		st, err := c.enableKTLSWith(func(*Conn) (*tls.KTLSState, error) {
			return nil, nil
		})
		if st != nil || err != nil || capConn.IsCapped() || c.KTLSActive() {
			t.Fatalf("fallback state mismatch: st=%v err=%v capped=%v active=%v", st, err, capConn.IsCapped(), c.KTLSActive())
		}

		capConn2 := newRecordCapConn(srv)
		capConn2.EnableCap()
		c2 := &Conn{capture: tls.NewKeyCapture(nil), recordCap: capConn2}
		_, err = c2.enableKTLSWith(func(*Conn) (*tls.KTLSState, error) {
			return nil, fmt.Errorf("wrapped: %w", tls.ErrKTLSPromotionFatal)
		})
		if !errors.Is(err, tls.ErrKTLSPromotionFatal) {
			t.Fatalf("expected ErrKTLSPromotionFatal, got %v", err)
		}
		if capConn2.IsCapped() {
			t.Fatal("expected capConn2 disarmed on fatal error")
		}
	})

	t.Run("concurrent_close_and_closewrite_during_promotion", func(t *testing.T) {
		p1, p2 := gonet.Pipe()
		defer p2.Close()
		rc := reality.Client(p1, &reality.Config{ServerName: "example.com"})
		c := &Conn{Conn: rc, capture: tls.NewKeyCapture(nil)}

		entered := make(chan struct{})
		release := make(chan struct{})
		var promoteErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, promoteErr = c.enableKTLSWith(func(*Conn) (*tls.KTLSState, error) {
				close(entered)
				<-release
				return &tls.KTLSState{Enabled: true, TxReady: true, RxReady: true}, nil
			})
		}()

		<-entered
		_ = c.Close()
		close(release)
		wg.Wait()

		if !errors.Is(promoteErr, gonet.ErrClosed) {
			t.Fatalf("expected ErrClosed when Close races promotion, got %v", promoteErr)
		}

		// writeClosed prior to enableKTLSWith suppresses promotion cleanly.
		cli, srv := mustLoopbackTCPPair(t)
		_ = cli
		capConn := newRecordCapConn(srv)
		capConn.EnableCap()
		c2 := &Conn{capture: tls.NewKeyCapture(nil), recordCap: capConn}
		if err := c2.CloseWrite(); !errors.Is(err, gonet.ErrClosed) {
			t.Fatalf("CloseWrite on Conn with nil reality.Conn = %v, want ErrClosed", err)
		}
		st, err := c2.enableKTLSWith(func(*Conn) (*tls.KTLSState, error) {
			t.Fatal("promoteFn must not run after CloseWrite")
			return nil, nil
		})
		if st != nil || err != nil || capConn.IsCapped() {
			t.Fatalf("after CloseWrite: st=%v err=%v capped=%v", st, err, capConn.IsCapped())
		}

		// CloseWrite during promotion waits on promoteMu.
		p3, p4 := gonet.Pipe()
		defer p3.Close()
		defer p4.Close()
		c3 := &Conn{Conn: reality.Client(p3, &reality.Config{ServerName: "example.com"})}
		c3.SuppressCloseNotify()
		entered3 := make(chan struct{})
		release3 := make(chan struct{})
		cwDone := make(chan error, 1)
		var p3Err error
		var wg3 sync.WaitGroup
		wg3.Add(1)
		go func() {
			defer wg3.Done()
			_, p3Err = c3.enableKTLSWith(func(*Conn) (*tls.KTLSState, error) {
				close(entered3)
				<-release3
				return &tls.KTLSState{Enabled: true, TxReady: true, RxReady: true}, nil
			})
		}()
		<-entered3
		go func() {
			cwDone <- c3.CloseWrite()
		}()
		time.Sleep(15 * time.Millisecond)
		close(release3)
		wg3.Wait()
		if p3Err != nil {
			t.Fatalf("p3Err = %v", p3Err)
		}
		// st.CloseWrite on a mock KTLSState without tcpConn returns ErrClosed,
		// proving CloseWrite waited for promoteMu and took the kTLS branch instead of userspace!
		if cwErr := <-cwDone; !errors.Is(cwErr, gonet.ErrClosed) {
			t.Fatalf("expected kTLS CloseWrite on mock state to return ErrClosed, got %v", cwErr)
		}
	})
}

func mustPaddedSelfSignedCert(t *testing.T) gotls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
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
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return gotls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func mustDummyDestListener(t *testing.T) string {
	t.Helper()
	cert := mustPaddedSelfSignedCert(t)
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen dummy dest: %v", err)
	}
	destAddr := ln.Addr().String()
	for _, alpnKey := range []string{"0", "1", "2"} {
		k := destAddr + " example.com " + alpnKey
		reality.GlobalPostHandshakeRecordsLens.Store(k, []int{})
		t.Cleanup(func() { reality.GlobalPostHandshakeRecordsLens.Delete(k) })
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn gonet.Conn) {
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
	return destAddr
}

func TestRealityServer_XRAY_KTLS_Disabled(t *testing.T) {
	t.Setenv("XRAY_KTLS", "0")
	priv, err := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	if err != nil {
		t.Fatalf("DecodeString priv: %v", err)
	}
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	destAddr := mustDummyDestListener(t)
	cli, srv := mustLoopbackTCPPair(t)
	_, _ = cli.Write([]byte("not-a-tls-handshake\r\n"))
	_ = cli.Close()

	srvCfg := (&Config{
		Type:        "tcp",
		Dest:        destAddr,
		ServerNames: []string{"example.com"},
		PrivateKey:  priv,
		ShortIds:    [][]byte{shortID},
	}).GetREALITYConfig()

	_, err = Server(srv, srvCfg)
	if err == nil {
		t.Fatal("expected invalid handshake error")
	}
}

func TestRealityServer_ZeroForkKeyCaptureAndExtractRecordState(t *testing.T) {
	overrideKTLSSupported(t, true)
	priv, err := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	if err != nil {
		t.Fatalf("DecodeString priv: %v", err)
	}
	pub, err := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	if err != nil {
		t.Fatalf("DecodeString pub: %v", err)
	}
	shortID := make([]byte, 8)
	if _, err := hex.Decode(shortID, []byte("0123456789abcdef")); err != nil {
		t.Fatalf("Decode shortID: %v", err)
	}

	destAddr := mustDummyDestListener(t)
	cli, srv := mustLoopbackTCPPair(t)
	srvCfg := (&Config{
		Type:        "tcp",
		Dest:        destAddr,
		ServerNames: []string{"example.com"},
		PrivateKey:  priv,
		ShortIds:    [][]byte{shortID},
	}).GetREALITYConfig()

	cliCfg := &Config{
		Fingerprint: "chrome",
		ServerName:  "example.com",
		PublicKey:   pub,
		ShortId:     shortID,
	}

	type srvRes struct {
		conn gonet.Conn
		err  error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		c, serr := Server(srv, srvCfg)
		srvCh <- srvRes{conn: c, err: serr}
	}()

	uConn, err := UClient(cli, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatalf("UClient failed: %v", err)
	}
	defer uConn.Close()

	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("Server failed: %v", sr.err)
	}
	rc := sr.conn.(*Conn)
	defer rc.Close()

	if runtime.GOOS == "linux" {
		if rc.recordCap == nil || !rc.recordCap.IsCapped() {
			t.Fatal("expected Server on Linux to arm recordCapConn via SERVER_TRAFFIC_SECRET_0")
		}
	}

	// Send two back-to-back application records; recordCapConn must prevent the
	// first server Read from pulling the second record into Go TLS rawInput.
	if _, err := uConn.Write([]byte("vless-first")); err != nil {
		t.Fatalf("uConn.Write #1: %v", err)
	}
	if _, err := uConn.Write([]byte("vless-second")); err != nil {
		t.Fatalf("uConn.Write #2: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	buf := make([]byte, 128)
	n, err := rc.Read(buf)
	if err != nil {
		t.Fatalf("rc.Read #1: %v", err)
	}
	if string(buf[:n]) != "vless-first" {
		t.Fatalf("rc.Read #1 = %q, want %q", buf[:n], "vless-first")
	}

	if runtime.GOOS == "linux" {
		if _, err := tls.ExtractTLSRecordState(rc.Conn); err != nil {
			t.Fatalf("ExtractTLSRecordState(rc.Conn) right after first record failed: %v", err)
		}
	}

	rc.DisableRecordCap()
	if rc.recordCap != nil && rc.recordCap.IsCapped() {
		t.Fatal("expected DisableRecordCap to disarm recordCapConn")
	}

	n, err = rc.Read(buf)
	if err != nil {
		t.Fatalf("rc.Read #2: %v", err)
	}
	if string(buf[:n]) != "vless-second" {
		t.Fatalf("rc.Read #2 = %q, want %q", buf[:n], "vless-second")
	}
}

func TestRealityConn_CloseWriteSuppressCloseNotifyUserspace(t *testing.T) {
	overrideKTLSSupported(t, false)
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	destAddr := mustDummyDestListener(t)
	cli, srv := mustLoopbackTCPPair(t)
	srvCfg := (&Config{
		Type:        "tcp",
		Dest:        destAddr,
		ServerNames: []string{"example.com"},
		PrivateKey:  priv,
		ShortIds:    [][]byte{shortID},
	}).GetREALITYConfig()
	cliCfg := &Config{
		Fingerprint: "chrome",
		ServerName:  "example.com",
		PublicKey:   pub,
		ShortId:     shortID,
	}

	type srvRes struct {
		conn gonet.Conn
		err  error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		c, serr := Server(srv, srvCfg)
		srvCh <- srvRes{conn: c, err: serr}
	}()

	uConn, err := UClient(cli, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatalf("UClient failed: %v", err)
	}
	defer uConn.Close()

	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("Server failed: %v", sr.err)
	}
	rc := sr.conn.(*Conn)
	defer rc.Close()

	// SuppressCloseNotify + CloseWrite on userspace *reality.Conn must send TCP
	// FIN directly without transmitting an encrypted TLS close_notify alert.
	rc.SuppressCloseNotify()
	if err := rc.CloseWrite(); err != nil {
		t.Fatalf("rc.CloseWrite() = %v", err)
	}

	// Read raw wire bytes directly from cli; if close_notify had been sent,
	// we would see an encrypted TLS record (>0 bytes) before EOF.
	rawTail, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("raw cli ReadAll = %v", err)
	}
	if len(rawTail) != 0 {
		t.Fatalf("expected 0 wire bytes (TCP FIN without close_notify), got %d bytes (%x)", len(rawTail), rawTail)
	}
}

func TestRealityServer_SkipsRecordCapWhenKTLSDisabledOrUnsupported(t *testing.T) {
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))
	destAddr := mustDummyDestListener(t)

	cases := []struct {
		name      string
		supported bool
		envVal    string
	}{
		{name: "kernel_unsupported", supported: false, envVal: ""},
		{name: "env_kill_switch", supported: true, envVal: "0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			overrideKTLSSupported(t, tc.supported)
			if tc.envVal != "" {
				t.Setenv("XRAY_KTLS", tc.envVal)
			}

			cli, srv := mustLoopbackTCPPair(t)
			srvCfg := (&Config{
				Type:        "tcp",
				Dest:        destAddr,
				ServerNames: []string{"example.com"},
				PrivateKey:  priv,
				ShortIds:    [][]byte{shortID},
			}).GetREALITYConfig()
			cliCfg := &Config{
				Fingerprint: "chrome",
				ServerName:  "example.com",
				PublicKey:   pub,
				ShortId:     shortID,
			}

			type srvRes struct {
				conn gonet.Conn
				err  error
			}
			srvCh := make(chan srvRes, 1)
			go func() {
				c, serr := Server(srv, srvCfg)
				srvCh <- srvRes{conn: c, err: serr}
			}()

			uConn, err := UClient(cli, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
			if err != nil {
				t.Fatalf("UClient failed: %v", err)
			}
			defer uConn.Close()

			sr := <-srvCh
			if sr.err != nil {
				t.Fatalf("Server failed: %v", sr.err)
			}
			rc := sr.conn.(*Conn)
			defer rc.Close()

			if rc.recordCap != nil || rc.capture != nil {
				t.Fatalf("expected Server to skip recordCapConn/KeyCapture (recordCap=%v capture=%v)", rc.recordCap, rc.capture)
			}
		})
	}
}

func TestRealityServer_ProxyProtoPipelinedClientHelloAndH2Preface(t *testing.T) {
	overrideKTLSSupported(t, true)
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))
	destAddr := mustDummyDestListener(t)

	srcAddr := &gonet.TCPAddr{IP: gonet.ParseIP("198.51.100.42"), Port: 54321}
	dstAddr := &gonet.TCPAddr{IP: gonet.ParseIP("203.0.113.7"), Port: 443}

	for _, version := range []byte{1, 2} {
		t.Run(fmt.Sprintf("proxy_v%d", version), func(t *testing.T) {
			cli, srv := mustLoopbackTCPPair(t)
			pc := proxyproto.NewConn(srv)

			// Write PROXY header right before UClient sends ClientHello so the
			// PROXY header and ClientHello arrive pipelined in go-proxyproto's bufReader.
			var hdrBuf bytes.Buffer
			if _, err := proxyproto.HeaderProxyFromAddrs(version, srcAddr, dstAddr).WriteTo(&hdrBuf); err != nil {
				t.Fatalf("format PROXY v%d header: %v", version, err)
			}
			if _, err := cli.Write(hdrBuf.Bytes()); err != nil {
				t.Fatalf("cli.Write PROXY v%d header: %v", version, err)
			}

			srvCfg := (&Config{
				Type:        "tcp",
				Dest:        destAddr,
				ServerNames: []string{"example.com"},
				PrivateKey:  priv,
				ShortIds:    [][]byte{shortID},
			}).GetREALITYConfig()
			cliCfg := &Config{
				Fingerprint: "chrome",
				ServerName:  "example.com",
				PublicKey:   pub,
				ShortId:     shortID,
			}

			type srvRes struct {
				conn gonet.Conn
				err  error
			}
			srvCh := make(chan srvRes, 1)
			go func() {
				c, serr := Server(pc, srvCfg)
				srvCh <- srvRes{conn: c, err: serr}
			}()

			uConn, err := UClient(cli, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
			if err != nil {
				t.Fatalf("UClient failed: %v", err)
			}
			defer uConn.Close()

			// Pipeline HTTP/2 preface + SETTINGS frame immediately on 1-RTT.
			h2Preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
			h2Settings := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
			if _, err := uConn.Write(h2Preface); err != nil {
				t.Fatalf("uConn.Write preface: %v", err)
			}
			if _, err := uConn.Write(h2Settings); err != nil {
				t.Fatalf("uConn.Write settings: %v", err)
			}

			sr := <-srvCh
			if sr.err != nil {
				t.Fatalf("Server failed: %v", sr.err)
			}
			rc := sr.conn.(*Conn)
			defer rc.Close()

			if got := rc.RemoteAddr().String(); got != srcAddr.String() {
				t.Fatalf("rc.RemoteAddr() = %q, want %q", got, srcAddr.String())
			}
			if runtime.GOOS == "linux" && (rc.recordCap == nil || !rc.recordCap.IsCapped()) {
				t.Fatal("expected recordCapConn armed via SERVER_TRAFFIC_SECRET_0")
			}

			time.Sleep(20 * time.Millisecond)

			buf := make([]byte, 128)
			n, err := rc.Read(buf)
			if err != nil {
				t.Fatalf("rc.Read #1 (preface): %v", err)
			}
			if !bytes.Equal(buf[:n], h2Preface) {
				t.Fatalf("rc.Read #1 = %q, want %q", buf[:n], h2Preface)
			}

			if runtime.GOOS == "linux" {
				if _, err := tls.ExtractTLSRecordState(rc.Conn); err != nil {
					t.Fatalf("ExtractTLSRecordState after pipelined H2 preface failed: %v", err)
				}
				tc, ok := tls.UnwrapTCPConn(rc.Conn.NetConn())
				if !ok || tc != srv {
					t.Fatalf("UnwrapTCPConn = (%p, %v), want (%p, true) after proxyproto drain", tc, ok, srv)
				}
			}

			rc.DisableRecordCap()
			n, err = rc.Read(buf)
			if err != nil {
				t.Fatalf("rc.Read #2 (settings): %v", err)
			}
			if !bytes.Equal(buf[:n], h2Settings) {
				t.Fatalf("rc.Read #2 = %x, want %x", buf[:n], h2Settings)
			}
		})
	}
}

func TestRealityServer_UnauthenticatedProbeMirrorConnPassthroughAndIdleCap(t *testing.T) {
	overrideKTLSSupported(t, true)
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	// Echo/bulk Dest listener simulating a camouflage target behind MirrorConn.
	probeReq := []byte("GET /camouflage-probe HTTP/1.1\r\nHost: example.com\r\n\r\n")
	probeResp := append([]byte("HTTP/1.1 200 OK\r\nContent-Length: 98304\r\n\r\n"), bytes.Repeat([]byte("M"), 98304)...)

	destLn, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen probe dest: %v", err)
	}
	defer destLn.Close()
	go func() {
		for {
			c, aerr := destLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn gonet.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				gotReq := make([]byte, len(probeReq))
				if _, err := io.ReadFull(conn, gotReq); err != nil {
					return
				}
				if !bytes.Equal(gotReq, probeReq) {
					return
				}
				_, _ = conn.Write(probeResp)
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}(c)
		}
	}()

	for _, withProxy := range []bool{false, true} {
		name := "raw_tcp"
		if withProxy {
			name = "proxyproto_tcp"
		}
		t.Run(name, func(t *testing.T) {
			cli, srv := mustLoopbackTCPPair(t)
			var inConn gonet.Conn = srv
			if withProxy {
				inConn = proxyproto.NewConn(srv)
			}

			capConn := newRecordCapConn(inConn)
			if capConn == nil {
				t.Fatal("expected non-nil recordCapConn")
			}
			var secretCallbackCalls atomic.Int32
			capture := tls.NewKeyCapture(func() {
				secretCallbackCalls.Add(1)
				capConn.EnableCap()
			})
			srvCfg := (&Config{
				Type:        "tcp",
				Dest:        destLn.Addr().String(),
				ServerNames: []string{"example.com"},
				PrivateKey:  priv,
				ShortIds:    [][]byte{shortID},
			}).GetREALITYConfig()
			cloned := srvCfg.Clone()
			cloned.KeyLogWriter = capture.WrapKeyLogWriter(cloned.KeyLogWriter)

			srvErrCh := make(chan error, 1)
			go func() {
				_, serr := reality.Server(context.Background(), capConn, cloned)
				srvErrCh <- serr
			}()

			if withProxy {
				hdr := proxyproto.HeaderProxyFromAddrs(
					1,
					&gonet.TCPAddr{IP: gonet.ParseIP("198.51.100.9"), Port: 40000},
					&gonet.TCPAddr{IP: gonet.ParseIP("203.0.113.9"), Port: 443},
				)
				if _, err := hdr.WriteTo(cli); err != nil {
					t.Fatalf("write PROXY header: %v", err)
				}
			}
			if _, err := cli.Write(probeReq); err != nil {
				t.Fatalf("cli.Write probeReq: %v", err)
			}
			_ = cli.CloseWrite()

			gotResp, err := io.ReadAll(cli)
			if err != nil {
				t.Fatalf("cli io.ReadAll: %v", err)
			}
			if !bytes.Equal(gotResp, probeResp) {
				t.Fatalf("probe response mismatch: got %d bytes, want %d bytes", len(gotResp), len(probeResp))
			}

			if serr := <-srvErrCh; serr == nil {
				t.Fatal("expected reality.Server to return error for unauthenticated probe")
			}
			if capConn.IsCapped() || capConn.state.Load() != capStateIdle {
				t.Fatalf("unauthenticated probe must keep recordCapConn idle (state=%d)", capConn.state.Load())
			}
			if secretCallbackCalls.Load() != 0 {
				t.Fatalf("SERVER_TRAFFIC_SECRET_0 callback must never fire on probe (calls=%d)", secretCallbackCalls.Load())
			}
		})
	}
}

func TestRecordCapConn_MaxTLS13RecordBoundaryStaysCapped(t *testing.T) {
	if maxTLSRecordCiphertext != 16384+256 {
		t.Fatalf("maxTLSRecordCiphertext = %d, want %d", maxTLSRecordCiphertext, 16384+256)
	}
	cli, srv := mustLoopbackTCPPair(t)
	capConn := newRecordCapConn(srv)
	capConn.EnableCap()

	maxRec := makeTLSRecord(23, 0x0303, bytes.Repeat([]byte("z"), maxTLSRecordCiphertext))
	tailRec := makeTLSRecord(23, 0x0303, []byte("ok"))
	go func() {
		_, _ = cli.Write(append(maxRec, tailRec...))
		_ = cli.CloseWrite()
	}()

	hdr := make([]byte, 32)
	n, err := io.ReadFull(capConn, hdr[:tlsRecordHeaderLen])
	if err != nil || n != tlsRecordHeaderLen {
		t.Fatalf("header read = (%d, %v)", n, err)
	}
	if !capConn.IsCapped() {
		t.Fatal("expected exact TLS 1.3 max ciphertext (16384+256) to remain capped")
	}
	body := make([]byte, maxTLSRecordCiphertext)
	if _, err := io.ReadFull(capConn, body); err != nil {
		t.Fatalf("body ReadFull: %v", err)
	}
	nTailHdr, err := capConn.Read(hdr)
	if err != nil || nTailHdr != tlsRecordHeaderLen {
		t.Fatalf("tail header read = (%d, %v), want (%d, nil)", nTailHdr, err, tlsRecordHeaderLen)
	}
}

func TestRecordCapConn_ConcurrentReadWithDisableAndClose(t *testing.T) {
	t.Run("disable_preserves_stream", func(t *testing.T) {
		for range 8 {
			cli, srv := mustLoopbackTCPPair(t)
			capConn := newRecordCapConn(srv)
			capConn.EnableCap()

			var want bytes.Buffer
			for i := range 32 {
				want.Write(makeTLSRecord(23, 0x0303, bytes.Repeat([]byte{byte('a' + i%26)}, 128)))
			}
			go func() {
				_, _ = cli.Write(want.Bytes())
				_ = cli.CloseWrite()
			}()

			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				capConn.DisableCap()
			}()

			got, err := io.ReadAll(capConn)
			wg.Wait()
			if err != nil {
				t.Fatalf("io.ReadAll: %v", err)
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Fatalf("stream mismatch: got %d bytes, want %d bytes", len(got), want.Len())
			}
		}
	})

	t.Run("close_races_read_cleanly", func(t *testing.T) {
		for range 8 {
			cli, srv := mustLoopbackTCPPair(t)
			capConn := newRecordCapConn(srv)
			capConn.EnableCap()

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				buf := make([]byte, 256)
				for {
					if _, err := capConn.Read(buf); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = cli.Write(makeTLSRecord(23, 0x0303, bytes.Repeat([]byte("r"), 64)))
				_ = capConn.Close()
			}()
			wg.Wait()
		}
	})
}

func TestRealityConn_SuppressedCloseWriteProxyProtoConcurrentWithRead(t *testing.T) {
	srcAddr := &gonet.TCPAddr{IP: gonet.ParseIP("198.51.100.31"), Port: 44444}
	dstAddr := &gonet.TCPAddr{IP: gonet.ParseIP("203.0.113.31"), Port: 443}

	t.Run("undrained_proxyproto_sends_fin", func(t *testing.T) {
		cli, srv := mustLoopbackTCPPair(t)
		pc := proxyproto.NewConn(srv)

		var msg bytes.Buffer
		_, _ = proxyproto.HeaderProxyFromAddrs(1, srcAddr, dstAddr).WriteTo(&msg)
		msg.WriteString("buffered-trailer-data")
		if _, err := cli.Write(msg.Bytes()); err != nil {
			t.Fatalf("cli.Write: %v", err)
		}
		// Trigger header parsing so bufReader retains buffered-trailer-data (undrained).
		if got := pc.RemoteAddr().String(); got != srcAddr.String() {
			t.Fatalf("pc.RemoteAddr() = %q, want %q", got, srcAddr.String())
		}
		if _, ok := tls.UnwrapTCPConn(pc); ok {
			t.Fatal("expected undrained proxyproto.Conn to fail UnwrapTCPConn")
		}

		rc := &Conn{Conn: reality.Client(pc, &reality.Config{ServerName: "example.com"})}
		rc.SuppressCloseNotify()
		if err := rc.CloseWrite(); err != nil {
			t.Fatalf("rc.CloseWrite() = %v", err)
		}
		tail, err := io.ReadAll(cli)
		if err != nil {
			t.Fatalf("cli ReadAll = %v", err)
		}
		if len(tail) != 0 {
			t.Fatalf("expected 0 wire bytes before TCP FIN, got %d (%x)", len(tail), tail)
		}
	})

	t.Run("concurrent_read_and_suppressed_closewrite_race_free", func(t *testing.T) {
		for _, withCap := range []bool{false, true} {
			name := "raw_proxyproto"
			if withCap {
				name = "capped_proxyproto"
			}
			t.Run(name, func(t *testing.T) {
				for range 16 {
					cli, srv := mustLoopbackTCPPair(t)
					pc := proxyproto.NewConn(srv)
					var raw gonet.Conn = pc
					if withCap {
						raw = newRecordCapConn(pc)
					}

					var msg bytes.Buffer
					_, _ = proxyproto.HeaderProxyFromAddrs(1, srcAddr, dstAddr).WriteTo(&msg)
					trailer := "drain-me-concurrently"
					msg.WriteString(trailer)
					if _, err := cli.Write(msg.Bytes()); err != nil {
						t.Fatalf("cli.Write: %v", err)
					}
					if got := pc.RemoteAddr().String(); got != srcAddr.String() {
						t.Fatalf("pc.RemoteAddr() = %q, want %q", got, srcAddr.String())
					}

					rc := &Conn{Conn: reality.Client(raw, &reality.Config{ServerName: "example.com"})}
					rc.SuppressCloseNotify()

					start := make(chan struct{})
					var wg sync.WaitGroup
					wg.Add(2)
					readErrCh := make(chan error, 1)
					cwErrCh := make(chan error, 1)
					go func() {
						defer wg.Done()
						<-start
						buf := make([]byte, len(trailer))
						_, err := io.ReadFull(raw, buf)
						readErrCh <- err
					}()
					go func() {
						defer wg.Done()
						<-start
						cwErrCh <- rc.CloseWrite()
					}()
					close(start)
					wg.Wait()

					if err := <-readErrCh; err != nil {
						t.Fatalf("concurrent ReadFull: %v", err)
					}
					if err := <-cwErrCh; err != nil {
						t.Fatalf("concurrent CloseWrite: %v", err)
					}
					rawTail, err := io.ReadAll(cli)
					if err != nil {
						t.Fatalf("cli ReadAll: %v", err)
					}
					if len(rawTail) != 0 {
						t.Fatalf("expected clean TCP FIN (0 bytes), got %d", len(rawTail))
					}
				}
			})
		}
	})
}

type syncKeyLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncKeyLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncKeyLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestRealityServer_ChainedKeyLogWriterPreservesSharedConfig(t *testing.T) {
	overrideKTLSSupported(t, true)
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	destAddr := mustDummyDestListener(t)
	cli, srv := mustLoopbackTCPPair(t)
	userKeyLog := &syncKeyLogBuffer{}
	sharedCfg := (&Config{
		Type:        "tcp",
		Dest:        destAddr,
		ServerNames: []string{"example.com"},
		PrivateKey:  priv,
		ShortIds:    [][]byte{shortID},
	}).GetREALITYConfig()
	sharedCfg.KeyLogWriter = userKeyLog

	cliCfg := &Config{
		Fingerprint: "chrome",
		ServerName:  "example.com",
		PublicKey:   pub,
		ShortId:     shortID,
	}

	type srvRes struct {
		conn gonet.Conn
		err  error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		c, err := Server(srv, sharedCfg)
		srvCh <- srvRes{conn: c, err: err}
	}()

	uConn, err := UClient(cli, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatalf("UClient failed: %v", err)
	}
	defer uConn.Close()

	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("Server failed: %v", sr.err)
	}
	defer sr.conn.Close()

	if sharedCfg.KeyLogWriter != userKeyLog {
		t.Fatal("Server mutated sharedCfg.KeyLogWriter")
	}
	logged := userKeyLog.String()
	for _, label := range []string{
		"CLIENT_HANDSHAKE_TRAFFIC_SECRET",
		"SERVER_HANDSHAKE_TRAFFIC_SECRET",
		"CLIENT_TRAFFIC_SECRET_0",
		"SERVER_TRAFFIC_SECRET_0",
	} {
		if !strings.Contains(logged, label) {
			t.Fatalf("chained KeyLogWriter missing %s (got %q)", label, logged)
		}
	}
}

func TestRealityServer_NonEmptyPostHandshakeRecordsLensTracksOutSeq(t *testing.T) {
	overrideKTLSSupported(t, true)
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	destAddr := mustDummyDestListener(t)
	fakeLens := []int{64, 128}
	for _, alpnKey := range []string{"0", "1", "2"} {
		k := destAddr + " example.com " + alpnKey
		reality.GlobalPostHandshakeRecordsLens.Store(k, fakeLens)
	}

	cli, srv := mustLoopbackTCPPair(t)
	srvCfg := (&Config{
		Type:        "tcp",
		Dest:        destAddr,
		ServerNames: []string{"example.com"},
		PrivateKey:  priv,
		ShortIds:    [][]byte{shortID},
	}).GetREALITYConfig()
	cliCfg := &Config{
		Fingerprint: "chrome",
		ServerName:  "example.com",
		PublicKey:   pub,
		ShortId:     shortID,
	}

	type srvRes struct {
		conn gonet.Conn
		err  error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		c, err := Server(srv, srvCfg)
		srvCh <- srvRes{conn: c, err: err}
	}()

	uConn, err := UClient(cli, cliCfg, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatalf("UClient failed: %v", err)
	}
	defer uConn.Close()

	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("Server failed: %v", sr.err)
	}
	rc := sr.conn.(*Conn)
	defer rc.Close()

	if runtime.GOOS == "linux" {
		st, err := tls.ExtractTLSRecordState(rc.Conn)
		if err != nil {
			t.Fatalf("ExtractTLSRecordState: %v", err)
		}
		txSeq := binary.BigEndian.Uint64(st.TxSeq)
		if txSeq != uint64(len(fakeLens)) {
			t.Fatalf("extracted TxSeq = %d, want %d (> 0 for post-handshake records)", txSeq, len(fakeLens))
		}
	}

	if err := rc.EnableKTLS(); err != nil {
		t.Fatalf("rc.EnableKTLS: %v", err)
	}
	reqEnv := strings.TrimSpace(os.Getenv("XRAY_REQUIRE_KTLS"))
	requireKTLS := reqEnv == "1" || strings.EqualFold(reqEnv, "true") || strings.EqualFold(reqEnv, "on")
	supported := tls.KTLSSupported()
	if requireKTLS && !supported {
		t.Fatal("XRAY_REQUIRE_KTLS is set, but kernel kTLS is not supported on this host")
	}
	if supported && !rc.KTLSActive() {
		t.Fatal("expected KTLSActive() == true with non-empty GlobalPostHandshakeRecordsLens")
	}

	msg := []byte("after-post-handshake-records")
	if _, err := rc.Write(msg); err != nil {
		t.Fatalf("rc.Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(uConn, got); err != nil {
		t.Fatalf("uConn ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

func TestOverrideKTLSSupportedForTest_ConcurrentRaceFree(t *testing.T) {
	restore := OverrideKTLSSupportedForTest(nil)
	defer restore()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		val := i%2 == 0
		go func() {
			defer wg.Done()
			for range 64 {
				undo := OverrideKTLSSupportedForTest(func() bool { return val })
				_ = isKTLSSupported()
				undo()
			}
		}()
	}
	wg.Wait()
}
