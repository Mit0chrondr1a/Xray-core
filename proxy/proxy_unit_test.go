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
	"io"
	"math/big"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/pires/go-proxyproto"
	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type singleReadReader struct {
	mb   buf.MultiBuffer
	done bool
}

func (r *singleReadReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.done {
		return nil, io.EOF
	}
	r.done = true
	mb := r.mb
	r.mb = nil
	return mb, nil
}

// --- IsCompleteRecord ---

func TestIsCompleteRecordValid(t *testing.T) {
	payload := make([]byte, 100)
	record := append([]byte{0x17, 0x03, 0x03, 0x00, byte(len(payload))}, payload...)

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected valid TLS record to be complete")
	}
}

func TestIsCompleteRecordMultipleRecords(t *testing.T) {
	payload1 := make([]byte, 50)
	payload2 := make([]byte, 30)
	record := []byte{0x17, 0x03, 0x03, 0x00, byte(len(payload1))}
	record = append(record, payload1...)
	record = append(record, 0x17, 0x03, 0x03, 0x00, byte(len(payload2)))
	record = append(record, payload2...)

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected multiple valid TLS records to be complete")
	}
}

func TestIsCompleteRecordTruncated(t *testing.T) {
	payload := make([]byte, 50)
	record := append([]byte{0x17, 0x03, 0x03, 0x00, 100}, payload...)

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if IsCompleteRecord(mb) {
		t.Fatal("expected truncated record to be incomplete")
	}
}

func TestIsCompleteRecordWrongHeader(t *testing.T) {
	record := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05}

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if IsCompleteRecord(mb) {
		t.Fatal("expected non-0x17 record to be rejected")
	}
}

func TestIsCompleteRecordEmpty(t *testing.T) {
	b := buf.New()
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected empty buffer to be complete (0 records)")
	}
}

func TestIsCompleteRecordHeaderOnly(t *testing.T) {
	// Zero-length record leaves headerLen=0, recordLen=0 and returns false.
	record := []byte{0x17, 0x03, 0x03, 0x00, 0x00}
	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if IsCompleteRecord(mb) {
		t.Fatal("expected zero-length record to be rejected")
	}
}

// --- ReshapeMultiBuffer ---

func TestReshapeMultiBufferNoReshapeNeeded(t *testing.T) {
	b := buf.New()
	b.Write(make([]byte, 100))
	mb := buf.MultiBuffer{b}

	result := ReshapeMultiBuffer(context.Background(), mb)
	defer buf.ReleaseMulti(result)

	if len(result) != 1 {
		t.Fatalf("expected 1 buffer after reshape, got %d", len(result))
	}
}

func TestReshapeMultiBufferSplitsLarge(t *testing.T) {
	b := buf.New()
	data := make([]byte, buf.Size-10)
	b.Write(data)
	mb := buf.MultiBuffer{b}

	result := ReshapeMultiBuffer(context.Background(), mb)
	defer buf.ReleaseMulti(result)

	if len(result) != 2 {
		t.Fatalf("expected 2 buffers after reshape, got %d", len(result))
	}
	if got := result.Len(); got != int32(len(data)) {
		t.Fatalf("total length after reshape = %d, want %d", got, len(data))
	}
}

func TestReshapeMultiBufferSplitsAtTLSApplicationData(t *testing.T) {
	const splitAt = 128
	data := make([]byte, buf.Size-10)
	copy(data[splitAt:], TlsApplicationDataStart)

	b := buf.New()
	b.Write(data)
	result := ReshapeMultiBuffer(context.Background(), buf.MultiBuffer{b})
	defer buf.ReleaseMulti(result)

	if len(result) != 2 {
		t.Fatalf("expected 2 buffers after reshape, got %d", len(result))
	}
	if result[0].Len() != splitAt {
		t.Fatalf("first buffer len = %d, want %d", result[0].Len(), splitAt)
	}
	if !bytes.HasPrefix(result[1].Bytes(), TlsApplicationDataStart) {
		t.Fatalf("second buffer should start with TLS application data header")
	}
}

// --- XtlsFilterTls ---

func TestXtlsFilterTlsClientHello(t *testing.T) {
	header := []byte{
		0x16, 0x03, 0x01, 0x00, 0x05,
		0x01,
		0x00, 0x00, 0x01,
		0x00,
	}
	b := buf.New()
	b.Write(header)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	ts := NewTrafficState(nil)
	XtlsFilterTls(mb, ts, context.Background())

	if !ts.IsTLS {
		t.Fatal("expected IsTLS=true after ClientHello")
	}
}

func TestXtlsFilterTlsServerHello(t *testing.T) {
	data := make([]byte, 80)
	data[0] = 0x16
	data[1] = 0x03
	data[2] = 0x03
	data[3] = 0x00
	data[4] = byte(len(data) - 5)
	data[5] = 0x02
	data[43] = 0
	data[44] = 0x13
	data[45] = 0x01 // TLS_AES_128_GCM_SHA256

	b := buf.New()
	b.Write(data)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	ts := NewTrafficState(nil)
	XtlsFilterTls(mb, ts, context.Background())

	if !ts.IsTLS12orAbove {
		t.Fatal("expected IsTLS12orAbove=true after ServerHello")
	}
	if !ts.IsTLS {
		t.Fatal("expected IsTLS=true after ServerHello")
	}
	if ts.Cipher != 0x1301 {
		t.Fatalf("Cipher = 0x%04x, want 0x1301", ts.Cipher)
	}
	if ts.EnableXtls {
		t.Fatal("expected EnableXtls=false without TLS 1.3 supported_versions extension")
	}
}

func TestXtlsFilterTlsServerHelloTLS13(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cipherLo   byte
		wantEnable bool
	}{
		{name: "TLS_AES_128_GCM_SHA256", cipherLo: 0x01, wantEnable: true},
		{name: "TLS_AES_128_CCM_8_SHA256", cipherLo: 0x05, wantEnable: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 86)
			data[0] = 0x16
			data[1] = 0x03
			data[2] = 0x03
			data[3] = 0x00
			data[4] = byte(len(data) - 5)
			data[5] = 0x02
			data[43] = 0
			data[44] = 0x13
			data[45] = tc.cipherLo
			copy(data[70:], Tls13SupportedVersions)

			b := buf.New()
			b.Write(data)
			mb := buf.MultiBuffer{b}
			defer buf.ReleaseMulti(mb)

			ts := NewTrafficState(nil)
			XtlsFilterTls(mb, ts, context.Background())

			if ts.EnableXtls != tc.wantEnable {
				t.Fatalf("EnableXtls = %v, want %v", ts.EnableXtls, tc.wantEnable)
			}
			if ts.NumberOfPacketToFilter != 0 {
				t.Fatalf("NumberOfPacketToFilter = %d, want 0 after TLS 1.3 ServerHello", ts.NumberOfPacketToFilter)
			}
		})
	}
}

func TestXtlsFilterTlsNonTLS(t *testing.T) {
	b := buf.New()
	b.Write([]byte("HTTP/1"))
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	ts := NewTrafficState(nil)
	XtlsFilterTls(mb, ts, context.Background())

	if ts.IsTLS {
		t.Fatal("expected IsTLS=false for non-TLS traffic")
	}
}

func TestXtlsFilterTlsNilBuffer(t *testing.T) {
	ts := NewTrafficState(nil)
	XtlsFilterTls(buf.MultiBuffer{nil}, ts, context.Background())
}

func TestXtlsFilterTlsServerHelloMalformedSessionIDLen(t *testing.T) {
	makeServerHello := func(sessionIDLen byte) []byte {
		data := make([]byte, 90)
		data[0] = 0x16
		data[1] = 0x03
		data[2] = 0x03
		data[3] = 0x00
		data[4] = byte(len(data) - 5)
		data[5] = 0x02
		data[43] = sessionIDLen
		// Place a valid TLS 1.3 cipher at offset 43+32+1..43+32+3 (76..78) to catch clamping.
		data[76] = 0x13
		data[77] = 0x01
		copy(data[80:], Tls13SupportedVersions)
		return data
	}

	for _, tc := range []struct {
		name         string
		sessionIDLen byte
		wantCipher   uint16
		wantEnable   bool
	}{
		{name: "valid_max_32", sessionIDLen: 32, wantCipher: 0x1301, wantEnable: true},
		{name: "malformed_33", sessionIDLen: 33, wantCipher: 0, wantEnable: false},
		{name: "malformed_255", sessionIDLen: 255, wantCipher: 0, wantEnable: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := buf.New()
			b.Write(makeServerHello(tc.sessionIDLen))
			mb := buf.MultiBuffer{b}
			defer buf.ReleaseMulti(mb)

			ts := NewTrafficState(nil)
			XtlsFilterTls(mb, ts, context.Background())
			if !ts.IsTLS || !ts.IsTLS12orAbove {
				t.Fatalf("expected IsTLS=true and IsTLS12orAbove=true, got (%v, %v)", ts.IsTLS, ts.IsTLS12orAbove)
			}
			if ts.Cipher != tc.wantCipher {
				t.Fatalf("Cipher = 0x%04x, want 0x%04x", ts.Cipher, tc.wantCipher)
			}
			if ts.EnableXtls != tc.wantEnable {
				t.Fatalf("EnableXtls = %v, want %v", ts.EnableXtls, tc.wantEnable)
			}
		})
	}
}

func TestXtlsFilterTlsFragmentedServerHello(t *testing.T) {
	makeTLS13ServerHello := func(sessionIDLen, cipherLo byte, extOffset int) []byte {
		data := make([]byte, max(extOffset+len(Tls13SupportedVersions)+4, 90))
		data[0] = 0x16
		data[1] = 0x03
		data[2] = 0x03
		data[3] = byte((len(data) - 5) >> 8)
		data[4] = byte(len(data) - 5)
		data[5] = 0x02
		data[43] = sessionIDLen
		if sessionIDLen <= 32 {
			data[43+int(sessionIDLen)+1] = 0x13
			data[43+int(sessionIDLen)+2] = cipherLo
		}
		copy(data[extOffset:], Tls13SupportedVersions)
		return data
	}

	feedChunks := func(chunks ...[]byte) *TrafficState {
		ts := NewTrafficState(nil)
		for _, ch := range chunks {
			b := buf.New()
			b.Write(ch)
			XtlsFilterTls(buf.MultiBuffer{b}, ts, context.Background())
			b.Release()
		}
		return ts
	}

	t.Run("short_initial_chunks_sessionId_0", func(t *testing.T) {
		raw := makeTLS13ServerHello(0, 0x01, 80)
		ts := feedChunks(raw[:20], raw[20:50], raw[50:])
		if ts.Cipher != 0x1301 || !ts.EnableXtls || ts.NumberOfPacketToFilter != 0 {
			t.Fatalf("got cipher=0x%04x enable=%v budget=%d", ts.Cipher, ts.EnableXtls, ts.NumberOfPacketToFilter)
		}
	})

	t.Run("short_initial_chunks_sessionId_32", func(t *testing.T) {
		raw := makeTLS13ServerHello(32, 0x01, 82)
		ts := feedChunks(raw[:16], raw[16:77], raw[77:])
		if ts.Cipher != 0x1301 || !ts.EnableXtls || ts.NumberOfPacketToFilter != 0 {
			t.Fatalf("got cipher=0x%04x enable=%v budget=%d", ts.Cipher, ts.EnableXtls, ts.NumberOfPacketToFilter)
		}
	})

	for split := 1; split < len(Tls13SupportedVersions); split++ {
		t.Run("split_supported_versions_"+string(rune('0'+split)), func(t *testing.T) {
			raw := makeTLS13ServerHello(0, 0x01, 80)
			cut := 80 + split
			ts := feedChunks(raw[:cut], raw[cut:])
			if ts.Cipher != 0x1301 || !ts.EnableXtls || ts.NumberOfPacketToFilter != 0 {
				t.Fatalf("split=%d: got cipher=0x%04x enable=%v budget=%d", split, ts.Cipher, ts.EnableXtls, ts.NumberOfPacketToFilter)
			}
		})
	}

	t.Run("fragmented_ccm8_disabled", func(t *testing.T) {
		raw := makeTLS13ServerHello(0, 0x05, 80)
		ts := feedChunks(raw[:30], raw[30:83], raw[83:])
		if ts.Cipher != 0x1305 || ts.EnableXtls || ts.NumberOfPacketToFilter != 0 {
			t.Fatalf("got cipher=0x%04x enable=%v budget=%d", ts.Cipher, ts.EnableXtls, ts.NumberOfPacketToFilter)
		}
	})

	t.Run("fragmented_malformed_sessionId_33", func(t *testing.T) {
		raw := makeTLS13ServerHello(33, 0x01, 82)
		ts := feedChunks(raw[:40], raw[40:85], raw[85:])
		if ts.Cipher != 0 || ts.EnableXtls || ts.NumberOfPacketToFilter != 0 {
			t.Fatalf("got cipher=0x%04x enable=%v budget=%d", ts.Cipher, ts.EnableXtls, ts.NumberOfPacketToFilter)
		}
	})
}

// --- UnwrapRawConn ---

func TestUnwrapRawConnNil(t *testing.T) {
	conn, readCounter, writeCounter := UnwrapRawConn(nil)
	if conn != nil {
		t.Fatal("expected nil conn for nil input")
	}
	if readCounter != nil {
		t.Fatal("expected nil readCounter for nil input")
	}
	if writeCounter != nil {
		t.Fatal("expected nil writeCounter for nil input")
	}
}

func TestUnwrapRawConnTypedNilAndZeroValueSafety(t *testing.T) {
	var (
		nilReality    *reality.Conn
		nilRealityU   *reality.UConn
		nilTLS        *tls.Conn
		nilTLSU       *tls.UConn
		nilStat       *stat.CounterConnection
		nilProxyProto *proxyproto.Conn
		zeroReality   = &reality.Conn{}
		zeroRealityU  = &reality.UConn{}
		zeroTLS       = &tls.Conn{}
		zeroTLSU      = &tls.UConn{}
	)

	cases := []struct {
		name string
		conn net.Conn
	}{
		{name: "typed_nil_reality", conn: nilReality},
		{name: "typed_nil_reality_uconn", conn: nilRealityU},
		{name: "typed_nil_tls", conn: nilTLS},
		{name: "typed_nil_tls_uconn", conn: nilTLSU},
		{name: "typed_nil_stat", conn: nilStat},
		{name: "typed_nil_proxyproto", conn: nilProxyProto},
		{name: "zero_reality", conn: zeroReality},
		{name: "zero_reality_uconn", conn: zeroRealityU},
		{name: "zero_tls", conn: zeroTLS},
		{name: "zero_tls_uconn", conn: zeroTLSU},
		{name: "stat_wrapping_typed_nil_reality", conn: &stat.CounterConnection{Connection: nilReality}},
		{name: "stat_wrapping_typed_nil_tls", conn: &stat.CounterConnection{Connection: nilTLS}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, _ := UnwrapRawConn(tc.conn)
			if _, isTCP := got.(*net.TCPConn); isTCP {
				t.Fatalf("UnwrapRawConn(%s) unexpectedly returned *net.TCPConn", tc.name)
			}
		})
	}
}

type fakeKeyCaptureConn struct {
	net.Conn
	cleared int
}

func (c *fakeKeyCaptureConn) ClearKeyCapture() {
	c.cleared++
}

func TestDisableRealityRecordCapSafety(t *testing.T) {
	var (
		nilReality *reality.Conn
		nilTLS     *tls.Conn
		nilStat    *stat.CounterConnection
		nilKC      *fakeKeyCaptureConn
	)
	DisableRealityRecordCap(nil)
	DisableRealityRecordCap(nilReality)
	DisableRealityRecordCap(nilTLS)
	DisableRealityRecordCap(nilStat)
	DisableRealityRecordCap(nilKC)
	DisableRealityRecordCap(&stat.CounterConnection{Connection: nilReality})
	DisableRealityRecordCap(&stat.CounterConnection{Connection: nilTLS})
	DisableRealityRecordCap(&stat.CounterConnection{Connection: nilKC})
	DisableRealityRecordCap(&stat.CounterConnection{Connection: &reality.Conn{}})
	DisableRealityRecordCap(&stat.CounterConnection{Connection: &tls.Conn{}})
	DisableRealityRecordCap(testEOFConn{})

	kc := &fakeKeyCaptureConn{Conn: testEOFConn{}}
	DisableRealityRecordCap(kc)
	if kc.cleared != 1 {
		t.Fatalf("ClearKeyCapture calls = %d, want 1", kc.cleared)
	}
	DisableRealityRecordCap(&stat.CounterConnection{Connection: kc})
	if kc.cleared != 2 {
		t.Fatalf("ClearKeyCapture calls after CounterConnection unwrap = %d, want 2", kc.cleared)
	}
}

func TestCopyRawConnIfExistTypedNilAndNilStatCounter(t *testing.T) {
	t.Run("typed_nil_tcp_writer_falls_back_to_readv", func(t *testing.T) {
		var nilTCP *net.TCPConn
		var out bytes.Buffer
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()
		go func() {
			_, _ = server.Write([]byte("readv-ok"))
			_ = server.Close()
		}()
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 1})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
		if err := CopyRawConnIfExist(ctx, client, nilTCP, buf.NewWriter(&out), nil, nil); err != nil {
			t.Fatalf("CopyRawConnIfExist() error = %v", err)
		}
		if out.String() != "readv-ok" {
			t.Fatalf("out = %q, want %q", out.String(), "readv-ok")
		}
	})

	t.Run("nil_size_stat_writer_counter_does_not_panic", func(t *testing.T) {
		srcPeer, srcConn := mustTCPPair(t)
		defer srcPeer.Close()
		defer srcConn.Close()
		dstConn, dstPeer := mustTCPPair(t)
		defer dstConn.Close()
		defer dstPeer.Close()

		const payload = "splice-nil-counter"
		go func() {
			_, _ = srcPeer.Write([]byte(payload))
			_ = srcPeer.Close()
		}()

		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{CanSpliceCopy: 1})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
		sw := &dispatcher.SizeStatWriter{Writer: buf.NewWriter(dstConn), Counter: nil}
		if err := CopyRawConnIfExist(ctx, srcConn, dstConn, sw, nil, nil); err != nil {
			t.Fatalf("CopyRawConnIfExist() error = %v", err)
		}
		_ = dstConn.Close()
		got, err := io.ReadAll(dstPeer)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		if string(got) != payload {
			t.Fatalf("got = %q, want %q", string(got), payload)
		}
	})
}

type unitTestCounter struct {
	v atomic.Int64
}

func (c *unitTestCounter) Value() int64      { return c.v.Load() }
func (c *unitTestCounter) Set(v int64) int64 { return c.v.Swap(v) }
func (c *unitTestCounter) Add(v int64) int64 { return c.v.Add(v) }

func TestUnwrapRawConnRealityPeelsRecordCapAndProxyProto(t *testing.T) {
	t.Cleanup(reality.OverrideKTLSSupportedForTest(func() bool { return true }))

	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	certPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &certPriv.PublicKey, certPriv)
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

	handshakeReality := func(st *testing.T, wrapProxyProto bool) (*reality.Conn, net.Conn, net.Conn, func()) {
		st.Helper()
		cli, srv := mustTCPPair(st)
		deadline := time.Now().Add(5 * time.Second)
		_ = cli.SetDeadline(deadline)
		_ = srv.SetDeadline(deadline)
		srvWrap := net.Conn(srv)
		if wrapProxyProto {
			srvWrap = proxyproto.NewConn(srv)
		}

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

		if wrapProxyProto {
			if _, werr := cli.Write([]byte("PROXY TCP4 198.51.100.1 203.0.113.2 44444 443\r\n")); werr != nil {
				_ = cli.Close()
				_ = srv.Close()
				st.Fatalf("cli.Write PROXY header failed: %v", werr)
			}
		}

		type srvRes struct {
			c   net.Conn
			err error
		}
		srvCh := make(chan srvRes, 1)
		go func() {
			c, err := reality.Server(srvWrap, srvCfg)
			srvCh <- srvRes{c: c, err: err}
		}()

		uConn, err := reality.UClient(cli, cliCfg, st.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
		if err != nil {
			_ = cli.Close()
			_ = srv.Close()
			st.Fatalf("UClient failed: %v", err)
		}
		sr := <-srvCh
		if sr.err != nil {
			_ = uConn.Close()
			_ = srv.Close()
			st.Fatalf("reality.Server failed: %v", sr.err)
		}
		rc := sr.c.(*reality.Conn)
		if runtime.GOOS == "linux" && reality.UnwrapRecordCapConn(rc.NetConn()) == rc.NetConn() {
			_ = uConn.Close()
			_ = rc.Close()
			st.Fatal("expected rc.NetConn() to be wrapped by recordCapConn on Linux")
		}
		return rc, srv, cli, func() {
			_ = uConn.Close()
			_ = rc.Close()
		}
	}

	t.Run("tcp_recordCapConn_unwraps_to_TCPConn", func(t *testing.T) {
		rc, srvTCP, _, cleanup := handshakeReality(t, false)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		unwrapped, _, _ := UnwrapRawConn(wrapped)
		if unwrapped != srvTCP {
			t.Fatalf("UnwrapRawConn = %T (%p), want raw *net.TCPConn (%p)", unwrapped, unwrapped, srvTCP)
		}
	})

	t.Run("disable_record_cap_helper_disarms_active_conn", func(t *testing.T) {
		rc, _, _, cleanup := handshakeReality(t, false)
		defer cleanup()

		capField, ok := reflect.TypeOf(rc).Elem().FieldByName("recordCap")
		if !ok {
			t.Fatal("reality.Conn missing recordCap field")
		}
		capPtr := *(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(rc), capField.Offset))
		if runtime.GOOS == "linux" {
			if capPtr == nil {
				t.Fatal("expected non-nil recordCap on Linux")
			}
			stateField, ok := capField.Type.Elem().FieldByName("state")
			if !ok {
				t.Fatal("recordCapConn missing state field")
			}
			statePtr := (*atomic.Int32)(unsafe.Add(capPtr, stateField.Offset))
			if statePtr.Load() != 1 {
				t.Fatalf("expected capStateActive (1) before DisableRealityRecordCap, got %d", statePtr.Load())
			}
			DisableRealityRecordCap(&stat.CounterConnection{Connection: rc})
			if statePtr.Load() != 2 {
				t.Fatalf("expected capStateDisabled (2) after DisableRealityRecordCap, got %d", statePtr.Load())
			}
		} else {
			DisableRealityRecordCap(&stat.CounterConnection{Connection: rc})
		}
	})

	t.Run("proxyproto_recordCapConn_unwraps_to_TCPConn", func(t *testing.T) {
		rc, srvTCP, _, cleanup := handshakeReality(t, true)
		defer cleanup()

		unwrapped, _, _ := UnwrapRawConn(rc)
		if unwrapped != srvTCP {
			t.Fatalf("UnwrapRawConn over proxyproto = %T (%p), want raw *net.TCPConn (%p)", unwrapped, unwrapped, srvTCP)
		}
	})

	t.Run("promoted_ktls_returns_realityConn", func(t *testing.T) {
		rc, _, _, cleanup := handshakeReality(t, false)
		defer cleanup()

		f, ok := reflect.TypeOf(rc).Elem().FieldByName("ktls")
		if !ok || f.Type != reflect.TypeOf(atomic.Pointer[tls.KTLSState]{}) {
			t.Fatalf("unexpected reality.Conn.ktls field layout: ok=%v type=%v", ok, f.Type)
		}
		ktlsPtr := (*atomic.Pointer[tls.KTLSState])(unsafe.Add(unsafe.Pointer(rc), f.Offset))
		ktlsPtr.Store(&tls.KTLSState{Enabled: true, TxReady: true, RxReady: true})
		defer ktlsPtr.Store(nil)

		wrapped := &stat.CounterConnection{Connection: rc}
		unwrapped, _, _ := UnwrapRawConn(wrapped)
		if unwrapped != rc {
			t.Fatalf("UnwrapRawConn with KTLSActive = %T (%p), want *reality.Conn (%p)", unwrapped, unwrapped, rc)
		}
	})

	for _, wrapPP := range []bool{false, true} {
		name := "vision_post_cmd2_raw_splice_tcp"
		if wrapPP {
			name = "vision_post_cmd2_raw_splice_proxyproto"
		}
		t.Run(name, func(t *testing.T) {
			rc, srvTCP, cliTCP, cleanup := handshakeReality(t, wrapPP)
			defer cleanup()

			// Vision path always disarms recordCapConn and never enables kTLS.
			rc.DisableRecordCap()
			if rc.KTLSActive() {
				t.Fatal("Vision path must never have KTLSActive == true")
			}

			upWriter, upReader := mustTCPPair(t)
			defer upWriter.Close()
			defer upReader.Close()
			deadline := time.Now().Add(5 * time.Second)
			_ = upWriter.SetDeadline(deadline)
			_ = upReader.SetDeadline(deadline)

			inWriteCounter := &unitTestCounter{}
			outReadCounter := &unitTestCounter{}
			userDownCounter := &unitTestCounter{}

			inboundWrapped := &stat.CounterConnection{
				Connection:   rc,
				WriteCounter: inWriteCounter,
			}
			outboundWrapped := &stat.CounterConnection{
				Connection:  upReader,
				ReadCounter: outReadCounter,
			}

			ts := NewTrafficState(nil)
			ts.Inbound.IsPadding = false
			ts.Inbound.DownlinkWriterDirectCopy = true

			inbound := &session.Inbound{
				CanSpliceCopy: 2,
				Conn:          inboundWrapped,
			}
			ctx := session.ContextWithInbound(context.Background(), inbound)
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})

			vw := NewVisionWriter(buf.NewWriter(inboundWrapped), ts, false, ctx, inboundWrapped, nil, nil)
			statWriter := &dispatcher.SizeStatWriter{
				Counter: userDownCounter,
				Writer:  vw,
			}

			firstChunk := []byte("VISION-CMD2-DIRECT-COMMIT-")
			splicedChunk := bytes.Repeat([]byte("S"), 64*1024)
			want := append(append([]byte(nil), firstChunk...), splicedChunk...)

			// Write firstChunk to trigger VisionWriter switch -> CanSpliceCopy=1,
			// then after a brief flush send splicedChunk so CopyRawConnIfExist
			// hands the bulk transfer to tc.ReadFrom(readerConn) splice(2).
			sendErrCh := make(chan error, 1)
			go func() {
				if _, err := upWriter.Write(firstChunk); err != nil {
					sendErrCh <- err
					return
				}
				time.Sleep(25 * time.Millisecond)
				if _, err := upWriter.Write(splicedChunk); err != nil {
					sendErrCh <- err
					return
				}
				sendErrCh <- upWriter.CloseWrite()
			}()

			got := make([]byte, len(want))
			readErrCh := make(chan error, 1)
			go func() {
				_, err := io.ReadFull(cliTCP, got)
				readErrCh <- err
			}()

			beforeSplice := VisionGoTLSLaneSpliceFlows()
			if err := CopyRawConnIfExist(ctx, outboundWrapped, inboundWrapped, statWriter, nil, nil); err != nil {
				t.Fatalf("CopyRawConnIfExist() error = %v", err)
			}
			if err := <-sendErrCh; err != nil {
				t.Fatalf("upstream write error = %v", err)
			}
			if err := <-readErrCh; err != nil {
				t.Fatalf("raw client TCP ReadFull error = %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("raw spliced bytes mismatch (len=%d, want=%d)", len(got), len(want))
			}
			if inbound.CanSpliceCopy != 1 {
				t.Fatalf("inbound.CanSpliceCopy = %d, want 1", inbound.CanSpliceCopy)
			}
			if runtime.GOOS == "linux" {
				if delta := VisionGoTLSLaneSpliceFlows() - beforeSplice; delta != 1 {
					t.Fatalf("VisionGoTLSLaneSpliceFlows delta = %d, want 1", delta)
				}
			}
			if outReadCounter.Value() != int64(len(want)) {
				t.Fatalf("outbound read counter = %d, want %d", outReadCounter.Value(), len(want))
			}
			if inWriteCounter.Value() != int64(len(want)) {
				t.Fatalf("inbound write counter = %d, want %d", inWriteCounter.Value(), len(want))
			}
			if userDownCounter.Value() != int64(len(want)) {
				t.Fatalf("user downlink counter = %d, want %d", userDownCounter.Value(), len(want))
			}
			// Double-check UnwrapRawConn resolved directly to the raw *net.TCPConn.
			if raw, _, _ := UnwrapRawConn(inboundWrapped); raw != srvTCP {
				t.Fatalf("UnwrapRawConn = %T (%p), want %p", raw, raw, srvTCP)
			}
		})
	}
}

// --- VisionWriter / VisionReader CanSpliceCopy transitions ---

func TestVisionWriterCanSpliceCopyTransitions(t *testing.T) {
	t.Run("downlink_promotes_inbound_after_write", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		ts := NewTrafficState(nil)
		ts.Inbound.IsPadding = false
		ts.Inbound.DownlinkWriterDirectCopy = true

		inbound := &session.Inbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)
		w := NewVisionWriter(buf.Discard, ts, false, ctx, left, nil, nil)

		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("commit"))}); err != nil {
			t.Fatalf("WriteMultiBuffer() error = %v", err)
		}
		if inbound.CanSpliceCopy != 1 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 1", inbound.CanSpliceCopy)
		}
		if ts.Inbound.DownlinkWriterDirectCopy {
			t.Fatal("DownlinkWriterDirectCopy should be cleared after switching to raw writer")
		}
	})

	t.Run("downlink_failed_write_keeps_pending_state", func(t *testing.T) {
		left, right := mustTCPPair(t)
		_ = right.Close()
		_ = left.Close()

		ts := NewTrafficState(nil)
		ts.Inbound.IsPadding = false
		ts.Inbound.DownlinkWriterDirectCopy = true

		inbound := &session.Inbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)
		w := NewVisionWriter(buf.Discard, ts, false, ctx, left, nil, nil)

		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("must fail"))}); err == nil {
			t.Fatal("WriteMultiBuffer() error = nil, want closed-socket failure")
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2 after failed write", inbound.CanSpliceCopy)
		}
	})

	t.Run("uplink_does_not_promote_outbound", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		ts := NewTrafficState(nil)
		ts.Outbound.IsPadding = false
		ts.Outbound.UplinkWriterDirectCopy = true

		inbound := &session.Inbound{CanSpliceCopy: 2}
		ob := &session.Outbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)
		w := NewVisionWriter(buf.Discard, ts, true, ctx, left, ob, nil)

		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("uplink"))}); err != nil {
			t.Fatalf("WriteMultiBuffer() error = %v", err)
		}
		if ob.CanSpliceCopy != 2 {
			t.Fatalf("ob.CanSpliceCopy = %d, want 2 (uplink splice disabled)", ob.CanSpliceCopy)
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2", inbound.CanSpliceCopy)
		}
	})
}

func TestVisionReaderCanSpliceCopyTransitions(t *testing.T) {
	seed := []uint32{900, 500, 900, 256}
	userID := []byte("0123456789ABCDEF")

	t.Run("downlink_command_direct_promotes_outbound_and_drains_buffers", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		uuidCopy := append([]byte(nil), userID...)
		payload := buf.New()
		payload.Write([]byte("body-"))
		padded := XtlsPadding(payload, CommandPaddingDirect, &uuidCopy, false, context.Background(), seed)

		ts := NewTrafficState(append([]byte(nil), userID...))
		inbound := &session.Inbound{CanSpliceCopy: 2, Conn: left}
		ob := &session.Outbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)

		input := bytes.NewReader([]byte("input-"))
		rawBuf := bytes.NewBufferString("raw")
		rawInput := &rawBuf

		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{padded}}, ts, false, ctx, left, input, rawInput, ob)
		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer() error = %v", err)
		}
		defer buf.ReleaseMulti(mb)

		if !ts.Outbound.DownlinkReaderDirectCopy {
			t.Fatal("DownlinkReaderDirectCopy should be true after CommandPaddingDirect")
		}
		if ob.CanSpliceCopy != 1 {
			t.Fatalf("ob.CanSpliceCopy = %d, want 1", ob.CanSpliceCopy)
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2", inbound.CanSpliceCopy)
		}
		got := make([]byte, mb.Len())
		mb.Copy(got)
		if string(got) != "body-input-raw" {
			t.Fatalf("merged output = %q, want %q", string(got), "body-input-raw")
		}
	})

	t.Run("uplink_command_direct_keeps_inbound_pending", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		uuidCopy := append([]byte(nil), userID...)
		payload := buf.New()
		payload.Write([]byte("up"))
		padded := XtlsPadding(payload, CommandPaddingDirect, &uuidCopy, false, context.Background(), seed)

		ts := NewTrafficState(append([]byte(nil), userID...))
		inbound := &session.Inbound{CanSpliceCopy: 2, Conn: left}
		ctx := session.ContextWithInbound(context.Background(), inbound)

		input := bytes.NewReader(nil)
		var rawBuf *bytes.Buffer
		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{padded}}, ts, true, ctx, left, input, &rawBuf, nil)
		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer() error = %v", err)
		}
		defer buf.ReleaseMulti(mb)

		if !ts.Inbound.UplinkReaderDirectCopy {
			t.Fatal("UplinkReaderDirectCopy should be true after CommandPaddingDirect")
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2 (uplink splice disabled)", inbound.CanSpliceCopy)
		}
	})
}

func TestIsVisionGoTLSResponseSplice(t *testing.T) {
	downlink := &VisionWriter{isUplink: false}
	uplink := &VisionWriter{isUplink: true}
	statWrapped := &dispatcher.SizeStatWriter{Writer: downlink}
	tlsConn := &tls.Conn{}
	realityConn := &reality.Conn{}
	statTLSConn := &stat.CounterConnection{Connection: tlsConn}

	if !isVisionGoTLSResponseSplice(downlink, tlsConn) {
		t.Fatal("expected downlink VisionWriter + *tls.Conn to match")
	}
	if !isVisionGoTLSResponseSplice(statWrapped, statTLSConn) {
		t.Fatal("expected SizeStatWriter(VisionWriter) + CounterConnection(*tls.Conn) to match")
	}
	if !isVisionGoTLSResponseSplice(downlink, realityConn) {
		t.Fatal("expected downlink VisionWriter + *reality.Conn to match")
	}
	if isVisionGoTLSResponseSplice(uplink, tlsConn) {
		t.Fatal("expected uplink VisionWriter not to match")
	}
	if isVisionGoTLSResponseSplice(downlink, testEOFConn{}) {
		t.Fatal("expected non-TLS/REALITY conn not to match")
	}
	if isVisionGoTLSResponseSplice(buf.Discard, tlsConn) {
		t.Fatal("expected non-VisionWriter not to match")
	}
}

type multiChunkReader struct {
	chunks []buf.MultiBuffer
	idx    int
}

func (r *multiChunkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.idx >= len(r.chunks) {
		return nil, io.EOF
	}
	mb := r.chunks[r.idx]
	r.idx++
	return mb, nil
}

func TestVisionReaderPaddingOnlySplitHeaderAndNilInputs(t *testing.T) {
	seed := []uint32{900, 500, 900, 256}
	userID := []byte("0123456789ABCDEF")

	t.Run("padding_only_block_returns_empty_and_keeps_padding", func(t *testing.T) {
		uuidCopy := append([]byte(nil), userID...)
		padded := XtlsPadding(nil, CommandPaddingContinue, &uuidCopy, false, context.Background(), seed)
		ts := NewTrafficState(append([]byte(nil), userID...))
		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{padded}}, ts, false, context.Background(), testEOFConn{}, nil, nil, nil)

		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer() error = %v", err)
		}
		if len(mb) != 0 {
			buf.ReleaseMulti(mb)
			t.Fatalf("expected empty MultiBuffer for padding-only block, got %d buffers", len(mb))
		}
		if !ts.Outbound.WithinPaddingBuffers {
			t.Fatal("WithinPaddingBuffers should remain true after CommandPaddingContinue")
		}
	})

	t.Run("split_header_after_command_byte_does_not_switch_early", func(t *testing.T) {
		// Chunk 1: UUID + empty cmd=0 block + CommandPaddingDirect byte ONLY (4 header bytes missing).
		chunk1 := buf.New()
		chunk1.Write(userID)
		chunk1.Write([]byte{CommandPaddingContinue, 0x00, 0x00, 0x00, 0x00})
		chunk1.WriteByte(CommandPaddingDirect)

		// Chunk 2: remaining 4 header bytes (contentLen=4, paddingLen=0) + "body".
		chunk2 := buf.New()
		chunk2.Write([]byte{0x00, 0x04, 0x00, 0x00})
		chunk2.WriteString("body")

		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		ts := NewTrafficState(append([]byte(nil), userID...))
		reader := &multiChunkReader{chunks: []buf.MultiBuffer{{chunk1}, {chunk2}}}
		vr := NewVisionReader(reader, ts, false, context.Background(), left, nil, nil, nil)

		mb1, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("first ReadMultiBuffer() error = %v", err)
		}
		if len(mb1) != 0 {
			buf.ReleaseMulti(mb1)
			t.Fatalf("first ReadMultiBuffer() len = %d, want 0", len(mb1))
		}
		if ts.Outbound.DownlinkReaderDirectCopy {
			t.Fatal("DownlinkReaderDirectCopy switched mid-header before length bytes arrived")
		}
		if !ts.Outbound.WithinPaddingBuffers {
			t.Fatal("WithinPaddingBuffers cleared mid-header")
		}

		mb2, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("second ReadMultiBuffer() error = %v", err)
		}
		defer buf.ReleaseMulti(mb2)
		if !ts.Outbound.DownlinkReaderDirectCopy {
			t.Fatal("DownlinkReaderDirectCopy should be true after complete CommandPaddingDirect block")
		}
		got := make([]byte, mb2.Len())
		mb2.Copy(got)
		if string(got) != "body" {
			t.Fatalf("payload = %q, want %q", string(got), "body")
		}
	})

	t.Run("direct_switch_with_nil_tls_inputs_does_not_panic", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		uuidCopy := append([]byte(nil), userID...)
		payload := buf.New()
		payload.WriteString("ok")
		padded := XtlsPadding(payload, CommandPaddingDirect, &uuidCopy, false, context.Background(), seed)

		ts := NewTrafficState(append([]byte(nil), userID...))
		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{padded}}, ts, false, context.Background(), left, nil, nil, nil)

		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer() error = %v", err)
		}
		defer buf.ReleaseMulti(mb)
		if !ts.Outbound.DownlinkReaderDirectCopy {
			t.Fatal("DownlinkReaderDirectCopy should be true")
		}
		got := make([]byte, mb.Len())
		mb.Copy(got)
		if string(got) != "ok" {
			t.Fatalf("payload = %q, want %q", string(got), "ok")
		}
	})
}

func TestVisionReaderSplitInitialHeader(t *testing.T) {
	userID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	seed := []uint32{0, 0, 0, 1}

	for _, splitAt := range []int32{5, 18} {
		t.Run("split_uuid_and_header", func(t *testing.T) {
			left, right := mustTCPPair(t)
			defer left.Close()
			defer right.Close()

			uuidCopy := append([]byte(nil), userID...)
			payload := buf.New()
			payload.WriteString("hello-vision-split")
			padded := XtlsPadding(payload, CommandPaddingDirect, &uuidCopy, false, context.Background(), seed)

			c1 := buf.New()
			c1.Write(padded.BytesTo(splitAt))
			padded.Advance(splitAt)

			ts := NewTrafficState(append([]byte(nil), userID...))
			vr := NewVisionReader(&multiChunkReader{chunks: []buf.MultiBuffer{{c1}, {padded}}}, ts, false, context.Background(), left, nil, nil, nil)

			mb, err := vr.ReadMultiBuffer()
			if err != nil {
				t.Fatalf("ReadMultiBuffer(splitAt=%d) err = %v", splitAt, err)
			}
			defer buf.ReleaseMulti(mb)
			got := make([]byte, mb.Len())
			mb.Copy(got)
			if string(got) != "hello-vision-split" {
				t.Fatalf("got %q, want %q", string(got), "hello-vision-split")
			}
			if !ts.Outbound.DownlinkReaderDirectCopy {
				t.Fatal("expected DownlinkReaderDirectCopy to become true")
			}
		})
	}

	t.Run("non_uuid_short_chunk_passthrough", func(t *testing.T) {
		ts := NewTrafficState(append([]byte(nil), userID...))
		c1 := buf.New()
		c1.WriteString("GET /")
		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{c1}}, ts, false, context.Background(), testEOFConn{}, nil, nil, nil)

		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer err = %v", err)
		}
		defer buf.ReleaseMulti(mb)
		got := make([]byte, mb.Len())
		mb.Copy(got)
		if string(got) != "GET /" {
			t.Fatalf("got %q, want %q", string(got), "GET /")
		}
	})

	t.Run("eof_on_partial_uuid_flushes", func(t *testing.T) {
		ts := NewTrafficState(append([]byte(nil), userID...))
		c1 := buf.New()
		c1.Write(userID[:8])
		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{c1}}, ts, false, context.Background(), testEOFConn{}, nil, nil, nil)

		mb, err := vr.ReadMultiBuffer()
		if err != io.EOF {
			buf.ReleaseMulti(mb)
			t.Fatalf("ReadMultiBuffer err = %v, want EOF", err)
		}
		defer buf.ReleaseMulti(mb)
		got := make([]byte, mb.Len())
		mb.Copy(got)
		if !bytes.Equal(got, userID[:8]) {
			t.Fatalf("flushed bytes = %x, want %x", got, userID[:8])
		}
	})
}

func TestIsCompleteRecordMultiChunkZeroAlloc(t *testing.T) {
	p1 := make([]byte, 100)
	rec := append([]byte{0x17, 0x03, 0x03, 0x00, 100}, p1...)
	b1 := buf.New()
	b1.Write(rec[:3])
	b2 := buf.New()
	b2.Write(rec[3:20])
	b3 := buf.New()
	b3.Write(rec[20:])
	mb := buf.MultiBuffer{b1, b2, b3}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected split valid record across chunks to be complete")
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if !IsCompleteRecord(mb) {
			t.Fatal("unexpected false")
		}
	}); allocs != 0 {
		t.Fatalf("IsCompleteRecord allocs = %.1f, want 0", allocs)
	}
}

func TestVisionConcurrentTrafficStateAndTLS13Split(t *testing.T) {
	left, right := mustTCPPair(t)
	defer left.Close()
	defer right.Close()

	userID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	ts := NewTrafficState(append([]byte(nil), userID...))

	serverHelloHead := make([]byte, 90)
	serverHelloHead[0] = 0x16
	serverHelloHead[1] = 0x03
	serverHelloHead[2] = 0x03
	serverHelloHead[3] = 0x00
	serverHelloHead[4] = 100 // total 105 bytes (split across 2 reads)
	serverHelloHead[5] = TlsHandshakeTypeServerHello
	serverHelloHead[43] = 32
	serverHelloHead[43+32+1] = 0x13
	serverHelloHead[43+32+2] = 0x01
	serverHelloTail := append([]byte{0x00, 0x00, 0x00}, Tls13SupportedVersions...)
	serverHelloTail = append(serverHelloTail, make([]byte, 15-len(serverHelloTail))...)

	var wg sync.WaitGroup
	wg.Add(2)

	// Simulate downlink writer feeding split ServerHello -> CCS -> pipelined 16406-byte AppData records.
	vw := NewVisionWriter(buf.Discard, ts, false, context.Background(), left, nil, nil)
	go func() {
		defer wg.Done()
		b1 := buf.New()
		b1.Write(serverHelloHead)
		_ = vw.WriteMultiBuffer(buf.MultiBuffer{b1})
		b2 := buf.New()
		b2.Write(serverHelloTail)
		_ = vw.WriteMultiBuffer(buf.MultiBuffer{b2})

		// Pipelined 16406-byte TLS record + 500 bytes of next record in one write.
		app1 := make([]byte, 16406)
		app1Len := 16401
		app1[0], app1[1], app1[2] = 0x17, 0x03, 0x03
		app1[3], app1[4] = byte(app1Len>>8), byte(app1Len)
		appTail := make([]byte, 500)
		appTail[0], appTail[1], appTail[2] = 0x17, 0x03, 0x03
		appTail[3], appTail[4] = 0x03, 0x00
		full := append(app1, appTail...)
		mb := buf.MergeBytes(nil, full)
		_ = vw.WriteMultiBuffer(mb)
	}()

	// Simulate concurrent uplink reader receiving non-TLS payload sharing the same TrafficState.
	chunks := make([]buf.MultiBuffer, 20)
	for i := range chunks {
		c := buf.New()
		c.WriteString("concurrent-uplink-payload")
		chunks[i] = buf.MultiBuffer{c}
	}
	vr := NewVisionReader(&multiChunkReader{chunks: chunks}, ts, true, context.Background(), left, nil, nil, nil)
	go func() {
		defer wg.Done()
		for {
			mb, err := vr.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()

	wg.Wait()
	if !ts.EnableXtls {
		t.Fatal("expected EnableXtls=true even with concurrent uplink reads")
	}
	if ts.Inbound.IsPadding {
		t.Fatal("expected VisionWriter IsPadding to finish immediately after complete 16406-byte TLS 1.3 record")
	}
	vw.Interrupt()
	_ = vw.Close()
}

func TestVisionReaderDoesNotTrapPostPaddingUUIDPrefix(t *testing.T) {
	userUUID := make([]byte, 16)
	for i := range userUUID {
		userUUID[i] = byte(i + 1)
	}
	ts := NewTrafficState(userUUID)
	ts.Inbound.WithinPaddingBuffers = true
	ts.NumberOfPacketToFilter = 0
	ts.uplinkPacketsToFilter = 0

	var hdrBuf bytes.Buffer
	hdrBuf.Write(userUUID)
	hdrBuf.WriteByte(CommandPaddingEnd)
	hdrBuf.Write([]byte{0, 4}) // content len = 4
	hdrBuf.Write([]byte{0, 0}) // padding len = 0
	hdrBuf.WriteString("abcd")

	b1 := buf.New()
	b1.Write(hdrBuf.Bytes())
	// Post-padding chunk in same MultiBuffer starting with userUUID[0] and len < 21
	b2 := buf.New()
	b2.Write([]byte{userUUID[0], 'X', 'Y'})
	b3 := buf.New()
	b3.WriteString("Z")

	vr := NewVisionReader(&multiChunkReader{chunks: []buf.MultiBuffer{{b1, b2}, {b3}}}, ts, true, context.Background(), nil, nil, nil, nil)

	var out bytes.Buffer
	for {
		mb, err := vr.ReadMultiBuffer()
		for _, b := range mb {
			if b != nil {
				out.Write(b.Bytes())
				b.Release()
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	want := "abcd" + string([]byte{userUUID[0], 'X', 'Y', 'Z'})
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}
