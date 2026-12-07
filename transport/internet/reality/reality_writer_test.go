package reality

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type atomicStatCounter struct {
	val atomic.Int64
}

func (c *atomicStatCounter) Value() int64      { return c.val.Load() }
func (c *atomicStatCounter) Set(v int64) int64 { return c.val.Swap(v) }
func (c *atomicStatCounter) Add(v int64) int64 { return c.val.Add(v) }

type recordingConn struct {
	gonet.Conn
	mu        sync.Mutex
	recording bool
	writes    [][]byte
	closed    atomic.Bool
}

func (c *recordingConn) startRecording() {
	c.mu.Lock()
	c.recording = true
	c.writes = nil
	c.mu.Unlock()
}

func (c *recordingConn) snapshotWrites() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.writes))
	for i, w := range c.writes {
		out[i] = append([]byte(nil), w...)
	}
	return out
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.recording {
		c.writes = append(c.writes, append([]byte(nil), b...))
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func newSelfSignedTestCert(t *testing.T) gotls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "reality.test"},
		DNSNames:     []string{"reality.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return gotls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func newHandshakedRealityPair(t *testing.T) (*Conn, *recordingConn, *gotls.Conn) {
	t.Helper()
	cert := newSelfSignedTestCert(t)
	clientRaw, serverRaw := gonet.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientRaw.SetDeadline(deadline)
	_ = serverRaw.SetDeadline(deadline)

	rec := &recordingConn{Conn: clientRaw}
	rc := reality.Client(rec, &reality.Config{
		ServerName:             "reality.test",
		InsecureSkipVerify:     true,
		MinVersion:             reality.VersionTLS13,
		MaxVersion:             reality.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	serverTLS := gotls.Server(serverRaw, &gotls.Config{
		Certificates:           []gotls.Certificate{cert},
		MinVersion:             gotls.VersionTLS13,
		MaxVersion:             gotls.VersionTLS13,
		SessionTicketsDisabled: true,
	})

	t.Cleanup(func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- serverTLS.Handshake()
	}()
	if err := rc.Handshake(); err != nil {
		t.Fatalf("reality.Client handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("tls.Server handshake failed: %v", err)
	}
	return &Conn{Conn: rc}, rec, serverTLS
}

func TestRealityConnImplementsBufWriterUnderStats(t *testing.T) {
	var _ buf.Writer = (*Conn)(nil)

	w := buf.NewWriter(&stat.CounterConnection{
		Connection:   &Conn{},
		WriteCounter: &atomicStatCounter{},
	})
	if _, isSeq := w.(*buf.SequentialWriter); isSeq {
		t.Fatal("expected *reality.Conn under *stat.CounterConnection to avoid buf.SequentialWriter")
	}
}

func TestRealityConnWriteMultiBufferCoalescingAndClose(t *testing.T) {
	realityConn, rec, serverTLS := newHandshakedRealityPair(t)
	counter := &atomicStatCounter{}
	w := buf.NewWriter(&stat.CounterConnection{
		Connection:   realityConn,
		WriteCounter: counter,
	})
	if _, isSeq := w.(*buf.SequentialWriter); isSeq {
		t.Fatal("expected *reality.Conn under *stat.CounterConnection to avoid buf.SequentialWriter")
	}

	// Build an 8-buffer batch simulating a 4-frame XUDP batch (header + payload per frame).
	var mb buf.MultiBuffer
	var expected bytes.Buffer
	for i := range 4 {
		hdr := buf.New()
		hdr.Write([]byte{0x00, byte(i + 1), 0x02, 0x00, 0x00, 0x35})
		expected.Write(hdr.Bytes())

		payload := buf.New()
		fmt.Fprintf(payload, "xudp-frame-%d-", i)
		payload.Write(bytes.Repeat([]byte{byte('a' + i)}, 256))
		expected.Write(payload.Bytes())

		mb = append(mb, hdr, payload)
	}

	rec.startRecording()

	received := make([]byte, expected.Len())
	readErrCh := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(serverTLS, received)
		readErrCh <- err
	}()

	if err := w.WriteMultiBuffer(mb); err != nil {
		t.Fatalf("WriteMultiBuffer failed: %v", err)
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("server io.ReadFull failed: %v", err)
	}
	if !bytes.Equal(received, expected.Bytes()) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(received), expected.Len())
	}
	for i, b := range mb {
		if b != nil {
			t.Fatalf("mb[%d] was not released after WriteMultiBuffer", i)
		}
	}

	writes := rec.snapshotWrites()
	if len(writes) != 1 {
		t.Fatalf("expected 8-buffer batch to coalesce into 1 underlying Write, got %d", len(writes))
	}
	wire := writes[0]
	if len(wire) < 5 {
		t.Fatalf("TLS record too short: %d bytes", len(wire))
	}
	const recordTypeApplicationData = 0x17
	if wire[0] != recordTypeApplicationData {
		t.Fatalf("unexpected TLS record type: got 0x%02x, want 0x%02x", wire[0], recordTypeApplicationData)
	}
	if wire[1] != 0x03 || wire[2] != 0x03 {
		t.Fatalf("unexpected TLS outer record version: got 0x%02x%02x, want 0x0303", wire[1], wire[2])
	}
	recordLen := int(binary.BigEndian.Uint16(wire[3:5]))
	if 5+recordLen != len(wire) {
		t.Fatalf("expected exactly 1 TLS record on wire: header len=%d, total write=%d", 5+recordLen, len(wire))
	}

	if got := counter.Value(); got != int64(expected.Len()) {
		t.Fatalf("WriteCounter = %d, want %d", got, expected.Len())
	}

	// Single Write through io.Writer must count once without double-counting.
	extra := []byte("tail")
	extraGot := make([]byte, len(extra))
	go func() {
		_, err := io.ReadFull(serverTLS, extraGot)
		readErrCh <- err
	}()
	n, err := w.(io.Writer).Write(extra)
	if err != nil || n != len(extra) {
		t.Fatalf("single Write returned (%d, %v)", n, err)
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("server extra io.ReadFull failed: %v", err)
	}
	wantAfterExtra := int64(expected.Len() + len(extra))
	if got := counter.Value(); got != wantAfterExtra {
		t.Fatalf("WriteCounter after single Write = %d, want %d", got, wantAfterExtra)
	}

	// Verify Close() half-closes via CloseWrite() (sending TLS close_notify
	// without full-duplex closing the underlying net.Conn so RX remains open).
	// Drain serverTLS concurrently so TLS close_notify does not block on net.Pipe.
	eofCh := make(chan error, 1)
	go func() {
		var scratch [16]byte
		_, rerr := serverTLS.Read(scratch[:])
		eofCh <- rerr
	}()
	if err := common.Close(w); err != nil {
		t.Fatalf("common.Close(w) failed: %v", err)
	}
	if rec.closed.Load() {
		t.Fatal("expected common.Close(w) to half-close via CloseWrite() without full-duplex closing underlying net.Conn")
	}
	if rerr := <-eofCh; rerr != io.EOF {
		t.Fatalf("expected server EOF after close_notify, got %v", rerr)
	}

	// Peer can still write on the open reverse direction after our CloseWrite().
	revMsg := []byte("reverse-after-closewrite")
	revErrCh := make(chan error, 1)
	go func() {
		_, werr := serverTLS.Write(revMsg)
		revErrCh <- werr
	}()
	revGot := make([]byte, len(revMsg))
	if _, err := io.ReadFull(realityConn, revGot); err != nil {
		t.Fatalf("realityConn Read after CloseWrite failed: %v", err)
	}
	if err := <-revErrCh; err != nil {
		t.Fatalf("serverTLS Write after client CloseWrite failed: %v", err)
	}
	if !bytes.Equal(revGot, revMsg) {
		t.Fatalf("reverse payload = %q, want %q", revGot, revMsg)
	}

	// Writing after CloseWrite must fail, release buffers, and leave WriteCounter unchanged.
	after := buf.New()
	after.WriteString("after-close")
	failMB := buf.MultiBuffer{after}
	if err := w.WriteMultiBuffer(failMB); err == nil {
		t.Fatal("expected WriteMultiBuffer after CloseWrite to fail")
	}
	if failMB[0] != nil {
		t.Fatal("expected buffer to be released on WriteMultiBuffer error")
	}
	if got := counter.Value(); got != wantAfterExtra {
		t.Fatalf("WriteCounter changed on failed write: got %d, want %d", got, wantAfterExtra)
	}

	// Verify Interrupt() still performs a full-duplex Close() on the underlying net.Conn.
	if err := common.Interrupt(w); err != nil {
		t.Fatalf("common.Interrupt(w) failed: %v", err)
	}
	if !rec.closed.Load() {
		t.Fatal("expected underlying net.Conn to be closed on common.Interrupt(w)")
	}
}

func TestExtractUTLSPeerCertificatesValidation(t *testing.T) {
	if certs, ok := extractUTLSPeerCertificates(nil); ok || certs != nil {
		t.Fatalf("nil input: got (%v, %v), want (nil, false)", certs, ok)
	}
	var nilUTLS *utls.Conn
	if certs, ok := extractUTLSPeerCertificates(nilUTLS); ok || certs != nil {
		t.Fatalf("typed nil *utls.Conn: got (%v, %v), want (nil, false)", certs, ok)
	}

	type wrongFieldType struct {
		peerCertificates [][]byte
	}
	if certs, ok := extractUTLSPeerCertificates(&wrongFieldType{peerCertificates: [][]byte{{1}}}); ok || certs != nil {
		t.Fatalf("wrong field type: got (%v, %v), want (nil, false)", certs, ok)
	}

	type embeddedCerts struct {
		peerCertificates []*x509.Certificate
	}
	type promotedField struct {
		embeddedCerts
	}
	if certs, ok := extractUTLSPeerCertificates(&promotedField{}); ok || certs != nil {
		t.Fatalf("promoted embedded field: got (%v, %v), want (nil, false)", certs, ok)
	}

	leaf := &x509.Certificate{Raw: []byte{1, 2, 3}}
	type validLayout struct {
		_                uint64
		peerCertificates []*x509.Certificate
	}
	certs, ok := extractUTLSPeerCertificates(&validLayout{peerCertificates: []*x509.Certificate{leaf}})
	if !ok || len(certs) != 1 || certs[0] != leaf {
		t.Fatalf("valid layout: got (%v, %v), want ([leaf], true)", certs, ok)
	}

	if certs, ok := extractUTLSPeerCertificates(&utls.Conn{}); !ok || certs != nil {
		t.Fatalf("real *utls.Conn layout check: got (%v, %v), want (nil, true)", certs, ok)
	}
}
