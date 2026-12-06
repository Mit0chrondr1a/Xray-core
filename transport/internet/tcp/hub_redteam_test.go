package tcp

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/pires/go-proxyproto"
	goreality "github.com/xtls/reality"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type testWrappedConn struct {
	net.Conn
	closeCount atomic.Int32
	closedCh   chan struct{}
}

func newTestWrappedConn(conn net.Conn) *testWrappedConn {
	return &testWrappedConn{
		Conn:     conn,
		closedCh: make(chan struct{}),
	}
}

func (c *testWrappedConn) Close() error {
	if c.closeCount.Add(1) == 1 {
		close(c.closedCh)
	}
	return c.Conn.Close()
}

type testWrappingAuthenticator struct {
	wrapped chan *testWrappedConn
}

func (a *testWrappingAuthenticator) Client(conn net.Conn) net.Conn {
	return conn
}

func (a *testWrappingAuthenticator) Server(conn net.Conn) net.Conn {
	w := newTestWrappedConn(conn)
	select {
	case a.wrapped <- w:
	default:
	}
	return w
}

func TestVuln_CWE_362_PanicHandlerClosesSharedConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	auth := &testWrappingAuthenticator{wrapped: make(chan *testWrappedConn, 1)}
	panicHit := make(chan struct{}, 1)
	v := &Listener{
		listener:      ln,
		connSemaphore: make(chan struct{}, 1),
		authConfig:    auth,
		addConn: func(stat.Connection) {
			select {
			case panicHit <- struct{}{}:
			default:
			}
			panic("test panic")
		},
	}
	go v.keepAccepting()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var wrapped *testWrappedConn
	select {
	case wrapped = <-auth.wrapped:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for wrapped connection")
	}

	select {
	case <-panicHit:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for addConn panic path")
	}

	select {
	case <-wrapped.closedCh:
	case <-time.After(time.Second):
		t.Fatal("wrapped connection was not closed by panic handler")
	}
}

func TestVuln_CWE_404_TLSWrapperLeakOnHandshakePanic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	auth := &testWrappingAuthenticator{wrapped: make(chan *testWrappedConn, 1)}
	v := &Listener{
		listener:      ln,
		connSemaphore: make(chan struct{}, 1),
		authConfig:    auth,
		addConn: func(stat.Connection) {
			panic("panic after wrapper assignment")
		},
	}
	go v.keepAccepting()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var wrapped *testWrappedConn
	select {
	case wrapped = <-auth.wrapped:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for wrapped connection")
	}

	select {
	case <-wrapped.closedCh:
	case <-time.After(time.Second):
		t.Fatal("wrapped connection was not closed on panic")
	}

	if got := wrapped.closeCount.Load(); got != 1 {
		t.Fatalf("wrapped connection close count = %d, want 1", got)
	}
}

func TestKeepAccepting_FullSemaphoreRejectsSilentProxyProtoWithoutStall(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ppLn := &proxyproto.Listener{
		Listener:          rawLn,
		ReadHeaderTimeout: 10 * time.Second,
	}
	defer ppLn.Close()

	accepted := make(chan string, 1)
	sem := make(chan struct{}, 1)
	sem <- struct{}{} // saturate semaphore

	v := &Listener{
		listener:      ppLn,
		connSemaphore: sem,
		addConn: func(c stat.Connection) {
			defer c.Close()
			accepted <- c.RemoteAddr().String()
		},
	}
	go v.keepAccepting()

	start := time.Now()
	silent, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial silent client: %v", err)
	}
	defer silent.Close()
	_ = silent.SetReadDeadline(time.Now().Add(2 * time.Second))

	var b [1]byte
	if _, err := silent.Read(b[:]); err == nil {
		t.Fatal("expected silent client to be rejected when semaphore is full")
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("keepAccepting stalled for %v rejecting silent proxyproto conn", elapsed)
	}

	// Release semaphore and verify accept loop continues immediately.
	<-sem
	client, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial second client: %v", err)
	}
	defer client.Close()

	wantSrc := &net.TCPAddr{IP: net.ParseIP("198.51.100.88"), Port: 51111}
	dst := &net.TCPAddr{IP: net.ParseIP("203.0.113.88"), Port: 443}
	var hdr bytes.Buffer
	if _, err := proxyproto.HeaderProxyFromAddrs(1, wantSrc, dst).WriteTo(&hdr); err != nil {
		t.Fatalf("format PROXY v1 header: %v", err)
	}
	if _, err := client.Write(hdr.Bytes()); err != nil {
		t.Fatalf("write PROXY header: %v", err)
	}

	select {
	case got := <-accepted:
		if got != wantSrc.String() {
			t.Fatalf("accepted RemoteAddr = %q, want %q", got, wantSrc.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept loop did not process connection after semaphore drained")
	}
}

func startLocalRealityDest(t *testing.T) string {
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
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert := gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen dummy dest: %v", err)
	}
	destAddr := ln.Addr().String()
	for _, alpnKey := range []string{"0", "1", "2"} {
		k := destAddr + " example.com " + alpnKey
		goreality.GlobalPostHandshakeRecordsLens.Store(k, []int{})
		t.Cleanup(func() { goreality.GlobalPostHandshakeRecordsLens.Delete(k) })
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				tc := gotls.Server(conn, &gotls.Config{
					Certificates:           []gotls.Certificate{cert},
					MinVersion:             gotls.VersionTLS13,
					MaxVersion:             gotls.VersionTLS13,
					NextProtos:             []string{"h2", "http/1.1"},
					SessionTicketsDisabled: true,
				})
				_ = tc.Handshake()
				_, _ = io.Copy(io.Discard, tc)
			}(c)
		}
	}()
	return destAddr
}

func realityRecordCapState(t *testing.T, rc *reality.Conn) (hasCap bool, state int32) {
	t.Helper()
	f, ok := reflect.TypeOf(rc).Elem().FieldByName("recordCap")
	if !ok {
		t.Fatal("reality.Conn missing recordCap field")
	}
	capPtr := *(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(rc), f.Offset))
	if capPtr == nil {
		return false, 0
	}
	sf, ok := f.Type.Elem().FieldByName("state")
	if !ok {
		t.Fatal("recordCapConn missing state field")
	}
	return true, (*atomic.Int32)(unsafe.Add(capPtr, sf.Offset)).Load()
}

type mockClearKeyCaptureConn struct {
	net.Conn
	cleared atomic.Int32
}

func (m *mockClearKeyCaptureConn) ClearKeyCapture() {
	m.cleared.Add(1)
}

func TestKeepAccepting_AuthConfigWrapperDisarmsRealityRecordCapAndKeyCapture(t *testing.T) {
	var nilTLS *tls.Conn
	disarmWrappedConn(nil)
	disarmWrappedConn(nilTLS)
	mockKC := &mockClearKeyCaptureConn{}
	disarmWrappedConn(mockKC)
	if mockKC.cleared.Load() != 1 {
		t.Fatalf("ClearKeyCapture calls = %d, want 1", mockKC.cleared.Load())
	}

	t.Cleanup(reality.OverrideKTLSSupportedForTest(func() bool { return true }))
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	destAddr := startLocalRealityDest(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	auth := &testWrappingAuthenticator{wrapped: make(chan *testWrappedConn, 1)}
	gotConn := make(chan stat.Connection, 1)
	v := &Listener{
		listener:      ln,
		connSemaphore: make(chan struct{}, 4),
		realityConfig: (&reality.Config{
			Type:        "tcp",
			Dest:        destAddr,
			ServerNames: []string{"example.com"},
			PrivateKey:  priv,
			ShortIds:    [][]byte{shortID},
		}).GetREALITYConfig(),
		authConfig: auth,
		addConn: func(c stat.Connection) {
			gotConn <- c
		},
	}
	go v.keepAccepting()

	rawCli, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	uConn, err := reality.UClient(rawCli, &reality.Config{
		Fingerprint: "chrome",
		ServerName:  "example.com",
		PublicKey:   pub,
		ShortId:     shortID,
	}, t.Context(), xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatalf("reality.UClient: %v", err)
	}
	defer uConn.Close()

	var srvConn stat.Connection
	select {
	case srvConn = <-gotConn:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for addConn")
	}
	defer srvConn.Close()

	wrapped, ok := srvConn.(*testWrappedConn)
	if !ok {
		t.Fatalf("expected *testWrappedConn, got %T", srvConn)
	}
	rc, ok := wrapped.Conn.(*reality.Conn)
	if !ok {
		t.Fatalf("expected inner *reality.Conn, got %T", wrapped.Conn)
	}
	if runtime.GOOS == "linux" {
		hasCap, st := realityRecordCapState(t, rc)
		if !hasCap {
			t.Fatal("expected non-nil recordCapConn from reality.Server when kTLS supported")
		}
		// capStateDisabled == 2 in transport/internet/reality/record_cap.go
		if st != 2 {
			t.Fatalf("recordCapConn state = %d, want 2 (capStateDisabled)", st)
		}
	}
}
