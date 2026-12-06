//go:build linux

package tls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ktlsE2EReadDeadline  = 15 * time.Second
	ktlsE2EWaitTimeout   = 20 * time.Second
	ktlsE2EWriteDeadline = 10 * time.Second
)

func requireKTLSRequested() bool {
	v := strings.TrimSpace(os.Getenv("XRAY_REQUIRE_KTLS"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

func assertKTLSStateIfRequired(t *testing.T, label string, state KTLSState) {
	t.Helper()
	if !requireKTLSRequested() {
		return
	}
	if !KTLSSupported() {
		t.Fatalf("XRAY_REQUIRE_KTLS is set, but kernel kTLS is not supported on this host")
	}
	if !state.Enabled || !state.TxReady || !state.RxReady {
		t.Fatalf("XRAY_REQUIRE_KTLS is set, but %s kTLS did not activate: %+v", label, state)
	}
}

type ktlsServerResult struct {
	state KTLSState
	data  []byte
	err   error
}

func clientWithKeyCaptureForTest(c net.Conn, config *gotls.Config) *Conn {
	tlsConfig, capture := setupKeyCapture(config)
	return &Conn{Conn: gotls.Client(c, tlsConfig), isClient: true, capture: capture}
}

// isKnownKTLSDataPathIssue matches only kernel lack-of-support errors so real
// data-path failures (EBADMSG, EINVAL, EMSGSIZE, EIO, timeouts) fail the test.
func isKnownKTLSDataPathIssue(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP)
}

func generateTestCert(t *testing.T) gotls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return gotls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
}

func TestTryEnableKTLS(t *testing.T) {
	cert := generateTestCert(t)

	serverConfig := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS12,
	}
	clientConfig := &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS12,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	// Server side
	serverDone := make(chan ktlsServerResult, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			serverDone <- ktlsServerResult{err: err}
			return
		}
		conn := Server(raw, serverConfig).(*Conn)
		if err := conn.HandshakeContext(context.Background()); err != nil {
			raw.Close()
			serverDone <- ktlsServerResult{err: err}
			return
		}
		state, err := TryEnableKTLS(conn)
		serverDone <- ktlsServerResult{state: state, err: err}
		io.Copy(io.Discard, conn)
		conn.Close()
	}()

	// Client side
	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clientConn := clientWithKeyCaptureForTest(rawConn, clientConfig)
	if err := clientConn.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}

	clientState, err := TryEnableKTLS(clientConn)
	if err != nil {
		t.Fatal("client TryEnableKTLS failed:", err)
	}
	srvRes := <-serverDone
	if srvRes.err != nil {
		t.Fatal("server TryEnableKTLS failed:", srvRes.err)
	}
	serverState := srvRes.state

	t.Logf("Client kTLS state: Enabled=%v TxReady=%v RxReady=%v", clientState.Enabled, clientState.TxReady, clientState.RxReady)
	t.Logf("Server kTLS state: Enabled=%v TxReady=%v RxReady=%v", serverState.Enabled, serverState.TxReady, serverState.RxReady)
	assertKTLSStateIfRequired(t, "client", clientState)
	assertKTLSStateIfRequired(t, "server", serverState)

	clientConn.Close()
}

func TestHandshakeAndEnableKTLS(t *testing.T) {
	cert := generateTestCert(t)

	serverConfig := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
	}
	clientConfig := &gotls.Config{
		InsecureSkipVerify: true,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan ktlsServerResult, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			serverDone <- ktlsServerResult{err: err}
			return
		}
		conn := Server(raw, serverConfig).(*Conn)
		if err := conn.HandshakeAndEnableKTLS(context.Background()); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{err: err}
			return
		}
		serverDone <- ktlsServerResult{state: conn.KTLSEnabled()}
		io.Copy(io.Discard, conn)
		conn.Close()
	}()

	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clientConn := clientWithKeyCaptureForTest(rawConn, clientConfig)
	if err := clientConn.HandshakeAndEnableKTLS(context.Background()); err != nil {
		t.Fatal("HandshakeAndEnableKTLS failed:", err)
	}
	srvRes := <-serverDone
	if srvRes.err != nil {
		t.Fatal("server HandshakeAndEnableKTLS failed:", srvRes.err)
	}

	t.Logf("client kTLS state: %+v; server kTLS state: %+v", clientConn.KTLSEnabled(), srvRes.state)
	assertKTLSStateIfRequired(t, "client", clientConn.KTLSEnabled())
	assertKTLSStateIfRequired(t, "server", srvRes.state)

	testData := []byte("hello kTLS world")
	if _, err := clientConn.Write(testData); err != nil {
		t.Fatal("Write after kTLS enable failed:", err)
	}
	clientConn.Close()
}

func TestKTLSDataIntegrity(t *testing.T) {
	cert := generateTestCert(t)

	serverConfig := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
	}
	clientConfig := &gotls.Config{
		InsecureSkipVerify: true,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	testData := make([]byte, 1<<20) // 1 MiB
	rand.Read(testData)

	serverDone := make(chan ktlsServerResult, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			serverDone <- ktlsServerResult{err: err}
			return
		}
		conn := Server(raw, serverConfig).(*Conn)
		if err := conn.HandshakeAndEnableKTLS(context.Background()); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{err: fmt.Errorf("server HandshakeAndEnableKTLS: %w", err)}
			return
		}
		srvState := conn.KTLSEnabled()
		t.Logf("server kTLS state: %+v", srvState)
		_ = conn.SetReadDeadline(time.Now().Add(ktlsE2EReadDeadline))
		var length uint32
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{state: srvState, err: fmt.Errorf("binary.Read length: %w", err)}
			return
		}
		received := make([]byte, length)
		if _, err := io.ReadFull(conn, received); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{state: srvState, err: fmt.Errorf("io.ReadFull(%d bytes): %w", length, err)}
			return
		}
		conn.Close()
		serverDone <- ktlsServerResult{state: srvState, data: received}
	}()

	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clientConn := clientWithKeyCaptureForTest(rawConn, clientConfig)
	if err := clientConn.HandshakeAndEnableKTLS(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("client kTLS state: %+v", clientConn.KTLSEnabled())
	assertKTLSStateIfRequired(t, "client", clientConn.KTLSEnabled())

	_ = clientConn.SetWriteDeadline(time.Now().Add(ktlsE2EWriteDeadline))
	if err := binary.Write(clientConn, binary.BigEndian, uint32(len(testData))); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write(testData); err != nil {
		t.Fatal(err)
	}

	var result ktlsServerResult
	select {
	case result = <-serverDone:
	case <-time.After(ktlsE2EWaitTimeout):
		clientConn.Close()
		t.Fatalf("kTLS e2e data path timed out after %v", ktlsE2EWaitTimeout)
	}
	clientConn.Close()

	if result.err != nil {
		if !requireKTLSRequested() && isKnownKTLSDataPathIssue(result.err) {
			t.Skipf("kTLS e2e data path unsupported on this kernel: %v", result.err)
		}
		t.Fatalf("server error: %v", result.err)
	}
	assertKTLSStateIfRequired(t, "server", result.state)
	if !bytes.Equal(result.data, testData) {
		t.Fatalf("data mismatch: got %d bytes, want %d bytes", len(result.data), len(testData))
	}
}

func TestKTLSGracefulFallback(t *testing.T) {
	if !KTLSSupported() {
		t.Log("kTLS not supported on this kernel — testing graceful fallback")
	}

	// TryEnableKTLS with a non-TCP underlying connection should return empty state.
	// Use a pipe-backed TLS conn — kTLS requires TCP underneath.
	cert := generateTestCert(t)
	serverConfig := &gotls.Config{Certificates: []gotls.Certificate{cert}}
	clientConfig := &gotls.Config{InsecureSkipVerify: true}

	serverEnd, clientEnd := net.Pipe()

	go func() {
		tlsServer := gotls.Server(serverEnd, serverConfig)
		tlsServer.Handshake()
		io.Copy(io.Discard, tlsServer)
		tlsServer.Close()
	}()

	tlsClient := gotls.Client(clientEnd, clientConfig)
	conn := &Conn{Conn: tlsClient}
	if err := conn.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("handshake over pipe failed: %v", err)
	}

	state, err := TryEnableKTLS(conn)
	if err != nil {
		t.Fatalf("TryEnableKTLS on pipe returned error: %v", err)
	}
	if state.Enabled {
		t.Fatal("kTLS should not be enabled on pipe-backed connection")
	}
	t.Logf("graceful fallback: kTLS state=%+v", state)
	conn.Close()
	serverEnd.Close()
}

func BenchmarkKTLSSplice(b *testing.B) {
	cert := generateTestCertForBench(b)

	serverConfig := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
	}
	clientConfig := &gotls.Config{
		InsecureSkipVerify: true,
	}

	payload := make([]byte, 32*1024)
	rand.Read(payload)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			raw, err := listener.Accept()
			if err != nil {
				close(done)
				return
			}
			conn := Server(raw, serverConfig).(*Conn)
			conn.HandshakeAndEnableKTLS(context.Background())
			io.Copy(io.Discard, conn)
			conn.Close()
			close(done)
		}()

		rawConn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		clientConn := clientWithKeyCaptureForTest(rawConn, clientConfig)
		clientConn.HandshakeAndEnableKTLS(context.Background())
		b.StartTimer()

		clientConn.Write(payload)
		clientConn.Close()
		listener.Close()
		<-done
	}
	b.SetBytes(int64(len(payload)))
}

func generateTestCertForBench(b *testing.B) gotls.Certificate {
	b.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	return gotls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
}

// TestExpandLabel verifies our HKDF-Expand-Label implementation against RFC 8448 test vectors.
// Test vector from RFC 8448 Section 3 (Simple 1-RTT Handshake, server_handshake_traffic_secret derivation).
func TestExpandLabel(t *testing.T) {
	// RFC 8448 test vector: deriving "key" from a known secret using SHA-256.
	// We use the server handshake traffic secret from RFC 8448, Section 3.
	secret, _ := hex.DecodeString("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
	// Expected key derived from expandLabel(SHA256, secret, "key", nil, 16)
	expectedKey, _ := hex.DecodeString("3fce516009c21727d0f2e4e86ee403bc")

	result, err := expandLabel(crypto.SHA256, secret, "key", nil, 16)
	if err != nil {
		t.Fatalf("expandLabel key error: %v", err)
	}
	if !bytes.Equal(result, expectedKey) {
		t.Fatalf("expandLabel key mismatch:\n  got:  %x\n  want: %x", result, expectedKey)
	}

	// Also test IV derivation from the same secret
	expectedIV, _ := hex.DecodeString("5d313eb2671276ee13000b30")
	resultIV, err := expandLabel(crypto.SHA256, secret, "iv", nil, 12)
	if err != nil {
		t.Fatalf("expandLabel iv error: %v", err)
	}
	if !bytes.Equal(resultIV, expectedIV) {
		t.Fatalf("expandLabel iv mismatch:\n  got:  %x\n  want: %x", resultIV, expectedIV)
	}
}

func TestIsKeyExpired(t *testing.T) {
	if isKeyExpired(nil) {
		t.Fatal("nil error should not be EKEYEXPIRED")
	}
	if isKeyExpired(io.EOF) {
		t.Fatal("EOF should not be EKEYEXPIRED")
	}
	if !isKeyExpired(unix.EKEYEXPIRED) {
		t.Fatal("EKEYEXPIRED should be detected")
	}
}

func TestNewKTLSKeyUpdateHandler(t *testing.T) {
	secret32 := make([]byte, 32)
	secret48 := make([]byte, 48)
	rand.Read(secret32)
	rand.Read(secret48)

	tests := []struct {
		name     string
		suite    uint16
		isClient bool
		rxSecret []byte
		txSecret []byte
		wantNil  bool
	}{
		{"AES-128-GCM-SHA256 client", gotls.TLS_AES_128_GCM_SHA256, true, secret32, secret32, false},
		{"AES-128-GCM-SHA256 server", gotls.TLS_AES_128_GCM_SHA256, false, secret32, secret32, false},
		{"AES-256-GCM-SHA384 valid 48B", gotls.TLS_AES_256_GCM_SHA384, false, secret48, secret48, false},
		{"AES-256-GCM-SHA384 wrong 32B rx", gotls.TLS_AES_256_GCM_SHA384, false, secret32, secret48, true},
		{"AES-256-GCM-SHA384 wrong 32B tx", gotls.TLS_AES_256_GCM_SHA384, false, secret48, secret32, true},
		{"AES-128-GCM-SHA256 wrong 48B", gotls.TLS_AES_128_GCM_SHA256, false, secret48, secret48, true},
		{"CHACHA20-POLY1305 valid 32B", gotls.TLS_CHACHA20_POLY1305_SHA256, true, secret32, secret32, false},
		{"CHACHA20-POLY1305 empty", gotls.TLS_CHACHA20_POLY1305_SHA256, true, nil, secret32, true},
		{"unsupported", 0xFFFF, false, secret32, secret32, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newKTLSKeyUpdateHandler(nil, tc.suite, tc.isClient, tc.rxSecret, tc.txSecret)
			if tc.wantNil && h != nil {
				t.Fatal("expected nil handler")
			}
			if !tc.wantNil {
				if h == nil {
					t.Fatal("expected non-nil handler")
				}
				if h.isClient != tc.isClient {
					t.Fatalf("isClient = %v, want %v", h.isClient, tc.isClient)
				}
			}
		})
	}
}

func TestKTLSReadBypassesTLSConn(t *testing.T) {
	cert := generateTestCert(t)

	serverConfig := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
	}
	clientConfig := &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	testData := []byte("hello kTLS bypass test")
	serverDone := make(chan ktlsServerResult, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			serverDone <- ktlsServerResult{err: err}
			return
		}
		conn := Server(raw, serverConfig).(*Conn)
		if err := conn.HandshakeAndEnableKTLS(context.Background()); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{err: fmt.Errorf("server HandshakeAndEnableKTLS: %w", err)}
			return
		}
		srvState := conn.KTLSEnabled()
		t.Logf("server kTLS state: %+v", srvState)
		_ = conn.SetReadDeadline(time.Now().Add(ktlsE2EReadDeadline))
		var length uint32
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{state: srvState, err: fmt.Errorf("binary.Read length: %w", err)}
			return
		}
		received := make([]byte, length)
		if _, err := io.ReadFull(conn, received); err != nil {
			conn.Close()
			serverDone <- ktlsServerResult{state: srvState, err: fmt.Errorf("io.ReadFull(%d bytes): %w", length, err)}
			return
		}
		conn.Close()
		serverDone <- ktlsServerResult{state: srvState, data: received}
	}()

	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clientConn := clientWithKeyCaptureForTest(rawConn, clientConfig)
	if err := clientConn.HandshakeAndEnableKTLS(context.Background()); err != nil {
		t.Fatal(err)
	}

	_ = clientConn.SetWriteDeadline(time.Now().Add(ktlsE2EWriteDeadline))
	if err := binary.Write(clientConn, binary.BigEndian, uint32(len(testData))); err != nil {
		t.Fatal("length write failed:", err)
	}
	if _, err := clientConn.Write(testData); err != nil {
		t.Fatal("Write failed:", err)
	}

	var result ktlsServerResult
	select {
	case result = <-serverDone:
	case <-time.After(ktlsE2EWaitTimeout):
		clientConn.Close()
		t.Fatalf("kTLS e2e read path timed out after %v", ktlsE2EWaitTimeout)
	}
	t.Logf("kTLS client state: %+v", clientConn.KTLSEnabled())
	assertKTLSStateIfRequired(t, "client", clientConn.KTLSEnabled())
	clientConn.Close()

	if result.err != nil {
		if !requireKTLSRequested() && isKnownKTLSDataPathIssue(result.err) {
			t.Skipf("kTLS e2e data path unsupported on this kernel: %v", result.err)
		}
		t.Fatalf("server error: %v", result.err)
	}
	assertKTLSStateIfRequired(t, "server", result.state)
	if !bytes.Equal(result.data, testData) {
		t.Fatalf("data mismatch: got %q, want %q", result.data, testData)
	}
}

func TestIsKnownKTLSDataPathIssue_DoesNotMaskRealErrors(t *testing.T) {
	for _, err := range []error{unix.EBADMSG, unix.EINVAL, unix.EMSGSIZE, unix.EIO, os.ErrDeadlineExceeded} {
		if isKnownKTLSDataPathIssue(err) {
			t.Fatalf("isKnownKTLSDataPathIssue(%v) = true, want false", err)
		}
	}
	for _, err := range []error{unix.ENOSYS, unix.ENOPROTOOPT, unix.EOPNOTSUPP} {
		if !isKnownKTLSDataPathIssue(err) {
			t.Fatalf("isKnownKTLSDataPathIssue(%v) = false, want true", err)
		}
	}
}

func TestMemzero(t *testing.T) {
	// Verify memzero actually zeroes memory.
	for _, size := range []int{0, 1, 7, 8, 15, 16, 31, 32, 40, 64, 76, 128, 256} {
		buf := make([]byte, size)
		for i := range buf {
			buf[i] = byte(i + 1) // fill with non-zero
		}
		memzero(buf)
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("memzero(%d): byte %d not zeroed (got 0x%02x)", size, i, b)
			}
		}
	}
}

func TestZeroBytesErasesKeyMaterial(t *testing.T) {
	// Simulate the kTLS key erasure pattern: fill a buffer with
	// "key material", then call zeroBytes and verify it's gone.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xAA ^ i)
	}
	zeroBytes(key)
	for i, b := range key {
		if b != 0 {
			t.Fatalf("zeroBytes: key byte %d not zeroed (got 0x%02x)", i, b)
		}
	}
}

func TestZeroCryptoInfoErasesStruct(t *testing.T) {
	// Simulate zeroing a stack-allocated crypto info struct.
	var info cryptoInfoAESGCM128
	info.Version = 0x0304
	info.CipherType = TLS_CIPHER_AES_GCM_128
	info.Key = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	info.Salt = [4]byte{0xDE, 0xAD, 0xBE, 0xEF}

	zeroCryptoInfo(unsafe.Pointer(&info), unsafe.Sizeof(info))

	// Verify all fields are zero.
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	for i, b := range raw {
		if b != 0 {
			t.Fatalf("zeroCryptoInfo: byte %d not zeroed (got 0x%02x)", i, b)
		}
	}
}
