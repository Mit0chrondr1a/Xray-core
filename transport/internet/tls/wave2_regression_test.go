//go:build linux

package tls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/sys/unix"
)

func generateTestCertPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}

func TestServerTLS13SessionResumptionWithKTLSKeyCaptureHook(t *testing.T) {
	certPEM, keyPEM := generateTestCertPEM(t)
	cfg := &Config{
		Certificate: []*Certificate{{
			Certificate: certPEM,
			Key:         keyPEM,
		}},
		EnableSessionResumption: true,
		MinVersion:              "1.3",
	}
	serverTLSConfig := cfg.GetTLSConfig()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		for range 2 {
			sc, aerr := ln.Accept()
			if aerr != nil {
				wg.Done()
				return
			}
			go func(c net.Conn) {
				defer wg.Done()
				srvConn := Server(c, serverTLSConfig)
				defer srvConn.Close()
				tlsSrv := srvConn.(*Conn)
				if err := tlsSrv.HandshakeContext(context.Background()); err != nil {
					t.Errorf("server handshake: %v", err)
					return
				}
				var ping [4]byte
				if _, err := io.ReadFull(tlsSrv, ping[:]); err != nil {
					t.Errorf("server read: %v", err)
					return
				}
				_, _ = tlsSrv.Write(ping[:])
			}(sc)
		}
	}()

	clientCache := gotls.NewLRUClientSessionCache(16)
	clientCfg := &gotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
		MaxVersion:         gotls.VersionTLS13,
		ServerName:         "localhost",
		ClientSessionCache: clientCache,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	var didResume []bool
	for range 2 {
		cc, derr := net.Dial("tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		tc := gotls.Client(cc, clientCfg)
		if err := tc.Handshake(); err != nil {
			tc.Close()
			t.Fatal(err)
		}
		didResume = append(didResume, tc.ConnectionState().DidResume)
		if _, err := tc.Write([]byte("PING")); err != nil {
			tc.Close()
			t.Fatal(err)
		}
		var pong [4]byte
		if _, err := io.ReadFull(tc, pong[:]); err != nil {
			tc.Close()
			t.Fatal(err)
		}
		_ = tc.Close()
	}
	wg.Wait()

	if len(didResume) != 2 || didResume[0] || !didResume[1] {
		t.Fatalf("expected [false true] session resumption across connections, got %v", didResume)
	}
}

func TestServerPipelinedClientDataRecordCapAndPromote(t *testing.T) {
	if !KTLSSupportedCached() {
		t.Skip("kernel TLS not supported")
	}

	certPEM, keyPEM := generateTestCertPEM(t)
	cfg := &Config{
		Certificate: []*Certificate{{
			Certificate: certPEM,
			Key:         keyPEM,
		}},
		EnableSessionResumption: true,
		MinVersion:              "1.3",
	}
	serverTLSConfig := cfg.GetTLSConfig()

	cliRaw, srvRaw := mustLoopbackTCPPair(t)
	srvConn := Server(srvRaw, serverTLSConfig).(*Conn)
	defer srvConn.Close()

	clientDone := make(chan error, 1)
	go func() {
		tc := gotls.Client(cliRaw, &gotls.Config{
			InsecureSkipVerify: true,
			MinVersion:         gotls.VersionTLS13,
			MaxVersion:         gotls.VersionTLS13,
			ServerName:         "localhost",
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err := tc.Handshake(); err != nil {
			clientDone <- err
			return
		}
		// Immediately send pipelined application records alongside Finished/post-handshake.
		if _, err := tc.Write([]byte("FIRST-")); err != nil {
			clientDone <- err
			return
		}
		if _, err := tc.Write([]byte("SECOND")); err != nil {
			clientDone <- err
			return
		}
		var echo [12]byte
		if _, err := io.ReadFull(tc, echo[:]); err != nil {
			clientDone <- err
			return
		}
		if string(echo[:]) != "FIRST-SECOND" {
			clientDone <- errors.New("echo mismatch: " + string(echo[:]))
			return
		}
		clientDone <- nil
	}()

	if err := srvConn.HandshakeAndEnableKTLS(context.Background()); err != nil {
		t.Fatalf("HandshakeAndEnableKTLS: %v", err)
	}

	var got [12]byte
	if _, err := io.ReadFull(srvConn, got[:]); err != nil {
		t.Fatalf("server ReadFull: %v", err)
	}
	if string(got[:]) != "FIRST-SECOND" {
		t.Fatalf("server got %q, want %q", got[:], "FIRST-SECOND")
	}
	if err := srvConn.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("FIRST-")), buf.FromBytes([]byte("SECOND"))}); err != nil {
		t.Fatalf("WriteMultiBuffer: %v", err)
	}
	if err := <-clientDone; err != nil {
		t.Fatalf("client error: %v", err)
	}
}

func TestKTLSStateWriteAndReadMultiBuffer(t *testing.T) {
	t.Run("write_and_adaptive_read_multibuffer", func(t *testing.T) {
		st, peer, h, _ := newTestKTLSState(t)
		raw, err := st.tcpConn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		h.rawConn = raw

		payload1 := bytes.Repeat([]byte("A"), 9000)
		payload2 := bytes.Repeat([]byte("B"), 9000)
		want := append(append([]byte(nil), payload1...), payload2...)

		errCh := make(chan error, 1)
		go func() {
			errCh <- st.WriteMultiBuffer(buf.MultiBuffer{
				buf.FromBytes(payload1),
				buf.FromBytes(payload2),
			})
			_ = st.tcpConn.CloseWrite()
		}()

		got, rerr := io.ReadAll(peer)
		if rerr != nil {
			t.Fatalf("peer ReadAll: %v", rerr)
		}
		if werr := <-errCh; werr != nil {
			t.Fatalf("WriteMultiBuffer: %v", werr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("WriteMultiBuffer mismatch: got %d bytes, want %d bytes", len(got), len(want))
		}

		// Exercise ReadMultiBuffer with >buf.Size payload from peer.
		st2, peer2, h2, _ := newTestKTLSState(t)
		raw2, err := st2.tcpConn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		h2.rawConn = raw2

		go func() {
			_, _ = peer2.Write(want)
			_ = peer2.CloseWrite()
		}()

		var assembled bytes.Buffer
		for {
			mb, rerr := st2.ReadMultiBuffer()
			for _, b := range mb {
				assembled.Write(b.Bytes())
			}
			buf.ReleaseMulti(mb)
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				t.Fatalf("ReadMultiBuffer: %v", rerr)
			}
		}
		if !bytes.Equal(assembled.Bytes(), want) {
			t.Fatalf("ReadMultiBuffer mismatch: got %d bytes, want %d bytes", assembled.Len(), len(want))
		}
		if h2.rxAlloc < 2 {
			t.Fatalf("expected adaptive rxAlloc >= 2 after full 8KiB reads, got %d", h2.rxAlloc)
		}
	})

	t.Run("eof_with_pending_handbuf_fails_closed", func(t *testing.T) {
		st, peer, h, closes := newTestKTLSState(t)
		_ = peer.Close()
		h.recvRecordFn = func([]byte) (byte, int, error) {
			return 0, 0, io.EOF
		}
		h.handBuf = []byte{0x18, 0x00, 0x00}

		if _, err := st.ReadMultiBuffer(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closes.Load() != 1 {
			t.Fatalf("expected fail-closed on truncated handshake EOF")
		}
	})

	t.Run("ebadmsg_read_fails_closed", func(t *testing.T) {
		st, _, h, closes := newTestKTLSState(t)
		h.recvRecordFn = func([]byte) (byte, int, error) {
			return 0, 0, unix.EBADMSG
		}
		if _, err := st.readWith(make([]byte, 8), func([]byte) (int, error) {
			return 0, unix.EBADMSG
		}); !errors.Is(err, unix.EBADMSG) {
			t.Fatalf("expected EBADMSG, got %v", err)
		}
		if !h.rxBroken.Load() || !h.txBroken.Load() || closes.Load() != 1 {
			t.Fatalf("expected fail-closed on EBADMSG")
		}
	})
}
