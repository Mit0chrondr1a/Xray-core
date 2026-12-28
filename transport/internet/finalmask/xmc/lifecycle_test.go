package xmc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testRSAPair(t *testing.T) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privDER := x509.MarshalPKCS1PrivateKey(key)
	return key, privDER, pubDER
}

func testProfile() loginProfile {
	return loginProfile{
		Username: "Tester",
		UUID:     UUID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	}
}

func TestClientConnHandshakeFailureIsStickyAndDoesNotMutateStreams(t *testing.T) {
	_, _, pubDER := testRSAPair(t)
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	cc, err := newClientConn(cRaw, latestProtocolVersion, []loginProfile{testProfile()}, "pw", pubDER, "example.com", nil, nil, DefaultDataChannel, DefaultPaddingChannel)
	if err != nil {
		t.Fatal(err)
	}
	origReader, origWriter := cc.reader, cc.writer

	// Fake server reads Intention + Login Start, sends Login Disconnect.
	go func() {
		_, _ = readPacket(sRaw)
		_, _ = readPacket(sRaw)
		reason := String(`{"text":"nope"}`)
		_ = writePacket(sRaw, latestProtocolVersion.login.clientboundLoginDisconnect, &reason)
	}()

	var buf [16]byte
	_, err1 := cc.Read(buf[:])
	if err1 == nil {
		t.Fatal("expected initial handshake failure")
	}
	_, err2 := cc.Write([]byte("after"))
	if err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("second call err = %v, want sticky %v", err2, err1)
	}
	if cc.state != clientStateFailed {
		t.Fatalf("state = %v, want clientStateFailed", cc.state)
	}
	if cc.reader != origReader || cc.writer != origWriter {
		t.Fatal("failed handshake mutated clientConn reader/writer in place")
	}
}

func TestClientConnRejectsCompressionBeforeEncryptionAndDuplicate(t *testing.T) {
	key, _, pubDER := testRSAPair(t)

	t.Run("compression before encryption", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		cc, err := newClientConn(cRaw, latestProtocolVersion, []loginProfile{testProfile()}, "pw", pubDER, "example.com", nil, nil, DefaultDataChannel, DefaultPaddingChannel)
		if err != nil {
			t.Fatal(err)
		}

		go func() {
			_, _ = readPacket(sRaw)
			_, _ = readPacket(sRaw)
			threshold := Varint(256)
			_ = writePacket(sRaw, latestProtocolVersion.login.clientboundLoginCompression, &threshold)
		}()

		var buf [16]byte
		_, err = cc.Read(buf[:])
		if err == nil || !strings.Contains(err.Error(), "compression before encryption") {
			t.Fatalf("expected compression-before-encryption error, got %v", err)
		}
	})

	t.Run("duplicate compression", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		cc, err := newClientConn(cRaw, latestProtocolVersion, []loginProfile{testProfile()}, "pw", pubDER, "example.com", nil, nil, DefaultDataChannel, DefaultPaddingChannel)
		if err != nil {
			t.Fatal(err)
		}

		go func() {
			_, _ = readPacket(sRaw) // Intention
			_, _ = readPacket(sRaw) // Login Start
			sid := String("")
			pk := Bytes(pubDER)
			tok := Bytes([]byte{1, 2, 3, 4})
			auth := Boolean(true)
			_ = writePacket(sRaw, latestProtocolVersion.login.clientboundHello, &sid, &pk, &tok, &auth)
			pkt, err := readPacket(sRaw) // Key
			if err != nil {
				return
			}
			var encSecret, encTok Bytes
			if err := pkt.readFields(&encSecret, &encTok); err != nil {
				return
			}
			secret, err := rsa.DecryptPKCS1v15(rand.Reader, key, encSecret)
			if err != nil {
				return
			}
			cw, err := newCryptoWriter(sRaw, secret)
			if err != nil {
				return
			}
			threshold := Varint(256)
			_ = writePacket(cw, latestProtocolVersion.login.clientboundLoginCompression, &threshold)
			compW := newCompressionWriter(cw)
			_ = writePacket(compW, latestProtocolVersion.login.clientboundLoginCompression, &threshold)
		}()

		var buf [16]byte
		_, err = cc.Read(buf[:])
		if err == nil || !strings.Contains(err.Error(), "duplicate login compression") {
			t.Fatalf("expected duplicate-compression error, got %v", err)
		}
	})
}

func TestServerConnHandshakeFailureIsSticky(t *testing.T) {
	_, privDER, pubDER := testRSAPair(t)
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	sc, err := wrapConnServer(sRaw, []loginProfile{testProfile()}, "pw", privDER, pubDER, nil, nil, DefaultDataChannel, DefaultPaddingChannel)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		protoNum := Varint(latestProtocolVersion.number)
		addr := String("example.com")
		port := UnsignedShort(25565)
		next := Varint(9) // invalid next state
		_ = writePacket(cRaw, handshakeServerboundIntention, &protoNum, &addr, &port, &next)
	}()

	var buf [16]byte
	_, err1 := sc.Read(buf[:])
	if err1 == nil {
		t.Fatal("expected bad next state error")
	}
	_, err2 := sc.Write([]byte("after"))
	if err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("second call err = %v, want sticky %v", err2, err1)
	}
	if sc.state != serverStateFailed {
		t.Fatalf("state = %v, want serverStateFailed", sc.state)
	}
}

func TestClientAndServerCloseCancelsYggdrasilWait(t *testing.T) {
	t.Run("client Close unblocks loginSem wait", func(t *testing.T) {
		cfg, err := newYggdrasilConfig("http://127.0.0.1:1", "u", "p", "")
		if err != nil {
			t.Fatal(err)
		}
		auth := newYggdrasilAuth(cfg)
		release, err := auth.acquireLogin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer release()

		cRaw, sRaw := net.Pipe()
		defer sRaw.Close()
		cc, err := newClientConn(cRaw, latestProtocolVersion, nil, "", nil, "example.com", nil, auth, DefaultDataChannel, DefaultPaddingChannel)
		if err != nil {
			t.Fatal(err)
		}

		// Drain the Intention packet so handshake proceeds to acquireLogin.
		go func() { _, _ = readPacket(sRaw) }()

		readErr := make(chan error, 1)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf [16]byte
			_, err := cc.Read(buf[:])
			readErr <- err
		}()

		time.Sleep(20 * time.Millisecond)
		_ = cc.Close()

		select {
		case err := <-readErr:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("client Read err = %v, want net.ErrClosed", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("client Close failed to unblock Yggdrasil login wait")
		}
		wg.Wait()
	})

	t.Run("server Close cancels verifyYggdrasilLogin", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		verifier, err := newYggdrasilVerifier(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, privDER, pubDER := testRSAPair(t)
		_, sRaw := net.Pipe()
		sc, err := wrapConnServer(sRaw, nil, "", privDER, pubDER, nil, verifier, DefaultDataChannel, DefaultPaddingChannel)
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		go func() {
			_, err := sc.verifyYggdrasilLogin("Tester", testProfile().UUID, "abc")
			done <- err
		}()

		time.Sleep(30 * time.Millisecond)
		_ = sc.Close()

		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("verifyYggdrasilLogin err = %v, want net.ErrClosed", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("server Close failed to cancel verifyYggdrasilLogin promptly")
		}
	})
}
