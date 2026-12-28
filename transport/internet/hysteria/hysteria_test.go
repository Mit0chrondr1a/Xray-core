package hysteria

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestDatagram(t *testing.T) {
	run := func() (addr net.Addr, recv chan int64, cancel func()) {
		cert, _ := cert.MustGenerate(nil)
		Certificate := [][]byte{cert.Certificate}
		PrivateKey := common.Must2(x509.ParsePKCS8PrivateKey(cert.PrivateKey))

		tlsConf := &tls.Config{
			Certificates: []tls.Certificate{
				{
					Certificate: Certificate,
					PrivateKey:  PrivateKey,
				},
			},
			NextProtos: []string{"h3"},
		}

		quicConf := &quic.Config{
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 8388608 * 5 / 2,
			MaxConnectionReceiveWindow:     8388608 * 5 / 2,
			MaxIdleTimeout:                 30 * time.Second,
			MaxIncomingStreams:             1024,
			DisablePathMTUDiscovery:        runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           MaxDatagramFrameSize,
			AssumePeerMaxDatagramFrameSize: MaxDatagramFrameSize,
			DisablePathManager:             true,
		}

		pktConn := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
		tr := &quic.Transport{Conn: pktConn}
		l := common.Must2(tr.Listen(tlsConf, quicConf))

		recv = make(chan int64)
		ctx, cancel := context.WithCancel(context.Background())

		go func() {
			defer pktConn.Close()
			defer tr.Close()
			defer l.Close()
			defer close(recv)

			var buf [1500]byte
			for {
				conn, err := l.Accept(ctx)
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						t.Error(err)
					}
					break
				}
				err = conn.SendDatagram(buf[:])
				var qErr *quic.DatagramTooLargeError
				if !errors.As(err, &qErr) {
					t.Error(err)
				}
				recv <- qErr.MaxDatagramPayloadSize
				defer conn.CloseWithError(0, "")
			}
		}()

		return l.Addr(), recv, cancel
	}

	addr, recv, cancel := run()

	t.Run("With ChromeParrot", func(t *testing.T) {
		tlsConf := &tls.Config{
			InsecureSkipVerify: true,
		}

		quicConf := &quic.Config{
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 8388608 * 5 / 2,
			MaxConnectionReceiveWindow:     8388608 * 5 / 2,
			MaxIdleTimeout:                 30 * time.Second,
			KeepAlivePeriod:                10 * time.Second,
			DisablePathMTUDiscovery:        runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			ChromeParrot:                   true,
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           MaxDatagramFrameSize,
			OmitMaxDatagramFrameSize:       true,
			DisablePathManager:             true,
		}

		pktConn := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
		tr := &quic.Transport{Conn: pktConn, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
		conn := common.Must2(tr.DialEarly(context.Background(), addr, tlsConf, quicConf))

		defer pktConn.Close()
		defer tr.Close()
		defer conn.CloseWithError(0, "")

		var buf [1500]byte
		err := conn.SendDatagram(buf[:])
		var qErr *quic.DatagramTooLargeError
		if !errors.As(err, &qErr) || qErr.MaxDatagramPayloadSize != 1197 {
			t.Error(err)
		}
		if server := <-recv; server != 1243 {
			t.Error(server)
		}
	})

	t.Run("Without ChromeParrot", func(t *testing.T) {
		tlsConf := &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
		}

		quicConf := &quic.Config{
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 8388608 * 5 / 2,
			MaxConnectionReceiveWindow:     8388608 * 5 / 2,
			MaxIdleTimeout:                 30 * time.Second,
			KeepAlivePeriod:                10 * time.Second,
			DisablePathMTUDiscovery:        runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			ChromeParrot:                   false,
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           MaxDatagramFrameSize,
			OmitMaxDatagramFrameSize:       true,
			DisablePathManager:             true,
		}

		pktConn := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
		tr := &quic.Transport{Conn: pktConn}
		conn := common.Must2(tr.DialEarly(context.Background(), addr, tlsConf, quicConf))

		defer pktConn.Close()
		defer tr.Close()
		defer conn.CloseWithError(0, "")

		var buf [1500]byte
		err := conn.SendDatagram(buf[:])
		var qErr *quic.DatagramTooLargeError
		if !errors.As(err, &qErr) || qErr.MaxDatagramPayloadSize != 1197 {
			t.Error(err)
		}
		if server := <-recv; server != 1197 {
			t.Error(server)
		}
	})

	cancel()
}

func TestHTTPHandlerAuthRace(t *testing.T) {
	h := &httpHandler{
		config:     &Config{Auth: "secret"},
		quicParams: &internet.QuicParams{Congestion: "reno"},
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = h.StreamDispatcher(0, nil, nil)
				}
			}
		}()
	}

	for range 20 {
		req := httptest.NewRequest(http.MethodPost, "http://"+URLHost+URLPath, nil)
		req.Host = URLHost
		req.Header.Set(RequestHeaderAuth, "secret")
		rec := httptest.NewRecorder()
		if !h.AuthHTTP(rec, req) {
			t.Fatal("expected AuthHTTP to succeed")
		}
	}
	close(stop)
	wg.Wait()
	if got := h.authState.Load(); got == nil || got.user != nil {
		t.Fatalf("expected non-nil authState with nil user, got %+v", got)
	}
}

func TestUDPSessionManagerFeedAddConnReentrancy(t *testing.T) {
	var accepted *InterConn
	m := &udpSessionManager{
		m: make(map[uint32]*InterConn),
		addConn: func(conn stat.Connection) {
			accepted = conn.(*InterConn)
			_ = conn.Close()
		},
		udpIdleTimeout: time.Minute,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		m.feed(7, []byte{0, 0, 0, 7, 'a'})
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("feed deadlocked when addConn synchronously closed the connection")
	}

	if accepted == nil {
		t.Fatal("expected addConn to be invoked")
	}
	m.RLock()
	_, exists := m.m[7]
	m.RUnlock()
	if exists {
		t.Fatal("expected session 7 to be removed after synchronous Close")
	}
	if _, err := accepted.Write([]byte{0, 0, 0, 0, 'x'}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close = %v, want io.ErrClosedPipe", err)
	}
}

func TestUDPSessionManagerClosedRaces(t *testing.T) {
	m := &udpSessionManager{
		m:               make(map[uint32]*InterConn),
		udpIdleTimeout:  time.Hour,
		cleanupInterval: 5 * time.Millisecond,
	}
	c := &InterConn{
		id:    1,
		ch:    make(chan []byte, 4),
		time:  time.Now(),
		write: func([]byte) error { return nil },
	}
	c.close = func() {
		m.Lock()
		m.close(c)
		m.Unlock()
	}
	m.m[1] = c

	cleanDone := make(chan struct{})
	go func() {
		defer close(cleanDone)
		m.clean()
	}()

	stopWrite := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pkt := make([]byte, 8)
		for {
			select {
			case <-stopWrite:
				return
			default:
				_, _ = c.Write(pkt)
			}
		}
	}()

	time.Sleep(15 * time.Millisecond)
	_ = c.Close()
	m.Lock()
	m.closed.Store(true)
	m.Unlock()
	close(stopWrite)
	wg.Wait()

	select {
	case <-cleanDone:
	case <-time.After(time.Second):
		t.Fatal("clean() did not exit promptly after m.closed was set")
	}
}

