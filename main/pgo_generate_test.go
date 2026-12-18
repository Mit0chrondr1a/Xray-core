package main

// This file generates a PGO profile for production builds.
// Run: go test -run=^$ -bench=BenchmarkPGOWorkload -benchtime=10s -cpuprofile=main/default.pgo ./main/
//
// The profile exercises the hot paths that dominate proxy runtime:
// - TLS handshake (client + server)
// - Buffered data copy (buf.Copy / readV path)
// - Multi-buffer allocation and release
// - Raw TCP connection splice path setup

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	tls_proto "github.com/xtls/xray-core/common/protocol/tls"
	"github.com/xtls/xray-core/common/session"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	feature_stats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/pipe"
)

func pgoCert(b *testing.B) gotls.Certificate {
	b.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// BenchmarkPGOWorkload_TLSHandshake exercises TLS handshake hot paths.
func BenchmarkPGOWorkload_TLSHandshake(b *testing.B) {
	cert := pgoCert(b)
	serverCfg := &gotls.Config{Certificates: []gotls.Certificate{cert}}
	clientCfg := &gotls.Config{InsecureSkipVerify: true}

	for i := 0; i < b.N; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			srv := gotls.Server(raw, serverCfg)
			srv.Handshake()
			io.Copy(io.Discard, srv)
			srv.Close()
		}()

		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		cli := gotls.Client(raw, clientCfg)
		cli.Handshake()
		cli.Close()
		listener.Close()
		<-done
	}
}

// BenchmarkPGOWorkload_BufferCopy exercises buf.Copy and multi-buffer paths.
func BenchmarkPGOWorkload_BufferCopy(b *testing.B) {
	payload := make([]byte, 64*1024)
	rand.Read(payload)

	for i := 0; i < b.N; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			reader := buf.NewReader(raw)
			buf.Copy(reader, buf.Discard)
			raw.Close()
		}()

		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		raw.Write(payload)
		raw.Close()
		listener.Close()
		<-done
	}
	b.SetBytes(int64(len(payload)))
}

// BenchmarkPGOWorkload_TLSDataTransfer exercises TLS encrypt/decrypt with buf.Copy.
func BenchmarkPGOWorkload_TLSDataTransfer(b *testing.B) {
	cert := pgoCert(b)
	serverCfg := &gotls.Config{Certificates: []gotls.Certificate{cert}}
	clientCfg := &gotls.Config{InsecureSkipVerify: true}

	payload := make([]byte, 256*1024)
	rand.Read(payload)

	for i := 0; i < b.N; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			srv := gotls.Server(raw, serverCfg)
			reader := buf.NewReader(srv)
			buf.Copy(reader, buf.Discard)
			srv.Close()
		}()

		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		cli := gotls.Client(raw, clientCfg)
		cli.Handshake()
		cli.Write(payload)
		cli.Close()
		listener.Close()
		<-done
	}
	b.SetBytes(int64(len(payload)))
}

// BenchmarkPGOWorkload_MultiBuffer exercises multi-buffer alloc/release.
func BenchmarkPGOWorkload_MultiBuffer(b *testing.B) {
	for i := 0; i < b.N; i++ {
		mb := make(buf.MultiBuffer, 0, 16)
		for j := 0; j < 16; j++ {
			buffer := buf.New()
			buffer.Extend(buf.Size)
			mb = append(mb, buffer)
		}
		buf.ReleaseMulti(mb)
	}
}

// BenchmarkPGOWorkload_SplicePath exercises the splice setup path (TCP ReadFrom).
func BenchmarkPGOWorkload_SplicePath(b *testing.B) {
	payload := make([]byte, 128*1024)
	rand.Read(payload)

	for i := 0; i < b.N; i++ {
		// reader side
		rListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		// writer side
		wListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			rConn, err := rListener.Accept()
			if err != nil {
				return
			}
			wConn, err := net.Dial("tcp", wListener.Addr().String())
			if err != nil {
				rConn.Close()
				return
			}
			tc := wConn.(*net.TCPConn)
			tc.ReadFrom(rConn)
			rConn.Close()
			wConn.Close()
		}()

		go func() {
			wPeer, err := wListener.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, wPeer)
			wPeer.Close()
		}()

		rConn, err := net.Dial("tcp", rListener.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		rConn.Write(payload)
		rConn.Close()
		rListener.Close()
		wListener.Close()
		<-done
	}
	b.SetBytes(int64(len(payload)))
}

// BenchmarkPGOWorkload_ContextAlloc exercises context creation which is hot in the proxy path.
func BenchmarkPGOWorkload_ContextAlloc(b *testing.B) {
	bg := context.Background()
	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithCancel(bg)
		ctx, cancel2 := context.WithTimeout(ctx, time.Minute)
		_ = ctx
		cancel2()
		cancel()
	}
}

func BenchmarkPGOWorkload_RouterMatch(b *testing.B) {
	rules, err := geodata.ParseDomainRules([]string{
		"domain:example.com",
		"domain:google.com",
		"full:api.github.com",
	}, geodata.Domain_Domain)
	if err != nil {
		b.Fatal(err)
	}
	cond := router.NewConditionChan()
	dm, err := router.NewDomainMatcher(rules)
	if err != nil {
		b.Fatal(err)
	}
	cond.Add(dm)
	cond.Add(router.NewNetworkMatcher([]xnet.Network{xnet.Network_TCP}))

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: xnet.TCPDestination(xnet.DomainAddress("sub.example.com"), 443),
	}})
	rCtx := routing_session.AsRoutingContext(ctx)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !cond.Apply(rCtx) {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkPGOWorkload_StatsCounter(b *testing.B) {
	raw, err := common.CreateObject(context.Background(), &stats.Config{})
	if err != nil {
		b.Fatal(err)
	}
	m := raw.(feature_stats.Manager)
	defer m.Close()
	c, err := m.RegisterCounter("pgo.bench.traffic")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Add(1024)
	}
}

func BenchmarkPGOWorkload_SniffHTTPAndTLS(b *testing.B) {
	httpReq := []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pgo\r\n\r\n")
	tlsHello := []byte{
		0x16, 0x03, 0x01, 0x00, 0xc8, 0x01, 0x00, 0x00,
		0xc4, 0x03, 0x03, 0x1a, 0xac, 0xb2, 0xa8, 0xfe,
		0xb4, 0x96, 0x04, 0x5b, 0xca, 0xf7, 0xc1, 0xf4,
		0x2e, 0x53, 0x24, 0x6e, 0x34, 0x0c, 0x58, 0x36,
		0x71, 0x97, 0x59, 0xe9, 0x41, 0x66, 0xe2, 0x43,
		0xa0, 0x13, 0xb6, 0x00, 0x00, 0x20, 0x1a, 0x1a,
		0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
		0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13,
		0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d,
		0x00, 0x2f, 0x00, 0x35, 0x00, 0x0a, 0x01, 0x00,
		0x00, 0x7b, 0xba, 0xba, 0x00, 0x00, 0xff, 0x01,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x16, 0x00,
		0x14, 0x00, 0x00, 0x11, 0x63, 0x2e, 0x73, 0x2d,
		0x6d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66,
		0x74, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x17, 0x00,
		0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0d, 0x00,
		0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04,
		0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08,
		0x06, 0x06, 0x01, 0x02, 0x01, 0x00, 0x05, 0x00,
		0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12,
		0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c,
		0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70,
		0x2f, 0x31, 0x2e, 0x31, 0x00, 0x0b, 0x00, 0x02,
		0x01, 0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
		0xaa, 0xaa, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
		0xaa, 0xaa, 0x00, 0x01, 0x00,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := http_proto.SniffHTTP(httpReq, context.Background()); err != nil {
			b.Fatal(err)
		}
		if _, err := tls_proto.SniffTLS(tlsHello); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPGOWorkload_PipeCopy(b *testing.B) {
	payload := make([]byte, buf.Size)
	r, w := pipe.New(pipe.WithSizeLimit(64 * 1024))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			mb, err := r.ReadMultiBuffer()
			if err != nil {
				return
			}
			buf.ReleaseMulti(mb)
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mb := buf.FromBytes(payload)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{mb}); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = w.Close()
	<-done
}
