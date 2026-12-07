package inbound

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	gonet "net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/pires/go-proxyproto"
	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestShouldPromoteNonVisionKTLS(t *testing.T) {
	cases := []struct {
		name string
		cmd  protocol.RequestCommand
		want bool
	}{
		{name: "tcp", cmd: protocol.RequestCommandTCP, want: true},
		{name: "udp", cmd: protocol.RequestCommandUDP, want: false},
		{name: "mux", cmd: protocol.RequestCommandMux, want: false},
		{name: "rvs", cmd: protocol.RequestCommandRvs, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldPromoteNonVisionKTLS(tc.cmd); got != tc.want {
				t.Fatalf("shouldPromoteNonVisionKTLS(%v) = %v, want %v", tc.cmd, got, tc.want)
			}
		})
	}
}

func TestPromoteHelpers_NilAndClosedSafety(t *testing.T) {
	var nilReality *reality.Conn
	var nilTLS *tls.Conn

	if err := promoteFallbackKTLS(context.Background(), nil); err != nil {
		t.Fatalf("promoteFallbackKTLS(nil) = %v", err)
	}
	if err := promoteFallbackKTLS(context.Background(), nilReality); err != nil {
		t.Fatalf("promoteFallbackKTLS(nilReality) = %v", err)
	}
	if err := promoteFallbackKTLS(context.Background(), nilTLS); err != nil {
		t.Fatalf("promoteFallbackKTLS(nilTLS) = %v", err)
	}

	for _, cmd := range []protocol.RequestCommand{
		protocol.RequestCommandTCP,
		protocol.RequestCommandUDP,
		protocol.RequestCommandMux,
		protocol.RequestCommandRvs,
	} {
		if err := promoteNonVisionKTLS(context.Background(), nilReality, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(nilReality, %v) = %v", cmd, err)
		}
		if err := promoteNonVisionKTLS(context.Background(), nilTLS, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(nilTLS, %v) = %v", cmd, err)
		}
	}

	// Closed *reality.Conn must propagate ErrClosed on TCP & fallback, while
	// excluded commands (UDP/Mux/Rvs) only call DisableRecordCap() and return nil.
	closedRC := &reality.Conn{}
	_ = closedRC.Close()
	if err := promoteFallbackKTLS(context.Background(), closedRC); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("promoteFallbackKTLS(closedRC) = %v, want ErrClosed", err)
	}
	if err := promoteNonVisionKTLS(context.Background(), closedRC, protocol.RequestCommandTCP); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("promoteNonVisionKTLS(closedRC, TCP) = %v, want ErrClosed", err)
	}
	for _, cmd := range []protocol.RequestCommand{
		protocol.RequestCommandUDP,
		protocol.RequestCommandMux,
		protocol.RequestCommandRvs,
	} {
		if err := promoteNonVisionKTLS(context.Background(), closedRC, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(closedRC, %v) = %v, want nil (excluded)", cmd, err)
		}
	}

	// Excluded commands on *tls.Conn (UDP/Mux/Rvs) must not attempt HandshakeAndEnableKTLS.
	uninitTLS := &tls.Conn{}
	for _, cmd := range []protocol.RequestCommand{
		protocol.RequestCommandUDP,
		protocol.RequestCommandMux,
		protocol.RequestCommandRvs,
	} {
		if err := promoteNonVisionKTLS(context.Background(), uninitTLS, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(uninitTLS, %v) = %v, want nil (excluded)", cmd, err)
		}
	}
}

type testPolicyDispatcher struct {
	onDispatchLink func(ctx context.Context, dest net.Destination, link *transport.Link) error
}

func (d *testPolicyDispatcher) Type() interface{} { return routing.DispatcherType() }
func (d *testPolicyDispatcher) Start() error      { return nil }
func (d *testPolicyDispatcher) Close() error      { return nil }
func (d *testPolicyDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	return nil, errors.New("unexpected Dispatch")
}

func (d *testPolicyDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	if d.onDispatchLink != nil {
		return d.onDispatchLink(ctx, dest, link)
	}
	return nil
}

type testReverseOutboundManager struct {
	onGetHandler func(tag string) outbound.Handler
}

func (m *testReverseOutboundManager) Type() interface{} { return outbound.ManagerType() }
func (m *testReverseOutboundManager) Start() error      { return nil }
func (m *testReverseOutboundManager) Close() error      { return nil }
func (m *testReverseOutboundManager) GetHandler(tag string) outbound.Handler {
	if m.onGetHandler != nil {
		return m.onGetHandler(tag)
	}
	return nil
}
func (m *testReverseOutboundManager) GetDefaultHandler() outbound.Handler { return nil }
func (m *testReverseOutboundManager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	return nil
}

func (m *testReverseOutboundManager) RemoveHandler(ctx context.Context, tag string) error { return nil }

func (m *testReverseOutboundManager) ListHandlers(ctx context.Context) []outbound.Handler { return nil }

func isRealityRecordCapActive(t *testing.T, rc *reality.Conn) bool {
	t.Helper()
	f, ok := reflect.TypeOf(rc).Elem().FieldByName("recordCap")
	if !ok {
		t.Fatal("reality.Conn missing recordCap field")
	}
	capPtr := *(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(rc), f.Offset))
	if capPtr == nil {
		return false
	}
	stateField, ok := f.Type.Elem().FieldByName("state")
	if !ok || stateField.Type != reflect.TypeOf(atomic.Int32{}) {
		t.Fatalf("unexpected recordCapConn.state layout: ok=%v type=%v", ok, stateField.Type)
	}
	st := (*atomic.Int32)(unsafe.Add(capPtr, stateField.Offset)).Load()
	// capStateActive == 1 in transport/internet/reality/record_cap.go
	return st == 1
}

func mustTCPPairLocal(t *testing.T) (*gonet.TCPConn, *gonet.TCPConn) {
	t.Helper()
	ln, err := gonet.ListenTCP("tcp4", &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *gonet.TCPConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.AcceptTCP()
		if aerr != nil {
			errCh <- aerr
			return
		}
		srvCh <- c
	}()

	cli, err := gonet.DialTCP("tcp4", nil, ln.Addr().(*gonet.TCPAddr))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	select {
	case srv := <-srvCh:
		return cli, srv
	case aerr := <-errCh:
		_ = cli.Close()
		t.Fatalf("AcceptTCP: %v", aerr)
		return nil, nil
	}
}

func startDummyRealityDest(t *testing.T) (string, func()) {
	t.Helper()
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
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert := gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: certPriv}

	destLn, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen dummy dest: %v", err)
	}
	destAddr := destLn.Addr().String()
	for _, alpnKey := range []string{"0", "1", "2"} {
		k := destAddr + " example.com " + alpnKey
		goreality.GlobalPostHandshakeRecordsLens.Store(k, []int{})
	}
	go func() {
		for {
			c, aerr := destLn.Accept()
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
	return destAddr, func() {
		_ = destLn.Close()
		for _, alpnKey := range []string{"0", "1", "2"} {
			goreality.GlobalPostHandshakeRecordsLens.Delete(destAddr + " example.com " + alpnKey)
		}
	}
}

func requireKTLSRequested() bool {
	v := strings.TrimSpace(os.Getenv("XRAY_REQUIRE_KTLS"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

func assertRealityKTLS(t *testing.T, label string, active bool) {
	t.Helper()
	supported := tls.KTLSSupported()
	if requireKTLSRequested() && !supported {
		t.Fatalf("XRAY_REQUIRE_KTLS is set, but kernel kTLS is not supported on this host (%s)", label)
	}
	if supported && !active {
		t.Fatalf("expected KTLSActive() == true on kTLS-capable kernel for %s", label)
	}
}

func handshakeRealityPairWithProxy(t *testing.T, destAddr string, proxyVer byte, srcAddr, dstAddr *gonet.TCPAddr) (gonet.Conn, *reality.Conn, func()) {
	t.Helper()
	priv, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	pub, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortID := make([]byte, 8)
	_, _ = hex.Decode(shortID, []byte("0123456789abcdef"))

	cli, srv := mustTCPPairLocal(t)
	deadline := time.Now().Add(5 * time.Second)
	_ = cli.SetDeadline(deadline)
	_ = srv.SetDeadline(deadline)

	var srvIn gonet.Conn = srv
	if proxyVer != 0 {
		var hdrBuf bytes.Buffer
		if _, err := proxyproto.HeaderProxyFromAddrs(proxyVer, srcAddr, dstAddr).WriteTo(&hdrBuf); err != nil {
			_ = cli.Close()
			_ = srv.Close()
			t.Fatalf("format PROXY v%d header: %v", proxyVer, err)
		}
		if _, err := cli.Write(hdrBuf.Bytes()); err != nil {
			_ = cli.Close()
			_ = srv.Close()
			t.Fatalf("cli.Write PROXY v%d header: %v", proxyVer, err)
		}
		srvIn = proxyproto.NewConn(srv)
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

	type srvRes struct {
		c   gonet.Conn
		err error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		c, err := reality.Server(srvIn, srvCfg)
		srvCh <- srvRes{c: c, err: err}
	}()

	uConn, err := reality.UClient(cli, cliCfg, t.Context(), net.TCPDestination(net.LocalHostIP, 443))
	if err != nil {
		_ = cli.Close()
		_ = srv.Close()
		t.Fatalf("UClient failed: %v", err)
	}
	sr := <-srvCh
	if sr.err != nil {
		_ = uConn.Close()
		_ = srv.Close()
		t.Fatalf("reality.Server failed: %v", sr.err)
	}
	rc := sr.c.(*reality.Conn)
	if runtime.GOOS == "linux" && !isRealityRecordCapActive(t, rc) {
		_ = uConn.Close()
		_ = rc.Close()
		t.Fatal("expected recordCapConn active immediately after reality.Server handshake")
	}
	return uConn, rc, func() {
		_ = uConn.Close()
		_ = rc.Close()
	}
}

func handshakeRealityPair(t *testing.T, destAddr string) (gonet.Conn, *reality.Conn, func()) {
	t.Helper()
	return handshakeRealityPairWithProxy(t, destAddr, 0, nil, nil)
}

func newTestUser(t *testing.T, email, idStr, flow, rvsTag string) *protocol.MemoryUser {
	t.Helper()
	parsed, err := uuid.ParseString(idStr)
	if err != nil {
		t.Fatalf("uuid.ParseString: %v", err)
	}
	acc := &vless.MemoryAccount{
		ID:   protocol.NewID(parsed),
		Flow: flow,
	}
	if rvsTag != "" {
		acc.Reverse = &vless.Reverse{Tag: rvsTag}
	}
	return &protocol.MemoryUser{
		Email:   email,
		Account: acc,
	}
}

func TestHandlerProcess_RealityKTLSPolicyGating_E2E(t *testing.T) {
	t.Cleanup(reality.OverrideKTLSSupportedForTest(func() bool { return true }))

	destAddr, stopDest := startDummyRealityDest(t)
	defer stopDest()

	plainUser := newTestUser(t, "plain@example.com", "11111111-1111-1111-1111-111111111111", "", "")
	visionUser := newTestUser(t, "vision@example.com", "22222222-2222-2222-2222-222222222222", vless.XRV, "")
	rvsUser := newTestUser(t, "rvs@example.com", "33333333-3333-3333-3333-333333333333", "", "rvs-out")

	newValidator := func(st *testing.T) vless.Validator {
		st.Helper()
		v := new(vless.MemoryValidator)
		for _, u := range []*protocol.MemoryUser{plainUser, visionUser, rvsUser} {
			if err := v.Add(u); err != nil {
				st.Fatalf("validator.Add: %v", err)
			}
		}
		return v
	}

	t.Run("fallback_promotes_and_preserves_half_close_uplink", func(t *testing.T) {
		fbLn, err := gonet.ListenTCP("tcp4", &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenTCP fallback: %v", err)
		}
		defer fbLn.Close()

		reqPrefix := []byte("GET /fallback HTTP/1.1\r\nHost: example.com\r\n\r\n")
		respBody := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
		trailingUplink := []byte("POST-HALF-CLOSE-UPLINK-DATA")

		backendErrCh := make(chan error, 1)
		go func() {
			c, aerr := fbLn.AcceptTCP()
			if aerr != nil {
				backendErrCh <- aerr
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))

			gotReq := make([]byte, len(reqPrefix))
			if _, rerr := io.ReadFull(c, gotReq); rerr != nil {
				backendErrCh <- rerr
				return
			}
			if !bytes.Equal(gotReq, reqPrefix) {
				backendErrCh <- errors.New("fallback request mismatch")
				return
			}
			// Send response and half-close backend TX while client uplink stays open.
			if _, werr := c.Write(respBody); werr != nil {
				backendErrCh <- werr
				return
			}
			if cerr := c.CloseWrite(); cerr != nil {
				backendErrCh <- cerr
				return
			}
			gotTrail, rerr := io.ReadAll(c)
			if rerr != nil {
				backendErrCh <- rerr
				return
			}
			if !bytes.Equal(gotTrail, trailingUplink) {
				backendErrCh <- errors.New("trailing uplink after backend CloseWrite mismatch: " + string(gotTrail))
				return
			}
			backendErrCh <- nil
		}()

		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		h := &Handler{
			policyManager: policy.DefaultManager{},
			validator:     newValidator(t),
			ctx:           context.Background(),
			fallbacks: map[string]map[string]map[string]*Fallback{
				"": {"": {"": {Type: "tcp", Dest: fbLn.Addr().String()}}},
			},
		}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: wrapped})

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, &testPolicyDispatcher{})
		}()

		if _, err := uConn.Write(reqPrefix); err != nil {
			t.Fatalf("client write fallback req: %v", err)
		}
		gotResp, err := io.ReadAll(uConn)
		if err != nil {
			t.Fatalf("client ReadAll fallback resp: %v", err)
		}
		if !bytes.Equal(gotResp, respBody) {
			t.Fatalf("fallback response = %q, want %q", gotResp, respBody)
		}
		if isRealityRecordCapActive(t, rc) {
			t.Fatal("expected recordCapConn disarmed after fallback promotion")
		}
		assertRealityKTLS(t, "fallback", rc.KTLSActive())
		// Client still sends uplink bytes after receiving server close_notify.
		if _, err := uConn.Write(trailingUplink); err != nil {
			t.Fatalf("client write trailing uplink after server CloseWrite: %v", err)
		}
		if cw, ok := uConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = uConn.Close()

		if err := <-backendErrCh; err != nil {
			t.Fatalf("fallback backend error: %v", err)
		}
		if err := <-procErrCh; err != nil {
			t.Fatalf("Handler.Process fallback error: %v", err)
		}
	})

	t.Run("non_vision_tcp_promotes_and_echoes", func(t *testing.T) {
		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		inMeta := &session.Inbound{Conn: wrapped}
		ctx := session.ContextWithInbound(context.Background(), inMeta)

		var seenCanSplice int
		var seenCapped bool
		var seenKTLS bool
		disp := &testPolicyDispatcher{
			onDispatchLink: func(dctx context.Context, dest net.Destination, link *transport.Link) error {
				seenCanSplice = session.InboundFromContext(dctx).CanSpliceCopy
				seenCapped = isRealityRecordCapActive(t, rc)
				seenKTLS = rc.KTLSActive()
				mb, rerr := link.Reader.ReadMultiBuffer()
				if rerr != nil {
					return rerr
				}
				return link.Writer.WriteMultiBuffer(mb)
			},
		}
		h := &Handler{
			policyManager: policy.DefaultManager{},
			validator:     newValidator(t),
			ctx:           context.Background(),
		}

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, disp)
		}()

		req := &protocol.RequestHeader{
			Version: encoding.Version,
			User:    plainUser,
			Command: protocol.RequestCommandTCP,
			Address: net.DomainAddress("example.com"),
			Port:    443,
		}
		var wire bytes.Buffer
		if err := encoding.EncodeRequestHeader(&wire, req, &encoding.Addons{}); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		payload := []byte("non-vision-tcp-echo")
		wire.Write(payload)
		if _, err := uConn.Write(wire.Bytes()); err != nil {
			t.Fatalf("client write: %v", err)
		}

		if _, err := encoding.DecodeResponseHeader(uConn, req); err != nil {
			t.Fatalf("DecodeResponseHeader: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(uConn, got); err != nil {
			t.Fatalf("ReadFull echo: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
		_ = uConn.Close()
		if err := <-procErrCh; err != nil {
			t.Fatalf("Handler.Process error: %v", err)
		}
		if seenCanSplice != 3 {
			t.Fatalf("CanSpliceCopy = %d, want 3", seenCanSplice)
		}
		if seenCapped {
			t.Fatal("recordCapConn remained active during non-Vision TCP data phase")
		}
		assertRealityKTLS(t, "non-Vision TCP", seenKTLS)
	})

	t.Run("non_vision_tcp_with_vless_encryption", func(t *testing.T) {
		sKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		srvEnc := &encryption.ServerInstance{}
		if err := srvEnc.Init([][]byte{sKey.Bytes()}, 0, 0, 0, ""); err != nil {
			t.Fatalf("srvEnc.Init: %v", err)
		}
		defer srvEnc.Close()
		cliEnc := &encryption.ClientInstance{}
		if err := cliEnc.Init([][]byte{sKey.PublicKey().Bytes()}, 0, 0, ""); err != nil {
			t.Fatalf("cliEnc.Init: %v", err)
		}

		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: wrapped})

		var seenCapped bool
		var seenKTLS bool
		disp := &testPolicyDispatcher{
			onDispatchLink: func(dctx context.Context, dest net.Destination, link *transport.Link) error {
				seenCapped = isRealityRecordCapActive(t, rc)
				seenKTLS = rc.KTLSActive()
				mb, rerr := link.Reader.ReadMultiBuffer()
				if rerr != nil {
					return rerr
				}
				return link.Writer.WriteMultiBuffer(mb)
			},
		}
		h := &Handler{
			policyManager: policy.DefaultManager{},
			validator:     newValidator(t),
			decryption:    srvEnc,
			ctx:           context.Background(),
		}

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, disp)
		}()

		encConn, err := cliEnc.Handshake(uConn)
		if err != nil {
			t.Fatalf("cliEnc.Handshake: %v", err)
		}
		req := &protocol.RequestHeader{
			Version: encoding.Version,
			User:    plainUser,
			Command: protocol.RequestCommandTCP,
			Address: net.DomainAddress("example.com"),
			Port:    443,
		}
		var wire bytes.Buffer
		if err := encoding.EncodeRequestHeader(&wire, req, &encoding.Addons{}); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		payload := []byte("encrypted-non-vision-tcp")
		wire.Write(payload)
		if _, err := encConn.Write(wire.Bytes()); err != nil {
			t.Fatalf("encConn.Write: %v", err)
		}
		if _, err := encoding.DecodeResponseHeader(encConn, req); err != nil {
			t.Fatalf("DecodeResponseHeader: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(encConn, got); err != nil {
			t.Fatalf("ReadFull echo: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
		_ = uConn.Close()
		if err := <-procErrCh; err != nil {
			t.Fatalf("Handler.Process error: %v", err)
		}
		if seenCapped {
			t.Fatal("recordCapConn remained active with VLESS encryption")
		}
		assertRealityKTLS(t, "non-Vision TCP with VLESS encryption", seenKTLS)
	})

	t.Run("vision_tcp_strictly_excludes_ktls_and_disarms_record_cap", func(t *testing.T) {
		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: wrapped})

		var seenCanSplice int
		var seenCapped bool
		var seenKTLS bool
		disp := &testPolicyDispatcher{
			onDispatchLink: func(dctx context.Context, dest net.Destination, link *transport.Link) error {
				seenCanSplice = session.InboundFromContext(dctx).CanSpliceCopy
				seenCapped = isRealityRecordCapActive(t, rc)
				seenKTLS = rc.KTLSActive()
				return nil
			},
		}
		h := &Handler{
			policyManager: policy.DefaultManager{},
			validator:     newValidator(t),
			ctx:           context.Background(),
		}

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, disp)
		}()

		req := &protocol.RequestHeader{
			Version: encoding.Version,
			User:    visionUser,
			Command: protocol.RequestCommandTCP,
			Address: net.DomainAddress("example.com"),
			Port:    443,
		}
		var wire bytes.Buffer
		if err := encoding.EncodeRequestHeader(&wire, req, &encoding.Addons{Flow: vless.XRV}); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		if _, err := uConn.Write(wire.Bytes()); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := <-procErrCh; err != nil {
			t.Fatalf("Handler.Process Vision error: %v", err)
		}
		if seenCanSplice != 2 {
			t.Fatalf("Vision CanSpliceCopy = %d, want 2", seenCanSplice)
		}
		if seenCapped {
			t.Fatal("Vision path left recordCapConn active")
		}
		if seenKTLS {
			t.Fatal("Vision path must strictly exclude kTLS")
		}
	})

	t.Run("udp_strictly_excludes_ktls_and_disarms_record_cap", func(t *testing.T) {
		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: wrapped})

		var seenCanSplice int
		var seenCapped bool
		var seenKTLS bool
		disp := &testPolicyDispatcher{
			onDispatchLink: func(dctx context.Context, dest net.Destination, link *transport.Link) error {
				seenCanSplice = session.InboundFromContext(dctx).CanSpliceCopy
				seenCapped = isRealityRecordCapActive(t, rc)
				seenKTLS = rc.KTLSActive()
				return nil
			},
		}
		h := &Handler{
			policyManager: policy.DefaultManager{},
			validator:     newValidator(t),
			ctx:           context.Background(),
		}

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, disp)
		}()

		req := &protocol.RequestHeader{
			Version: encoding.Version,
			User:    plainUser,
			Command: protocol.RequestCommandUDP,
			Address: net.IPAddress([]byte{1, 1, 1, 1}),
			Port:    53,
		}
		var wire bytes.Buffer
		if err := encoding.EncodeRequestHeader(&wire, req, &encoding.Addons{}); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		if _, err := uConn.Write(wire.Bytes()); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := <-procErrCh; err != nil {
			t.Fatalf("Handler.Process UDP error: %v", err)
		}
		if seenCanSplice != 3 || seenCapped || seenKTLS {
			t.Fatalf("UDP gating mismatch: canSplice=%d capped=%v ktls=%v", seenCanSplice, seenCapped, seenKTLS)
		}
	})

	t.Run("mux_strictly_excludes_ktls_and_disarms_record_cap", func(t *testing.T) {
		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		inMeta := &session.Inbound{Conn: wrapped}
		ctx := session.ContextWithInbound(context.Background(), inMeta)

		dispatched := make(chan struct{})
		var seenCanSplice int
		var seenCapped bool
		var seenKTLS bool
		disp := &testPolicyDispatcher{
			onDispatchLink: func(_ context.Context, _ net.Destination, link *transport.Link) error {
				seenCanSplice = inMeta.CanSpliceCopy
				seenCapped = isRealityRecordCapActive(t, rc)
				seenKTLS = rc.KTLSActive()
				close(dispatched)
				_ = link.Writer.WriteMultiBuffer(nil)
				return nil
			},
		}

		h := &Handler{
			policyManager: policy.DefaultManager{},
			validator:     newValidator(t),
			ctx:           context.Background(),
		}

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, disp)
		}()

		req := &protocol.RequestHeader{
			Version: encoding.Version,
			User:    plainUser,
			Command: protocol.RequestCommandMux,
		}
		var wire bytes.Buffer
		if err := encoding.EncodeRequestHeader(&wire, req, &encoding.Addons{}); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		frameBuf := buf.New()
		if err := (multiplex.FrameMetadata{
			Target:        net.UDPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 53),
			SessionID:     1,
			SessionStatus: multiplex.SessionStatusNew,
		}).WriteTo(frameBuf); err != nil {
			frameBuf.Release()
			t.Fatalf("FrameMetadata.WriteTo: %v", err)
		}
		wire.Write(frameBuf.Bytes())
		frameBuf.Release()

		if _, err := uConn.Write(wire.Bytes()); err != nil {
			t.Fatalf("client write: %v", err)
		}
		select {
		case <-dispatched:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for active Mux session dispatch")
		}
		if seenCanSplice != 3 || seenCapped || seenKTLS {
			t.Fatalf("active Mux gating mismatch: canSplice=%d capped=%v ktls=%v", seenCanSplice, seenCapped, seenKTLS)
		}
		// Close client write side so multiplex.NewServerWorker exits cleanly after active check.
		_ = uConn.Close()
		if err := <-procErrCh; err != nil {
			t.Fatalf("Handler.Process Mux error: %v", err)
		}
	})

	t.Run("reverse_strictly_excludes_ktls_and_disarms_record_cap", func(t *testing.T) {
		uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
		defer cleanup()

		wrapped := &stat.CounterConnection{Connection: rc}
		inMeta := &session.Inbound{Conn: wrapped}
		ctx := session.ContextWithInbound(context.Background(), inMeta)

		var seenCanSplice int
		var seenCapped bool
		var seenKTLS bool
		rvsMgr := &testReverseOutboundManager{
			onGetHandler: func(tag string) outbound.Handler {
				// Invoked right after promoteNonVisionKTLS on the live Rvs path.
				seenCanSplice = inMeta.CanSpliceCopy
				seenCapped = isRealityRecordCapActive(t, rc)
				seenKTLS = rc.KTLSActive()
				return nil
			},
		}
		rvsCtx, cancel := context.WithCancel(context.Background())
		cancel() // cause GetReverse wait loop to exit immediately after GetHandler check

		h := &Handler{
			policyManager:          policy.DefaultManager{},
			validator:              newValidator(t),
			outboundHandlerManager: rvsMgr,
			ctx:                    rvsCtx,
		}

		procErrCh := make(chan error, 1)
		go func() {
			procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, &testPolicyDispatcher{})
		}()

		req := &protocol.RequestHeader{
			Version: encoding.Version,
			User:    rvsUser,
			Command: protocol.RequestCommandRvs,
		}
		var wire bytes.Buffer
		if err := encoding.EncodeRequestHeader(&wire, req, &encoding.Addons{}); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		if _, err := uConn.Write(wire.Bytes()); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := <-procErrCh; err == nil {
			t.Fatal("expected cancelled reverse context error after gating check")
		}
		if seenCanSplice != 3 || seenCapped || seenKTLS {
			t.Fatalf("Reverse gating mismatch: canSplice=%d capped=%v ktls=%v", seenCanSplice, seenCapped, seenKTLS)
		}
	})

	t.Run("fallback_client_uplink_half_close_propagates_eof", func(t *testing.T) {
		networks := []string{"tcp"}
		if runtime.GOOS == "linux" {
			networks = append(networks, "unix")
		}
		for _, fbNet := range networks {
			t.Run(fbNet, func(t *testing.T) {
				var fbLn gonet.Listener
				var fbDest string
				var err error
				if fbNet == "tcp" {
					fbLn, err = gonet.ListenTCP("tcp4", &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatalf("ListenTCP: %v", err)
					}
					fbDest = fbLn.Addr().String()
				} else {
					fbDest = filepath.Join(t.TempDir(), "fb.sock")
					fbLn, err = gonet.ListenUnix("unix", &gonet.UnixAddr{Name: fbDest, Net: "unix"})
					if err != nil {
						t.Fatalf("ListenUnix: %v", err)
					}
				}
				defer fbLn.Close()

				reqBody := []byte("POST /half-close HTTP/1.1\r\nHost: example.com\r\n\r\nuplink-body-awaiting-eof")
				respBody := []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nDONE")

				backendErrCh := make(chan error, 1)
				go func() {
					c, aerr := fbLn.Accept()
					if aerr != nil {
						backendErrCh <- aerr
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))

					// Wait for client uplink EOF before emitting response.
					gotReq, rerr := io.ReadAll(c)
					if rerr != nil {
						backendErrCh <- rerr
						return
					}
					if !bytes.Equal(gotReq, reqBody) {
						backendErrCh <- errors.New("backend request mismatch: " + string(gotReq))
						return
					}
					if _, werr := c.Write(respBody); werr != nil {
						backendErrCh <- werr
						return
					}
					backendErrCh <- nil
				}()

				uConn, rc, cleanup := handshakeRealityPair(t, destAddr)
				defer cleanup()

				wrapped := &stat.CounterConnection{Connection: rc}
				h := &Handler{
					policyManager: policy.DefaultManager{},
					validator:     newValidator(t),
					ctx:           context.Background(),
					fallbacks: map[string]map[string]map[string]*Fallback{
						"": {"": {"": {Type: fbNet, Dest: fbDest}}},
					},
				}
				ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: wrapped})

				procErrCh := make(chan error, 1)
				go func() {
					procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, &testPolicyDispatcher{})
				}()

				if _, err := uConn.Write(reqBody); err != nil {
					t.Fatalf("client write reqBody: %v", err)
				}
				cw, ok := uConn.(interface{ CloseWrite() error })
				if !ok {
					t.Fatal("uConn does not implement CloseWrite")
				}
				if err := cw.CloseWrite(); err != nil {
					t.Fatalf("client CloseWrite: %v", err)
				}

				gotResp, err := io.ReadAll(uConn)
				if err != nil {
					t.Fatalf("client ReadAll respBody: %v", err)
				}
				if !bytes.Equal(gotResp, respBody) {
					t.Fatalf("response = %q, want %q", gotResp, respBody)
				}
				assertRealityKTLS(t, "fallback uplink half-close "+fbNet, rc.KTLSActive())
				if err := <-backendErrCh; err != nil {
					t.Fatalf("backend error: %v", err)
				}
				if err := <-procErrCh; err != nil {
					t.Fatalf("Handler.Process error: %v", err)
				}
			})
		}
	})

	t.Run("fallback_xver_prelude_ordering_with_proxyproto", func(t *testing.T) {
		srcAddr := &gonet.TCPAddr{IP: gonet.ParseIP("198.51.100.77"), Port: 42123}
		dstAddr := &gonet.TCPAddr{IP: gonet.ParseIP("203.0.113.55"), Port: 443}
		firstPrelude := []byte("GET /xver-order HTTP/1.1\r\nHost: example.com\r\n\r\n")
		tailPayload := []byte("trailing-fallback-payload")
		respBody := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")

		for _, xver := range []uint64{1, 2} {
			name := "xver_v1"
			if xver == 2 {
				name = "xver_v2"
			}
			t.Run(name, func(t *testing.T) {
				fbLn, err := gonet.ListenTCP("tcp4", &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatalf("ListenTCP: %v", err)
				}
				defer fbLn.Close()

				var wantProxy bytes.Buffer
				if _, err := proxyproto.HeaderProxyFromAddrs(byte(xver), srcAddr, dstAddr).WriteTo(&wantProxy); err != nil {
					t.Fatalf("HeaderProxyFromAddrs v%d: %v", xver, err)
				}
				wantWire := append(append(append([]byte(nil), wantProxy.Bytes()...), firstPrelude...), tailPayload...)

				backendErrCh := make(chan error, 1)
				go func() {
					c, aerr := fbLn.AcceptTCP()
					if aerr != nil {
						backendErrCh <- aerr
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))

					gotWire, rerr := io.ReadAll(c)
					if rerr != nil {
						backendErrCh <- rerr
						return
					}
					if !bytes.Equal(gotWire, wantWire) {
						backendErrCh <- errors.New("PROXY header + prelude ordering mismatch")
						return
					}
					if _, werr := c.Write(respBody); werr != nil {
						backendErrCh <- werr
						return
					}
					backendErrCh <- nil
				}()

				uConn, rc, cleanup := handshakeRealityPairWithProxy(t, destAddr, byte(xver), srcAddr, dstAddr)
				defer cleanup()

				wrapped := &stat.CounterConnection{Connection: rc}
				h := &Handler{
					policyManager: policy.DefaultManager{},
					validator:     newValidator(t),
					ctx:           context.Background(),
					fallbacks: map[string]map[string]map[string]*Fallback{
						"": {"": {"": {Type: "tcp", Dest: fbLn.Addr().String(), Xver: xver}}},
					},
				}
				ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Conn: wrapped})

				procErrCh := make(chan error, 1)
				go func() {
					procErrCh <- h.Process(ctx, net.Network_TCP, wrapped, &testPolicyDispatcher{})
				}()

				if _, err := uConn.Write(firstPrelude); err != nil {
					t.Fatalf("write firstPrelude: %v", err)
				}
				if _, err := uConn.Write(tailPayload); err != nil {
					t.Fatalf("write tailPayload: %v", err)
				}
				if err := uConn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
					t.Fatalf("client CloseWrite: %v", err)
				}

				gotResp, err := io.ReadAll(uConn)
				if err != nil {
					t.Fatalf("client ReadAll resp: %v", err)
				}
				if !bytes.Equal(gotResp, respBody) {
					t.Fatalf("response = %q, want %q", gotResp, respBody)
				}
				assertRealityKTLS(t, name, rc.KTLSActive())
				if got := rc.RemoteAddr().String(); got != srcAddr.String() {
					t.Fatalf("rc.RemoteAddr() = %q, want %q", got, srcAddr.String())
				}
				if err := <-backendErrCh; err != nil {
					t.Fatalf("backend error: %v", err)
				}
				if err := <-procErrCh; err != nil {
					t.Fatalf("Handler.Process error: %v", err)
				}
			})
		}
	})
}

type mockKeyCaptureConn struct {
	gonet.Conn
	cleared atomic.Int32
}

func (m *mockKeyCaptureConn) ClearKeyCapture() {
	m.cleared.Add(1)
}

func TestClearKeyCaptureOnNonPromotedPaths(t *testing.T) {
	var nilTLS *tls.Conn
	clearKeyCapture(nil)
	clearKeyCapture(nilTLS)

	for _, cmd := range []protocol.RequestCommand{
		protocol.RequestCommandUDP,
		protocol.RequestCommandMux,
		protocol.RequestCommandRvs,
	} {
		mc := &mockKeyCaptureConn{}
		if err := promoteNonVisionKTLS(context.Background(), mc, cmd); err != nil {
			t.Fatalf("promoteNonVisionKTLS(%v) = %v", cmd, err)
		}
		if mc.cleared.Load() != 1 {
			t.Fatalf("cmd %v: ClearKeyCapture calls = %d, want 1", cmd, mc.cleared.Load())
		}
	}

	tcpMC := &mockKeyCaptureConn{}
	if err := promoteNonVisionKTLS(context.Background(), tcpMC, protocol.RequestCommandTCP); err != nil {
		t.Fatalf("promoteNonVisionKTLS(TCP) = %v", err)
	}
	if tcpMC.cleared.Load() != 0 {
		t.Fatalf("TCP cmd should not clear before promotion, calls = %d", tcpMC.cleared.Load())
	}

	// Early exit from Handler.Process must clear via defer after unwrapping stats conn.
	p1, p2 := gonet.Pipe()
	_ = p1.Close()
	defer p2.Close()
	earlyMC := &mockKeyCaptureConn{Conn: p2}
	wrapped := &stat.CounterConnection{Connection: earlyMC}
	h := &Handler{
		policyManager: policy.DefaultManager{},
		validator:     new(vless.MemoryValidator),
		ctx:           context.Background(),
	}
	_ = h.Process(context.Background(), net.Network_TCP, wrapped, &testPolicyDispatcher{})
	if earlyMC.cleared.Load() == 0 {
		t.Fatal("expected Handler.Process early exit to call ClearKeyCapture()")
	}
}

type decryptionDeadlineConn struct {
	gonet.Conn
	deadlineArmedBeforeRead bool
	deadlineSet             bool
}

func (c *decryptionDeadlineConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		c.deadlineSet = true
	}
	return nil
}

func (c *decryptionDeadlineConn) Read([]byte) (int, error) {
	c.deadlineArmedBeforeRead = c.deadlineSet
	return 0, io.EOF
}

func TestHandlerProcessSetsDeadlineBeforeDecryptionHandshake(t *testing.T) {
	sKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	srvEnc := &encryption.ServerInstance{}
	if err := srvEnc.Init([][]byte{sKey.Bytes()}, 0, 0, 0, ""); err != nil {
		t.Fatalf("srvEnc.Init: %v", err)
	}

	p1, p2 := gonet.Pipe()
	defer p1.Close()
	defer p2.Close()

	dc := &decryptionDeadlineConn{Conn: p2}
	h := &Handler{
		policyManager: policy.DefaultManager{},
		validator:     new(vless.MemoryValidator),
		decryption:    srvEnc,
		ctx:           context.Background(),
	}
	err = h.Process(context.Background(), net.Network_TCP, dc, &testPolicyDispatcher{})
	if err == nil {
		t.Fatal("expected error from truncated decryption handshake")
	}
	if !dc.deadlineArmedBeforeRead {
		t.Fatal("expected handshake read deadline to be armed before decryption.Handshake reads")
	}
}
