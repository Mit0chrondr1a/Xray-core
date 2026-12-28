package reality

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/pires/go-proxyproto"
	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

type Conn struct {
	*reality.Conn
	ktls                atomic.Pointer[tls.KTLSState]
	promoteMu           sync.Mutex
	promoting           atomic.Bool
	closed              atomic.Bool
	writeClosed         atomic.Bool
	capture             *tls.KeyCapture
	recordCap           *recordCapConn
	suppressCloseNotify atomic.Bool
}

const tlsCloseTimeout = 250 * time.Millisecond

// ktlsSupportedFn gates recordCapConn/KeyCapture wrapping on cached Linux kTLS
// availability; tests may override it on hosts without tls.ko loaded.
var ktlsSupportedFn atomic.Pointer[func() bool]

func isKTLSSupported() bool {
	if fn := ktlsSupportedFn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return tls.KTLSSupportedCached()
}

// OverrideKTLSSupportedForTest temporarily overrides cached kernel kTLS
// detection for cross-package tests on hosts without tls.ko loaded.
// Panics if called outside `go test`.
func OverrideKTLSSupportedForTest(fn func() bool) func() {
	if flag.Lookup("test.v") == nil {
		panic("reality: OverrideKTLSSupportedForTest called outside test")
	}
	var next *func() bool
	if fn != nil {
		f := fn
		next = &f
	}
	prev := ktlsSupportedFn.Swap(next)
	return func() {
		ktlsSupportedFn.Store(prev)
	}
}

var (
	_ buf.Writer = (*Conn)(nil)
	_ buf.Reader = (*Conn)(nil)
)

func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if c == nil {
		buf.ReleaseMulti(mb)
		return gonet.ErrClosed
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.WriteMultiBuffer(mb)
	}
	return tls.WriteCoalesced(c, mb)
}

func (c *Conn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if c == nil {
		return nil, gonet.ErrClosed
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.ReadMultiBuffer()
	}
	if c.Conn == nil {
		return nil, gonet.ErrClosed
	}
	b, err := buf.ReadBuffer(c.Conn)
	if b == nil {
		return nil, err
	}
	return buf.MultiBuffer{b}, err
}

// Read overrides reality.Conn.Read to route through kernel TLS RX once promoted.
func (c *Conn) Read(b []byte) (int, error) {
	if c == nil {
		return 0, gonet.ErrClosed
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.Read(b)
	}
	if c.Conn == nil {
		return 0, gonet.ErrClosed
	}
	return c.Conn.Read(b)
}

// Write overrides reality.Conn.Write to route through kernel TLS TX once promoted.
func (c *Conn) Write(b []byte) (int, error) {
	if c == nil {
		return 0, gonet.ErrClosed
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.Write(b)
	}
	if c.Conn == nil {
		return 0, gonet.ErrClosed
	}
	return c.Conn.Write(b)
}

// CloseWrite half-closes the write side safely whether in userspace or kTLS.
func (c *Conn) CloseWrite() error {
	if c == nil {
		return gonet.ErrClosed
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.CloseWrite(c.suppressCloseNotify.Load())
	}
	c.writeClosed.Store(true)
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.CloseWrite(c.suppressCloseNotify.Load())
	}
	if c.promoting.Load() {
		c.promoteMu.Lock()
		st := c.ktls.Load()
		c.promoteMu.Unlock()
		if st != nil && st.Enabled {
			return st.CloseWrite(c.suppressCloseNotify.Load())
		}
	}
	// Re-check ktls after observing promoting==false in case promotion stored
	// ktls and cleared promoting between the loads above.
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.CloseWrite(c.suppressCloseNotify.Load())
	}
	if c.closed.Load() || c.Conn == nil {
		return gonet.ErrClosed
	}
	if c.suppressCloseNotify.Load() {
		return closeWriteRaw(c.Conn.NetConn())
	}
	return c.Conn.CloseWrite()
}

func closeWriteRaw(raw gonet.Conn) error {
	for range 8 {
		if raw == nil {
			return nil
		}
		switch conn := raw.(type) {
		case *gonet.TCPConn:
			if conn == nil {
				return nil
			}
			return conn.CloseWrite()
		case *recordCapConn:
			if conn == nil {
				return nil
			}
			return conn.CloseWrite()
		case *proxyproto.Conn:
			if conn == nil {
				return nil
			}
			if tc, ok := conn.TCPConn(); ok && tc != nil {
				return tc.CloseWrite()
			}
			raw = conn.Raw()
		case interface{ CloseWrite() error }:
			return conn.CloseWrite()
		case interface{ UnwrapConn() gonet.Conn }:
			raw = conn.UnwrapConn()
		default:
			return nil
		}
	}
	return nil
}

func (c *Conn) SuppressCloseNotify() {
	if c == nil {
		return
	}
	c.suppressCloseNotify.Store(true)
}

// Close closes the connection safely across userspace and kTLS states and scrubs
// any captured session secrets.
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	c.closed.Store(true)
	c.DisableRecordCap()
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.Close(c.suppressCloseNotify.Load())
	}
	if c.Conn == nil {
		return nil
	}
	raw := c.Conn.NetConn()
	if c.promoting.Load() {
		if raw != nil {
			return raw.Close()
		}
		return nil
	}
	// Re-check ktls after observing promoting==false in case promotion stored
	// ktls and cleared promoting between the two loads above.
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.Close(c.suppressCloseNotify.Load())
	}
	if c.suppressCloseNotify.Load() {
		if raw != nil {
			return raw.Close()
		}
		return nil
	}
	// Probe whether the underlying socket is already closed before entering
	// c.Conn.Close(). Note that xtls/reality's closeNotify() resets the write
	// deadline to 5s, so this SetWriteDeadline acts as an already-closed fast
	// check rather than a 250ms close_notify bound on the userspace path.
	if raw != nil {
		if err := raw.SetWriteDeadline(time.Now().Add(tlsCloseTimeout)); err != nil {
			return raw.Close()
		}
	}
	return c.Conn.Close()
}

// KTLSActive reports whether full bidirectional kernel TLS is active on this
// REALITY connection.
func (c *Conn) KTLSActive() bool {
	if c == nil {
		return false
	}
	st := c.ktls.Load()
	return st != nil && st.Enabled && st.TxReady && st.RxReady
}

// KTLSState returns the active *tls.KTLSState pointer when kernel TLS is enabled,
// or nil otherwise.
func (c *Conn) KTLSState() *tls.KTLSState {
	if c == nil {
		return nil
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st
	}
	return nil
}

// DisableRecordCap disarms record-boundary read capping and scrubs captured keys.
func (c *Conn) DisableRecordCap() {
	if c == nil {
		return
	}
	if c.recordCap != nil {
		c.recordCap.DisableCap()
	}
	c.capture.Clear()
}

func promoteRealityKTLS(c *Conn) (*tls.KTLSState, error) {
	if c == nil || c.Conn == nil {
		return nil, nil
	}
	if c.capture != nil {
		defer c.capture.Clear()
	}
	cs := c.ConnectionState()
	if !cs.HandshakeComplete || cs.Version != gotls.VersionTLS13 || c.capture == nil {
		return nil, nil
	}
	return tls.PromoteTLS13Conn(c.Conn, c.Conn.NetConn(), cs.CipherSuite, false, c.capture)
}

func (c *Conn) enableKTLSWith(promoteFn func(*Conn) (*tls.KTLSState, error)) (*tls.KTLSState, error) {
	c.promoteMu.Lock()
	defer c.promoteMu.Unlock()
	defer c.DisableRecordCap()

	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st, nil
	}
	if c.closed.Load() {
		return nil, gonet.ErrClosed
	}
	if c.writeClosed.Load() {
		return nil, nil
	}

	c.promoting.Store(true)
	if c.closed.Load() {
		c.promoting.Store(false)
		return nil, gonet.ErrClosed
	}
	if c.writeClosed.Load() {
		c.promoting.Store(false)
		return nil, nil
	}

	state, err := promoteFn(c)
	if err != nil {
		c.promoting.Store(false)
		return nil, err
	}
	if state != nil && state.Enabled {
		c.ktls.Store(state)
		c.promoting.Store(false)
		if c.closed.Load() {
			_ = state.Close(true)
			return nil, gonet.ErrClosed
		}
		return state, nil
	}

	c.promoting.Store(false)
	if c.closed.Load() {
		return nil, gonet.ErrClosed
	}
	return nil, nil
}

// EnableKTLS attempts to promote a completed REALITY TLS 1.3 connection to
// all-or-nothing bidirectional kernel TLS. Record-boundary capping and captured
// keys are always disarmed before returning.
//
// Concurrency precondition: callers MUST NOT invoke Read or Write concurrently
// with EnableKTLS (only Close and CloseWrite are synchronized with in-flight
// promotion), because internal TLS record state is inspected without locking
// reality.Conn's in/out mutexes.
func (c *Conn) EnableKTLS() error {
	if c == nil {
		return nil
	}
	state, err := c.enableKTLSWith(promoteRealityKTLS)
	if err != nil {
		return err
	}
	if state != nil && state.Enabled {
		return nil
	}
	if c.Conn == nil {
		return nil
	}
	logCtx := context.Background()
	cs := c.ConnectionState()
	switch {
	case tls.KTLSDisabled():
		errors.LogDebug(logCtx, "REALITY kTLS not enabled: disabled via XRAY_KTLS")
	case cs.Version != gotls.VersionTLS13:
		errors.LogDebug(logCtx, "REALITY kTLS not enabled: unsupported TLS version ", cs.Version)
	case !isUnderlyingTCPConn(c.Conn.NetConn()):
		errors.LogDebug(logCtx, "REALITY kTLS not enabled: underlying transport is not TCP")
	default:
		errors.LogDebug(logCtx, "REALITY kTLS not enabled: kernel/suite/permission/key extraction constraints")
	}
	return nil
}

func isUnderlyingTCPConn(conn net.Conn) bool {
	_, ok := tls.UnwrapTCPConn(conn)
	return ok
}

var (
	maxRealitySpiderResponseBytes int64 = 1 * 1024 * 1024
	maxRealitySpiderPaths               = 4096
	maxRealitySpiderSNIs                = 256 // max distinct SNI entries in spider map
	maxSpiderConcurrency                = 4
	spiderSemaphore                     = make(chan struct{}, 8)  // max 8 concurrent Spider sessions globally
	spiderThreadSem                     = make(chan struct{}, 16) // max 16 concurrent Spider crawling goroutines globally
	spiderSessionTimeout                = 30 * time.Second
)

func readSpiderBody(reader io.Reader) ([]byte, error) {
	return buf.ReadAllLimitedToBytes(reader, maxRealitySpiderResponseBytes)
}

func addSpiderPaths(paths map[string]struct{}, body []byte, prefix []byte) {
	for _, m := range href.FindAllSubmatch(body, -1) {
		if len(paths) >= maxRealitySpiderPaths {
			return
		}
		m[1] = bytes.TrimPrefix(m[1], prefix)
		if !bytes.Contains(m[1], dot) {
			paths[string(m[1])] = struct{}{}
		}
	}
}

func (c *Conn) HandshakeAddress() net.Address {
	if err := c.Handshake(); err != nil {
		return nil
	}
	state := c.ConnectionState()
	if state.ServerName == "" {
		return nil
	}
	return net.ParseAddress(state.ServerName)
}

func Server(c net.Conn, config *reality.Config) (net.Conn, error) {
	if runtime.GOOS == "linux" && config != nil && !tls.KTLSDisabled() && isKTLSSupported() {
		if capConn := newRecordCapConn(c); capConn != nil {
			capture := tls.NewKeyCapture(capConn.EnableCap)
			capConn.SetOnAutoDisable(capture.Clear)
			cloned := config.Clone()
			cloned.KeyLogWriter = capture.WrapKeyLogWriter(cloned.KeyLogWriter)
			realityConn, err := reality.Server(context.Background(), capConn, cloned)
			if err != nil {
				capConn.DisableCap()
				capture.Clear()
				return nil, err
			}
			return &Conn{
				Conn:      realityConn,
				capture:   capture,
				recordCap: capConn,
			}, nil
		}
	}
	realityConn, err := reality.Server(context.Background(), c, config)
	if err != nil {
		return nil, err
	}
	return &Conn{Conn: realityConn}, nil
}

type UConn struct {
	*utls.UConn
	Config              *Config
	ServerName          string
	AuthKey             []byte
	Verified            bool
	suppressCloseNotify atomic.Bool
}

func (c *UConn) SuppressCloseNotify() {
	if c == nil {
		return
	}
	c.suppressCloseNotify.Store(true)
}

func (c *UConn) Close() error {
	if c == nil || c.UConn == nil {
		return nil
	}
	if c.suppressCloseNotify.Load() {
		if raw := c.NetConn(); raw != nil {
			return raw.Close()
		}
		return nil
	}
	return c.UConn.Close()
}

func (c *UConn) HandshakeAddress() net.Address {
	if err := c.Handshake(); err != nil {
		return nil
	}
	state := c.ConnectionState()
	if state.ServerName == "" {
		return nil
	}
	return net.ParseAddress(state.ServerName)
}

var peerCertSliceType = reflect.TypeOf(([]*x509.Certificate)(nil))

func extractUTLSPeerCertificates(conn any) ([]*x509.Certificate, bool) {
	if conn == nil {
		return nil, false
	}
	rv := reflect.ValueOf(conn)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return nil, false
	}
	p, found := rv.Elem().Type().FieldByName("peerCertificates")
	if !found || len(p.Index) != 1 || p.Type != peerCertSliceType {
		return nil, false
	}
	return *(*[]*x509.Certificate)(unsafe.Add(rv.UnsafePointer(), p.Offset)), true
}

func (c *UConn) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if c.Config.Show {
		localAddr := c.LocalAddr().String()
		errors.LogDebug(context.Background(), "REALITY localAddr: ", localAddr, "\tis using X25519MLKEM768 for TLS' communication: ", c.HandshakeState.ServerHello.ServerShare.Group == utls.X25519MLKEM768)
		errors.LogDebug(context.Background(), "REALITY localAddr: ", localAddr, "\tis using ML-DSA-65 for cert's extra verification: ", len(c.Config.Mldsa65Verify) > 0)
	}
	// utls.Conn keeps peerCertificates unexported; validate field identity and slice type before reading.
	certs, certsOk := extractUTLSPeerCertificates(c.Conn)
	if !certsOk || len(certs) == 0 {
		return errors.New("REALITY: unable to extract peer certificates")
	}
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.AuthKey)
		h.Write(pub)
		if hmac.Equal(h.Sum(nil), certs[0].Signature) {
			if len(c.Config.Mldsa65Verify) > 0 {
				if len(certs[0].Extensions) > 0 {
					h.Write(c.HandshakeState.Hello.Raw)
					h.Write(c.HandshakeState.ServerHello.Raw)
					if verify, err := mldsa.NewPublicKey(mldsa.MLDSA65(), c.Config.Mldsa65Verify); err == nil &&
						mldsa.Verify(verify, h.Sum(nil), certs[0].Extensions[0].Value, nil) == nil {
						c.Verified = true
						return nil
					}
				}
			} else {
				c.Verified = true
				return nil
			}
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       c.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

func UClient(c net.Conn, config *Config, ctx context.Context, dest net.Destination) (conn net.Conn, err error) {
	localAddr := c.LocalAddr().String()
	closeConnOnError := true
	defer func() {
		if err != nil && closeConnOnError && c != nil {
			_ = c.Close()
		}
	}()

	uConn := &UConn{
		Config: config,
	}
	utlsConfig := &utls.Config{
		VerifyPeerCertificate:  uConn.VerifyPeerCertificate,
		ServerName:             config.ServerName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		KeyLogWriter:           KeyLogWriterFromConfig(config),
	}
	if utlsConfig.ServerName == "" {
		utlsConfig.ServerName = dest.Address.String()
	}
	uConn.ServerName = utlsConfig.ServerName
	fingerprint := tls.GetFingerprint(config.Fingerprint)
	if fingerprint == nil {
		return nil, errors.New("REALITY: failed to get fingerprint")
	}
	uConn.UConn = utls.UClient(c, utlsConfig, *fingerprint)
	{
		uConn.BuildHandshakeState()
		hello := uConn.HandshakeState.Hello
		hello.SessionId = make([]byte, 32)
		copy(hello.Raw[39:], hello.SessionId) // the fixed location of `Session ID`
		hello.SessionId[0] = core.Version_x
		hello.SessionId[1] = core.Version_y
		hello.SessionId[2] = core.Version_z
		hello.SessionId[3] = 0 // reserved
		binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
		copy(hello.SessionId[8:], config.ShortId)
		if config.Show {
			errors.LogDebug(ctx, "REALITY localAddr: ", localAddr, "\thello.SessionId[:16]: ", hello.SessionId[:16])
		}
		publicKey, err := ecdh.X25519().NewPublicKey(config.PublicKey)
		if err != nil {
			return nil, errors.New("REALITY: nil publicKey").Base(err)
		}
		ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
		if ecdhe == nil {
			ecdhe = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
		}
		if ecdhe == nil {
			return nil, errors.New("Current fingerprint ", uConn.ClientHelloID.Client, uConn.ClientHelloID.Version, " does not support TLS 1.3, REALITY handshake cannot establish.")
		}
		sharedKey, err := ecdhe.ECDH(publicKey)
		if err != nil {
			return nil, errors.New("REALITY: nil sharedKey").Base(err)
		}
		defer clear(sharedKey)
		if uConn.AuthKey, err = hkdf.Key(sha256.New, sharedKey, hello.Random[:20], "REALITY", 32); err != nil {
			return nil, errors.New("REALITY: nil authKey").Base(err)
		}
		defer clear(uConn.AuthKey)
		aead := crypto.NewAesGcm(uConn.AuthKey)
		if config.Show {
			errors.LogDebug(ctx, "REALITY localAddr: ", localAddr, "\tAuthKey derived\tAEAD: ", fmt.Sprintf("%T", aead))
		}
		aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
		copy(hello.Raw[39:], hello.SessionId)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	clear(uConn.AuthKey)
	uConn.AuthKey = nil
	if config.Show {
		errors.LogDebug(ctx, "REALITY localAddr: ", localAddr, "\tuConn.Verified: ", uConn.Verified)
	}
	if !uConn.Verified {
		errors.LogError(ctx, "REALITY: received real certificate (potential MITM or redirection)")
		// The camouflage spider goroutine owns this socket lifecycle.
		// Avoid closing it in the generic error-return defer above.
		closeConnOnError = false
		go func() {
			// Limit global concurrent Spider sessions to prevent DoS amplification.
			select {
			case spiderSemaphore <- struct{}{}:
				defer func() { <-spiderSemaphore }()
			default:
				uConn.Close()
				return
			}
			defer uConn.Close()

			spiderCtx, cancel := context.WithTimeout(context.Background(), spiderSessionTimeout)
			defer cancel()

			client := &http.Client{
				Timeout: spiderSessionTimeout,
				Transport: &http2.Transport{
					DialTLSContext: newSpiderDialTLSContext(uConn, uConn.ServerName, config.Show, localAddr),
				},
			}
			prefix := []byte("https://" + uConn.ServerName)
			maps.Lock()
			if maps.maps == nil {
				maps.maps = make(map[string]map[string]struct{})
			}
			paths := maps.maps[uConn.ServerName]
			if paths == nil {
				if len(maps.maps) >= maxRealitySpiderSNIs {
					maps.Unlock()
					return
				}
				paths = make(map[string]struct{})
				paths[config.SpiderX] = struct{}{}
				maps.maps[uConn.ServerName] = paths
			}
			firstURL := string(prefix) + getPathLocked(paths)
			maps.Unlock()
			get := func(first bool) {
				var (
					req  *http.Request
					resp *http.Response
					err  error
					body []byte
				)
				if first {
					req, _ = http.NewRequestWithContext(spiderCtx, "GET", firstURL, nil)
				} else {
					maps.Lock()
					req, _ = http.NewRequestWithContext(spiderCtx, "GET", string(prefix)+getPathLocked(paths), nil)
					maps.Unlock()
				}
				if req == nil {
					return
				}
				utils.TryDefaultHeadersWith(req.Header, "nav")
				if first && config.Show {
					errors.LogDebug(spiderCtx, "REALITY localAddr: ", localAddr, "\treq.UserAgent(): ", req.UserAgent())
				}
				times := 1
				if !first {
					times = int(crypto.RandBetween(config.SpiderY[4], config.SpiderY[5]))
				}
				for j := 0; j < times; j++ {
					if spiderCtx.Err() != nil {
						break
					}
					if !first && j == 0 {
						req.Header.Set("Referer", firstURL)
					}
					req.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", int(crypto.RandBetween(config.SpiderY[0], config.SpiderY[1])))})
					if resp, err = client.Do(req); err != nil {
						break
					}
					body, err = readSpiderBody(resp.Body)
					resp.Body.Close()
					if err != nil {
						break
					}
					req.Header.Set("Referer", req.URL.String())
					maps.Lock()
					addSpiderPaths(paths, body, prefix)
					req.URL.Path = getPathLocked(paths)
					if config.Show {
						errors.LogDebug(spiderCtx, "REALITY localAddr: ", localAddr, "\treq.Referer(): ", req.Referer())
						errors.LogDebug(spiderCtx, "REALITY localAddr: ", localAddr, "\tlen(body): ", len(body))
						errors.LogDebug(spiderCtx, "REALITY localAddr: ", localAddr, "\tlen(paths): ", len(paths))
					}
					maps.Unlock()
					if !first {
						time.Sleep(time.Duration(crypto.RandBetween(config.SpiderY[6], config.SpiderY[7])) * time.Millisecond) // interval
					}
				}
			}
			// Gate initial crawl through global thread semaphore.
			ranFirst := false
			select {
			case spiderThreadSem <- struct{}{}:
				ranFirst = true
				get(true)
				<-spiderThreadSem
			default:
				// Global thread limit reached; skip initial crawl.
			}
			if !ranFirst {
				return
			}
			concurrency := int(crypto.RandBetween(config.SpiderY[2], config.SpiderY[3]))
			if concurrency > maxSpiderConcurrency {
				concurrency = maxSpiderConcurrency
			}
			var wg sync.WaitGroup
			for i := 0; i < concurrency; i++ {
				select {
				case spiderThreadSem <- struct{}{}:
				default:
					continue // global thread limit reached
				}
				wg.Add(1)
				go func() {
					defer func() { <-spiderThreadSem }()
					defer wg.Done()
					get(false)
				}()
			}
			wg.Wait()
		}()
		time.Sleep(time.Duration(crypto.RandBetween(config.SpiderY[8], config.SpiderY[9])) * time.Millisecond) // return
		return nil, errors.New("REALITY: processed invalid connection")
	}
	return uConn, nil
}

func newSpiderDialTLSContext(uConn net.Conn, serverName string, show bool, localAddr string) func(context.Context, string, string, *gotls.Config) (net.Conn, error) {
	var dialOnce sync.Once
	expectedHost := strings.Trim(serverName, "[]")
	return func(ctx context.Context, network, addr string, cfg *gotls.Config) (net.Conn, error) {
		if show {
			errors.LogDebug(ctx, "REALITY localAddr: ", localAddr, "\tDialTLSContext")
		}
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			host = addr
		}
		host = strings.Trim(host, "[]")
		if !strings.EqualFold(host, expectedHost) {
			return nil, errors.New("REALITY spider: refusing cross-host dial to ", addr)
		}
		var claimed net.Conn
		dialOnce.Do(func() {
			claimed = uConn
		})
		if claimed == nil {
			return nil, errors.New("REALITY spider: connection already claimed")
		}
		return claimed, nil
	}
}

var (
	href = regexp.MustCompile(`href="([/h].*?)"`)
	dot  = []byte(".")
)

var maps struct {
	sync.Mutex
	maps map[string]map[string]struct{}
}

func getPathLocked(paths map[string]struct{}) string {
	stopAt := int(crypto.RandBetween(0, int64(len(paths)-1)))
	i := 0
	for s := range paths {
		if i == stopAt {
			return s
		}
		i++
	}
	return "/"
}
