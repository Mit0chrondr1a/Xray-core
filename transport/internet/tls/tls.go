package tls

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	gonet "net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
)

type Interface interface {
	net.Conn
	HandshakeContext(ctx context.Context) error
	VerifyHostname(host string) error
	HandshakeContextServerName(ctx context.Context) string
	NegotiatedProtocol() string
}

var (
	_ buf.Writer = (*Conn)(nil)
	_ buf.Reader = (*Conn)(nil)
	_ Interface  = (*Conn)(nil)
)

type Conn struct {
	*tls.Conn
	ktls                atomic.Pointer[KTLSState]
	promoteMu           sync.Mutex
	promoting           atomic.Bool
	closed              atomic.Bool
	writeClosed         atomic.Bool
	isClient            bool
	capture             *KeyCapture
	recordCap           *RecordCapConn
	suppressCloseNotify atomic.Bool
}

const (
	tlsCloseTimeout     = 250 * time.Millisecond
	maxRecordPayload    = 16384   // TLS max record payload size
	keyUpdateThreshold  = 1 << 24 // ~16.7M records, conservative limit below AES-GCM 2^24.5
	maxRotationFailures = 3       // close connection after this many consecutive kTLS key rotation failures
)

// Read overrides tls.Conn.Read. When kTLS is active, reads bypass the
// Go TLS record layer and pump control records on EIO / EKEYEXPIRED.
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

// Write overrides tls.Conn.Write. When kTLS is active, writes are serialized
// with TX KeyUpdate state and encrypted by the kernel.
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

// CloseWrite overrides tls.Conn.CloseWrite. When kTLS is active, close_notify
// is sent via txMu-serialized TLS_SET_RECORD_TYPE (unless suppressed) followed
// by tcpConn.CloseWrite(), preventing crypto/tls from double-encrypting an
// alert inside ApplicationData outside txMu.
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
		return closeWriteRawConn(c.Conn.NetConn())
	}
	return c.Conn.CloseWrite()
}

func (c *Conn) SuppressCloseNotify() {
	if c == nil {
		return
	}
	c.suppressCloseNotify.Store(true)
}

// ClearKeyCapture disarms record-boundary read capping and zeroes and releases any captured handshake traffic secrets.
func (c *Conn) ClearKeyCapture() {
	if c == nil {
		return
	}
	if c.recordCap != nil {
		c.recordCap.DisableCap()
	}
	c.capture.Clear()
}

// Close overrides tls.Conn.Close. When kTLS TX is active, closing via
// tls.Conn.Close() would double-encrypt the close_notify alert. Instead
// we close via KTLSState.Close and scrub session secrets.
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	c.closed.Store(true)
	c.ClearKeyCapture()
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.Close(c.suppressCloseNotify.Load())
	}
	if c.Conn == nil {
		return nil
	}
	if c.promoting.Load() {
		return c.Conn.NetConn().Close()
	}
	// Re-check ktls after observing promoting==false in case promotion stored
	// ktls and cleared promoting between the two loads above.
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.Close(c.suppressCloseNotify.Load())
	}
	raw := c.Conn.NetConn()
	if c.suppressCloseNotify.Load() {
		if raw == nil {
			return nil
		}
		return raw.Close()
	}
	if raw != nil {
		timer := time.AfterFunc(tlsCloseTimeout, func() {
			_ = raw.Close()
		})
		defer timer.Stop()
	}
	return c.Conn.Close()
}

// KTLSActive reports whether full bidirectional kernel TLS is active on this
// connection. Used by VLESS to exclude Vision flow on kTLS connections.
func (c *Conn) KTLSActive() bool {
	if c == nil {
		return false
	}
	st := c.ktls.Load()
	return st != nil && st.Enabled && st.TxReady && st.RxReady
}

// KTLSState returns the active *KTLSState pointer when kernel TLS is enabled,
// or nil otherwise.
func (c *Conn) KTLSState() *KTLSState {
	if c == nil {
		return nil
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st
	}
	return nil
}

// KTLSKeyUpdateHandler returns the KeyUpdate handler for this connection,
// or nil if kTLS RX is not active or the connection uses TLS 1.2.
func (c *Conn) KTLSKeyUpdateHandler() *KTLSKeyUpdateHandler {
	if c == nil {
		return nil
	}
	if st := c.ktls.Load(); st != nil {
		return st.keyUpdateHandler
	}
	return nil
}

func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if c == nil {
		buf.ReleaseMulti(mb)
		return gonet.ErrClosed
	}
	if st := c.ktls.Load(); st != nil && st.Enabled {
		return st.WriteMultiBuffer(mb)
	}
	return WriteCoalesced(c, mb)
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

func (c *Conn) HandshakeContextServerName(ctx context.Context) string {
	if err := c.HandshakeContext(ctx); err != nil {
		return ""
	}
	return c.ConnectionState().ServerName
}

func (c *Conn) NegotiatedProtocol() string {
	state := c.ConnectionState()
	return state.NegotiatedProtocol
}

func (c *Conn) promoteKTLS() (*KTLSState, error) {
	return c.promoteKTLSWith(enableKTLS)
}

func (c *Conn) promoteKTLSWith(enableFn func(*Conn) (*KTLSState, error)) (*KTLSState, error) {
	c.promoteMu.Lock()
	defer c.promoteMu.Unlock()
	defer c.ClearKeyCapture()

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

	state, err := enableFn(c)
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

// HandshakeAndEnableKTLS performs the TLS handshake and attempts to enable
// kernel TLS offload. Pre-promotion fallbacks degrade gracefully to userspace;
// a post-TLS_RX failure returns an error wrapping ErrKTLSPromotionFatal and closes the socket.
func (c *Conn) HandshakeAndEnableKTLS(ctx context.Context) error {
	if err := c.HandshakeContext(ctx); err != nil {
		c.ClearKeyCapture()
		return err
	}
	state, err := c.promoteKTLS()
	if err != nil {
		return err
	}
	if state != nil && state.Enabled {
		return nil
	}
	logCtx := ctx
	if logCtx == nil {
		logCtx = context.Background()
	}

	cs := c.ConnectionState()
	switch {
	case KTLSDisabled():
		errors.LogDebug(logCtx, "kTLS not enabled: disabled via XRAY_KTLS")
	case !isKTLSCipherSuiteSupported(cs.CipherSuite):
		errors.LogDebug(logCtx, "kTLS not enabled: unsupported cipher suite ", cs.CipherSuite)
	case cs.Version != tls.VersionTLS13:
		errors.LogDebug(logCtx, "kTLS not enabled: unsupported TLS version ", cs.Version)
	case !isUnderlyingTCPConn(c.Conn.NetConn()):
		errors.LogDebug(logCtx, "kTLS not enabled: underlying transport is not TCP")
	default:
		errors.LogDebug(logCtx, "kTLS not enabled: kernel/permission/key extraction constraints")
	}
	return nil
}

func isUnderlyingTCPConn(conn gonet.Conn) bool {
	_, ok := UnwrapTCPConn(conn)
	return ok
}

func isKTLSCipherSuiteSupported(cipherSuite uint16) bool {
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256:
		return true
	default:
		return false
	}
}

// KTLSEnabled returns the kTLS state for this connection.
func (c *Conn) KTLSEnabled() KTLSState {
	if c == nil {
		return KTLSState{}
	}
	if st := c.ktls.Load(); st != nil {
		return *st
	}
	return KTLSState{}
}

// Client initiates a TLS client handshake on the given connection.
func Client(c net.Conn, config *tls.Config) net.Conn {
	tlsConn := tls.Client(c, config)
	return &Conn{Conn: tlsConn, isClient: true}
}

// Server initiates a TLS server handshake on the given connection.
func Server(c net.Conn, config *tls.Config) net.Conn {
	tlsConfig := config
	var capture *KeyCapture
	var capConn *RecordCapConn
	if runtime.GOOS == "linux" && config != nil && !KTLSDisabled() && KTLSSupportedCached() {
		if rc := NewRecordCapConn(c); rc != nil {
			capConn = rc
			capture = NewKeyCapture(capConn.EnableCap)
			capConn.SetOnAutoDisable(capture.Clear)
			if isKTLSKeyCaptureHooked(config) {
				capConn.SetCapture(capture)
			} else {
				cloned := config.Clone()
				cloned.KeyLogWriter = capture.WrapKeyLogWriter(cloned.KeyLogWriter)
				tlsConfig = cloned
			}
			c = capConn
		} else if _, ok := unwrapRawTCPConn(c); ok {
			tlsConfig, capture = setupKeyCapture(config)
		}
	}
	tlsConn := tls.Server(c, tlsConfig)
	return &Conn{Conn: tlsConn, isClient: false, capture: capture, recordCap: capConn}
}

type UConn struct {
	*utls.UConn
	suppressCloseNotify atomic.Bool
}

var _ Interface = (*UConn)(nil)

func (c *UConn) SuppressCloseNotify() {
	if c == nil {
		return
	}
	c.suppressCloseNotify.Store(true)
}

func (c *UConn) Close() error {
	if c == nil || c.UConn == nil || c.Conn == nil {
		return nil
	}
	raw := c.Conn.NetConn()
	if c.suppressCloseNotify.Load() {
		if raw == nil {
			return nil
		}
		return raw.Close()
	}
	if raw != nil {
		timer := time.AfterFunc(tlsCloseTimeout, func() {
			_ = raw.Close()
		})
		defer timer.Stop()
	}
	return c.Conn.Close()
}

func (c *UConn) HandshakeContextServerName(ctx context.Context) string {
	if err := c.HandshakeContext(ctx); err != nil {
		return ""
	}
	return c.ConnectionState().ServerName
}

// WebsocketHandshakeContext basically calls UConn.Handshake inside it but it will try
// to build outer ALPN to `http/1.1` or `h2 http/1.1` (if manually specified for camouflage)
func (c *UConn) WebsocketHandshakeContext(ctx context.Context) error {
	config := *utils.AccessField[*utls.Config](c, "config")
	ALPN := slices.Clone(config.NextProtos)
	// set other kinds of ALPN to http/1.1
	if !slices.Equal(ALPN, []string{"h2", "http/1.1"}) {
		ALPN = []string{"http/1.1"}
	}
	// Build the handshake state. This will apply every variable of the TLS of the
	// fingerprint in the UConn
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	// Do not modify outer ALPN if ECH is used
	// Outer ALPN will be h2,http/1.1, and real http/1.1 in config will be hidden in ECH
	if config.EncryptedClientHelloConfigList != nil {
		config.NextProtos = []string{"http/1.1"}
		return c.HandshakeContext(ctx)
	}
	// Iterate over extensions and check for utls.ALPNExtension
	hasALPNExtension := false
	for _, extension := range c.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			hasALPNExtension = true
			alpn.AlpnProtocols = ALPN
			break
		}
	}
	if !hasALPNExtension { // Append extension if doesn't exists
		c.Extensions = append(c.Extensions, &utls.ALPNExtension{AlpnProtocols: ALPN})
	}
	// Rebuild the client hello and do the handshake
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	return c.HandshakeContext(ctx)
}

func (c *UConn) NegotiatedProtocol() string {
	state := c.ConnectionState()
	return state.NegotiatedProtocol
}

func (c *UConn) ConnectionState() tls.ConnectionState {
	s := c.UConn.ConnectionState()
	var state tls.ConnectionState
	state.HandshakeComplete = s.HandshakeComplete
	state.Version = s.Version
	state.NegotiatedProtocol = s.NegotiatedProtocol
	state.DidResume = s.DidResume
	state.ServerName = s.ServerName
	state.CipherSuite = s.CipherSuite
	state.PeerCertificates = s.PeerCertificates
	state.VerifiedChains = s.VerifiedChains
	state.SignedCertificateTimestamps = s.SignedCertificateTimestamps
	state.OCSPResponse = s.OCSPResponse
	state.TLSUnique = s.TLSUnique
	state.ECHAccepted = s.ECHAccepted
	return state
}

func UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {
	utlsConn := utls.UClient(c, copyConfig(config), *fingerprint)
	return &UConn{UConn: utlsConn}
}

func GeneraticUClient(c net.Conn, config *tls.Config) *utls.UConn {
	return utls.UClient(c, copyConfig(config), utls.HelloChrome_Auto)
}

func copyConfig(c *tls.Config) *utls.Config {
	config := &utls.Config{
		Rand:                           c.Rand,
		RootCAs:                        c.RootCAs,
		ServerName:                     c.ServerName,
		InsecureSkipVerify:             c.InsecureSkipVerify,
		VerifyPeerCertificate:          c.VerifyPeerCertificate,
		KeyLogWriter:                   c.KeyLogWriter,
		EncryptedClientHelloConfigList: c.EncryptedClientHelloConfigList,
		NextProtos:                     c.NextProtos,
	}
	if c.GetClientCertificate != nil {
		config.GetClientCertificate = func(info *utls.CertificateRequestInfo) (*utls.Certificate, error) {
			schemes := make([]tls.SignatureScheme, len(info.SignatureSchemes))
			for i, s := range info.SignatureSchemes {
				schemes[i] = tls.SignatureScheme(s)
			}
			cert, err := c.GetClientCertificate(&tls.CertificateRequestInfo{
				AcceptableCAs:    info.AcceptableCAs,
				SignatureSchemes: schemes,
				Version:          info.Version,
			})
			if err != nil || cert == nil {
				return &utls.Certificate{}, err
			}
			return &utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf}, nil
		}
	}
	return config
}

func init() {
	bigInt, _ := rand.Int(rand.Reader, big.NewInt(int64(len(ModernFingerprints))))
	stopAt := int(bigInt.Int64())
	i := 0
	for _, v := range ModernFingerprints {
		if i == stopAt {
			PresetFingerprints["random"] = v
			break
		}
		i++
	}
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 0
	randomized := utls.HelloRandomizedALPN
	randomized.Seed, _ = utls.NewPRNGSeed()
	randomized.Weights = &weights
	randomizednoalpn := utls.HelloRandomizedNoALPN
	randomizednoalpn.Seed, _ = utls.NewPRNGSeed()
	randomizednoalpn.Weights = &weights
	PresetFingerprints["randomized"] = &randomized
	PresetFingerprints["randomizednoalpn"] = &randomizednoalpn
}

func GetFingerprint(name string) (fingerprint *utls.ClientHelloID) {
	if name == "" {
		return &utls.HelloChrome_Auto
	}
	if fingerprint = PresetFingerprints[name]; fingerprint != nil {
		return
	}
	if fingerprint = ModernFingerprints[name]; fingerprint != nil {
		return
	}
	if fingerprint = OtherFingerprints[name]; fingerprint != nil {
		return
	}
	return
}

var PresetFingerprints = map[string]*utls.ClientHelloID{
	// Recommended preset options in GUI clients
	"chrome":           &utls.HelloChrome_Auto,
	"firefox":          &utls.HelloFirefox_Auto,
	"safari":           &utls.HelloSafari_Auto,
	"ios":              &utls.HelloIOS_Auto,
	"android":          &utls.HelloAndroid_11_OkHttp,
	"edge":             &utls.HelloEdge_Auto,
	"360":              &utls.Hello360_Auto,
	"qq":               &utls.HelloQQ_Auto,
	"random":           nil,
	"randomized":       nil,
	"randomizednoalpn": nil,
	"unsafe":           nil,
}

var ModernFingerprints = map[string]*utls.ClientHelloID{
	// One of these will be chosen as `random` at startup
	// All of them must have X25519MLKEM768 before optional X25519, otherwise REALITY servers (since v26.9.9) will reject them
	"hellofirefox_148": &utls.HelloFirefox_148,
	"hellochrome_131":  &utls.HelloChrome_131,
	"hellochrome_133":  &utls.HelloChrome_133,
	"hellochrome_155":  &utls.HelloChrome_155,
	"hellosafari_26_3": &utls.HelloSafari_26_3,
}

var OtherFingerprints = map[string]*utls.ClientHelloID{
	// Golang, randomized, auto, and fingerprints that are too old
	"hellogolang":             &utls.HelloGolang,
	"hellorandomized":         &utls.HelloRandomized,
	"hellorandomizedalpn":     &utls.HelloRandomizedALPN,
	"hellorandomizednoalpn":   &utls.HelloRandomizedNoALPN,
	"hellofirefox_auto":       &utls.HelloFirefox_Auto,
	"hellofirefox_55":         &utls.HelloFirefox_55,
	"hellofirefox_56":         &utls.HelloFirefox_56,
	"hellofirefox_63":         &utls.HelloFirefox_63,
	"hellofirefox_65":         &utls.HelloFirefox_65,
	"hellofirefox_99":         &utls.HelloFirefox_99,
	"hellofirefox_102":        &utls.HelloFirefox_102,
	"hellofirefox_105":        &utls.HelloFirefox_105,
	"hellofirefox_120":        &utls.HelloFirefox_120,
	"hellochrome_auto":        &utls.HelloChrome_Auto,
	"hellochrome_58":          &utls.HelloChrome_58,
	"hellochrome_62":          &utls.HelloChrome_62,
	"hellochrome_70":          &utls.HelloChrome_70,
	"hellochrome_72":          &utls.HelloChrome_72,
	"hellochrome_83":          &utls.HelloChrome_83,
	"hellochrome_87":          &utls.HelloChrome_87,
	"hellochrome_96":          &utls.HelloChrome_96,
	"hellochrome_100":         &utls.HelloChrome_100,
	"hellochrome_102":         &utls.HelloChrome_102,
	"hellochrome_106_shuffle": &utls.HelloChrome_106_Shuffle,
	"hellochrome_120":         &utls.HelloChrome_120,
	"helloios_auto":           &utls.HelloIOS_Auto,
	"helloios_11_1":           &utls.HelloIOS_11_1,
	"helloios_12_1":           &utls.HelloIOS_12_1,
	"helloios_13":             &utls.HelloIOS_13,
	"helloios_14":             &utls.HelloIOS_14,
	"helloandroid_11_okhttp":  &utls.HelloAndroid_11_OkHttp,
	"helloedge_85":            &utls.HelloEdge_85,
	"helloedge_106":           &utls.HelloEdge_106,
	"helloedge_auto":          &utls.HelloEdge_Auto,
	"hellosafari_16_0":        &utls.HelloSafari_16_0,
	"hellosafari_auto":        &utls.HelloSafari_Auto,
	"hello360_auto":           &utls.Hello360_Auto,
	"hello360_7_5":            &utls.Hello360_7_5,
	"hello360_11_0":           &utls.Hello360_11_0,
	"helloqq_auto":            &utls.HelloQQ_Auto,
	"helloqq_11_1":            &utls.HelloQQ_11_1,

	// Chrome betas
	"hellochrome_100_psk":              &utls.HelloChrome_100_PSK,
	"hellochrome_112_psk_shuf":         &utls.HelloChrome_112_PSK_Shuf,
	"hellochrome_114_padding_psk_shuf": &utls.HelloChrome_114_Padding_PSK_Shuf,
	"hellochrome_115_pq":               &utls.HelloChrome_115_PQ,
	"hellochrome_115_pq_psk":           &utls.HelloChrome_115_PQ_PSK,
	"hellochrome_120_pq":               &utls.HelloChrome_120_PQ,
}
