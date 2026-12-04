package tls

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	gonet "net"
	"slices"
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
	_ Interface  = (*Conn)(nil)
)

type Conn struct {
	*tls.Conn
	ktls                KTLSState
	isClient            bool
	capture             *keyCapture
	writeRecords        atomic.Uint64
	rotationFailures    atomic.Uint32
	suppressCloseNotify atomic.Bool
}

const (
	tlsCloseTimeout     = 250 * time.Millisecond
	maxRecordPayload    = 16384   // TLS max record payload size
	keyUpdateThreshold  = 1 << 24 // ~16.7M records, conservative limit below AES-GCM 2^24.5
	maxRotationFailures = 3       // close connection after this many consecutive kTLS key rotation failures
)

// Read overrides tls.Conn.Read. When kTLS RX is active, reads bypass the
// Go TLS record layer (the kernel already decrypted) and handle EKEYEXPIRED
// from TLS 1.3 KeyUpdate messages.
func (c *Conn) Read(b []byte) (int, error) {
	if c.ktls.RxReady {
		n, err := c.Conn.NetConn().Read(b)
		if err != nil && isKeyExpired(err) && c.ktls.keyUpdateHandler != nil {
			if herr := c.ktls.keyUpdateHandler.Handle(); herr != nil {
				return 0, herr
			}
			return c.Conn.NetConn().Read(b)
		}
		return n, err
	}
	return c.Conn.Read(b)
}

// Write overrides tls.Conn.Write. When kTLS TX is active, writes bypass the
// Go TLS record layer (the kernel handles encryption) and proactively rotate
// TX keys after keyUpdateThreshold records to stay within AES-GCM limits.
func (c *Conn) Write(b []byte) (int, error) {
	if c.ktls.TxReady {
		n, err := c.Conn.NetConn().Write(b)
		if err == nil {
			ktlsAfterWrite(n, c.ktls.keyUpdateHandler, &c.writeRecords, &c.rotationFailures, func() error {
				return c.Conn.NetConn().Close()
			})
		}
		return n, err
	}
	return c.Conn.Write(b)
}

func (c *Conn) SuppressCloseNotify() {
	c.suppressCloseNotify.Store(true)
}

// Close overrides tls.Conn.Close. When kTLS TX is active, closing via
// tls.Conn.Close() would double-encrypt the close_notify alert. Instead
// we close the raw socket directly.
func (c *Conn) Close() error {
	if c.ktls.keyUpdateHandler != nil {
		c.ktls.keyUpdateHandler.Close()
	}
	if c.ktls.TxReady {
		return c.Conn.NetConn().Close()
	}
	if c.suppressCloseNotify.Load() {
		return c.Conn.NetConn().Close()
	}
	// Set a write deadline to bound the close_notify write.
	// If SetWriteDeadline fails (conn already closed by another goroutine),
	// skip the TLS close_notify and close the raw socket directly.
	if err := c.Conn.NetConn().SetWriteDeadline(time.Now().Add(tlsCloseTimeout)); err != nil {
		return c.Conn.NetConn().Close()
	}
	return c.Conn.Close()
}

// KTLSActive reports whether kernel TLS is active on this connection
// (either TX or RX direction). Used by VLESS to reject Vision flow on
// kTLS connections — see docs/ktls-vision-incompatibility.md.
func (c *Conn) KTLSActive() bool {
	return c.ktls.TxReady || c.ktls.RxReady
}

// KTLSKeyUpdateHandler returns the KeyUpdate handler for this connection,
// or nil if kTLS RX is not active or the connection uses TLS 1.2.
func (c *Conn) KTLSKeyUpdateHandler() *KTLSKeyUpdateHandler {
	return c.ktls.keyUpdateHandler
}

func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = buf.Compact(mb)
	mb, err := buf.WriteMultiBuffer(c, mb)
	buf.ReleaseMulti(mb)
	return err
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

// HandshakeAndEnableKTLS performs the TLS handshake and attempts to enable
// kernel TLS offload. kTLS failure is not an error — it degrades gracefully.
func (c *Conn) HandshakeAndEnableKTLS(ctx context.Context) error {
	if err := c.HandshakeContext(ctx); err != nil {
		return err
	}
	c.ktls = TryEnableKTLS(c)
	logCtx := ctx
	if logCtx == nil {
		logCtx = context.Background()
	}
	if c.ktls.Enabled {
		if !c.ktls.TxReady || !c.ktls.RxReady {
			errors.LogDebug(logCtx, "kTLS partially enabled: tx=", c.ktls.TxReady, " rx=", c.ktls.RxReady)
		}
		return nil
	}

	cs := c.ConnectionState()
	switch {
	case !isKTLSCipherSuiteSupported(cs.CipherSuite):
		errors.LogDebug(logCtx, "kTLS not enabled: unsupported cipher suite ", cs.CipherSuite)
	case cs.Version != tls.VersionTLS12 && cs.Version != tls.VersionTLS13:
		errors.LogDebug(logCtx, "kTLS not enabled: unsupported TLS version ", cs.Version)
	case !isUnderlyingTCPConn(c.Conn.NetConn()):
		errors.LogDebug(logCtx, "kTLS not enabled: underlying transport is not TCP")
	default:
		errors.LogDebug(logCtx, "kTLS not enabled: kernel/permission/key extraction constraints")
	}
	return nil
}

func isUnderlyingTCPConn(conn gonet.Conn) bool {
	_, ok := conn.(*gonet.TCPConn)
	return ok
}

func isKTLSCipherSuiteSupported(cipherSuite uint16) bool {
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		return true
	default:
		return false
	}
}

// KTLSEnabled returns the kTLS state for this connection.
func (c *Conn) KTLSEnabled() KTLSState {
	return c.ktls
}

// Client initiates a TLS client handshake on the given connection.
func Client(c net.Conn, config *tls.Config) net.Conn {
	tlsConfig, capture := setupKeyCapture(config)
	tlsConn := tls.Client(c, tlsConfig)
	return &Conn{Conn: tlsConn, isClient: true, capture: capture}
}

// Server initiates a TLS server handshake on the given connection.
func Server(c net.Conn, config *tls.Config) net.Conn {
	tlsConfig, capture := setupKeyCapture(config)
	tlsConn := tls.Server(c, tlsConfig)
	return &Conn{Conn: tlsConn, isClient: false, capture: capture}
}

type UConn struct {
	*utls.UConn
	suppressCloseNotify atomic.Bool
}

var _ Interface = (*UConn)(nil)

func (c *UConn) SuppressCloseNotify() {
	c.suppressCloseNotify.Store(true)
}

func (c *UConn) Close() error {
	if c.suppressCloseNotify.Load() {
		return c.Conn.NetConn().Close()
	}
	_ = c.Conn.NetConn().SetWriteDeadline(time.Now().Add(tlsCloseTimeout))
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

// ktlsAfterWrite handles key rotation bookkeeping after a successful kTLS write.
func ktlsAfterWrite(n int, handler *KTLSKeyUpdateHandler, writeRecords *atomic.Uint64, rotationFailures *atomic.Uint32, closeConn func() error) {
	if handler == nil || handler.IsClosed() {
		return
	}
	records := uint64((n + maxRecordPayload - 1) / maxRecordPayload)
	total := writeRecords.Add(records)
	if total >= keyUpdateThreshold {
		if writeRecords.CompareAndSwap(total, 0) {
			if err := handler.InitiateUpdate(); err != nil {
				writeRecords.Add(total) // restore so next writer retries
				if rotationFailures.Add(1) >= maxRotationFailures {
					errors.LogError(context.Background(), "ktls: TX key rotation failed ", maxRotationFailures, " times, closing connection: ", err)
					if cerr := closeConn(); cerr != nil {
						errors.LogWarning(context.Background(), "ktls: failed to close connection after key exhaustion: ", cerr)
					}
				} else {
					errors.LogWarning(context.Background(), "ktls: TX key rotation failed: ", err)
				}
			} else {
				rotationFailures.Store(0)
			}
		}
	}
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
