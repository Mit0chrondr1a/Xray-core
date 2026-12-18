// ktls_linux.go — kernel TLS offload for Linux (TLS 1.3 only).
//
// Key derivation uses KeyLogWriter capture (CLIENT/SERVER_TRAFFIC_SECRET_0) +
// HKDF-Expand-Label. Socket transition reads {in.seq, out.seq, input, rawInput,
// hand} via cached layout validation, verifies zero buffered ciphertext before
// installing TCP_ULP="tls", and enforces all-or-nothing TLS_RX -> TLS_TX setup.
//
// Probe caching: kernelKTLSSupportedCached() (basic ULP probe) and
// probeFullKTLSForSuiteCached() (per-suite RX+TX probe) avoid repeated loopback
// socket pairs.

//go:build linux

package tls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

const (
	SOL_TLS = 282
	TLS_TX  = 1
	TLS_RX  = 2

	TLS_1_3_VERSION = 0x0304

	TLS_CIPHER_AES_GCM_128       = 51
	TLS_CIPHER_AES_GCM_256       = 52
	TLS_CIPHER_CHACHA20_POLY1305 = 54
)

// cryptoInfoAESGCM128 corresponds to struct tls_crypto_info + tls12_crypto_info_aes_gcm_128.
type cryptoInfoAESGCM128 struct {
	Version    uint16
	CipherType uint16
	IV         [8]byte
	Key        [16]byte
	Salt       [4]byte
	RecSeq     [8]byte
}

// cryptoInfoAESGCM256 corresponds to struct tls12_crypto_info_aes_gcm_256.
type cryptoInfoAESGCM256 struct {
	Version    uint16
	CipherType uint16
	IV         [8]byte
	Key        [32]byte
	Salt       [4]byte
	RecSeq     [8]byte
}

// cryptoInfoChaCha20Poly1305 corresponds to struct tls12_crypto_info_chacha20_poly1305.
type cryptoInfoChaCha20Poly1305 struct {
	Version    uint16
	CipherType uint16
	IV         [12]byte
	Key        [32]byte
	Salt       [0]byte
	RecSeq     [8]byte
}

// Compile-time assertions: verify struct sizes match kernel ABI.
var (
	_ [40]byte = [unsafe.Sizeof(cryptoInfoAESGCM128{})]byte{}
	_ [56]byte = [unsafe.Sizeof(cryptoInfoAESGCM256{})]byte{}
	_ [56]byte = [unsafe.Sizeof(cryptoInfoChaCha20Poly1305{})]byte{}
)

// ErrKTLSPromotionFatal indicates that kTLS promotion failed after TLS_RX was
// already installed on the socket and the socket has been closed fail-closed.
// Callers must abort the connection rather than falling back to userspace TLS.
var ErrKTLSPromotionFatal = errors.New("ktls: fatal promotion error after TLS_RX commit; socket closed")

var (
	clientTrafficSecretPrefix = []byte("CLIENT_TRAFFIC_SECRET_0 ")
	serverTrafficSecretPrefix = []byte("SERVER_TRAFFIC_SECRET_0 ")
)

// KeyCapture implements io.Writer to capture TLS 1.3 traffic secrets from a
// TLS Config.KeyLogWriter (SSLKEYLOGFILE format) while preserving any chained
// writer. An optional callback supplied to NewKeyCapture fires synchronously
// once when SERVER_TRAFFIC_SECRET_0 is logged (before readClientFinished()).
type KeyCapture struct {
	mu                    sync.Mutex
	clientSecret          []byte
	serverSecret          []byte
	originalWriter        io.Writer // chain to original KeyLogWriter if set
	onServerTrafficSecret func()
	cleared               bool
}

// NewKeyCapture creates a KeyCapture whose optional onServerTrafficSecret hook
// is invoked synchronously at most once when SERVER_TRAFFIC_SECRET_0 is written.
func NewKeyCapture(onServerTrafficSecret func()) *KeyCapture {
	return &KeyCapture{
		onServerTrafficSecret: onServerTrafficSecret,
	}
}

// WrapKeyLogWriter chains prev behind kc so existing KeyLogWriter logging stays
// intact, and returns kc to assign to Config.KeyLogWriter.
func (kc *KeyCapture) WrapKeyLogWriter(prev io.Writer) io.Writer {
	if kc == nil {
		return prev
	}
	kc.mu.Lock()
	if prev != kc {
		kc.originalWriter = prev
	}
	kc.mu.Unlock()
	return kc
}

func decodeHexSecret(src []byte) ([]byte, bool) {
	if len(src) == 0 || len(src)%2 != 0 {
		return nil, false
	}
	dst := make([]byte, hex.DecodedLen(len(src)))
	n, err := hex.Decode(dst, src)
	if err != nil {
		zeroBytes(dst)
		return nil, false
	}
	return dst[:n], true
}

func (kc *KeyCapture) Write(p []byte) (int, error) {
	if kc == nil {
		return len(p), nil
	}
	var cb func()
	kc.mu.Lock()
	orig := kc.originalWriter
	if !kc.cleared {
		if bytes.HasPrefix(p, clientTrafficSecretPrefix) {
			parts := bytes.Fields(p)
			if len(parts) >= 3 {
				if secret, ok := decodeHexSecret(parts[2]); ok {
					zeroBytes(kc.clientSecret)
					kc.clientSecret = secret
				}
			}
		} else if bytes.HasPrefix(p, serverTrafficSecretPrefix) {
			parts := bytes.Fields(p)
			if len(parts) >= 3 {
				if secret, ok := decodeHexSecret(parts[2]); ok {
					zeroBytes(kc.serverSecret)
					kc.serverSecret = secret
					if kc.onServerTrafficSecret != nil {
						cb = kc.onServerTrafficSecret
						kc.onServerTrafficSecret = nil
					}
				}
			}
		}
	}
	kc.mu.Unlock()
	if cb != nil {
		cb()
	}
	if orig != nil {
		return orig.Write(p)
	}
	return len(p), nil
}

func (kc *KeyCapture) secrets() (clientSecret, serverSecret []byte) {
	if kc == nil {
		return nil, nil
	}
	kc.mu.Lock()
	defer kc.mu.Unlock()
	// Return copies because Clear() zeroes and drops the originals concurrently.
	return append([]byte(nil), kc.clientSecret...), append([]byte(nil), kc.serverSecret...)
}

// Clear zeroes and releases captured traffic secrets. It is nil-safe,
// thread-safe, and idempotent.
func (kc *KeyCapture) Clear() {
	if kc == nil {
		return
	}
	kc.mu.Lock()
	defer kc.mu.Unlock()
	kc.cleared = true
	zeroBytes(kc.clientSecret)
	zeroBytes(kc.serverSecret)
	kc.clientSecret = nil
	kc.serverSecret = nil
	kc.onServerTrafficSecret = nil
}

// setupKeyCapture clones the TLS config and installs a KeyLogWriter on the
// clone to capture traffic secrets for TLS 1.3 kTLS key derivation.
// When config is nil or XRAY_KTLS is disabled, no clone or capture is created.
func setupKeyCapture(config *tls.Config) (*tls.Config, *KeyCapture) {
	if config == nil || KTLSDisabled() {
		return config, nil
	}
	cloned := config.Clone()
	capture := NewKeyCapture(nil)
	cloned.KeyLogWriter = capture.WrapKeyLogWriter(cloned.KeyLogWriter)
	return cloned, capture
}

// deriveKeysFromCapture derives kTLS keys from TLS 1.3 traffic secrets
// captured via KeyLogWriter.
func deriveKeysFromCapture(capture *KeyCapture, cipherSuite uint16, isClient bool) (*tlsKeys, error) {
	clientSecret, serverSecret := capture.secrets()
	transferred := false
	defer func() {
		if !transferred {
			zeroBytes(clientSecret)
			zeroBytes(serverSecret)
		}
	}()
	if len(clientSecret) == 0 || len(serverSecret) == 0 {
		return nil, fmt.Errorf("traffic secrets not captured")
	}

	var hashFunc crypto.Hash
	var keyLen int
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		hashFunc = crypto.SHA256
		keyLen = 16
	case tls.TLS_AES_256_GCM_SHA384:
		hashFunc = crypto.SHA384
		keyLen = 32
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		hashFunc = crypto.SHA256
		keyLen = 32
	default:
		return nil, fmt.Errorf("unsupported TLS 1.3 cipher suite: 0x%04x", cipherSuite)
	}
	wantLen := hashFunc.Size()
	if len(clientSecret) != wantLen || len(serverSecret) != wantLen {
		return nil, fmt.Errorf("invalid traffic secret length for suite 0x%04x: client=%d server=%d want=%d",
			cipherSuite, len(clientSecret), len(serverSecret), wantLen)
	}

	var txSecret, rxSecret []byte
	if isClient {
		txSecret = clientSecret
		rxSecret = serverSecret
	} else {
		txSecret = serverSecret
		rxSecret = clientSecret
	}

	txKey, err := expandLabel(hashFunc, txSecret, "key", nil, keyLen)
	if err != nil {
		return nil, fmt.Errorf("HKDF-Expand-Label tx key: %w", err)
	}
	txIV, err := expandLabel(hashFunc, txSecret, "iv", nil, 12)
	if err != nil {
		zeroBytes(txKey)
		return nil, fmt.Errorf("HKDF-Expand-Label tx iv: %w", err)
	}
	rxKey, err := expandLabel(hashFunc, rxSecret, "key", nil, keyLen)
	if err != nil {
		zeroBytes(txKey)
		zeroBytes(txIV)
		return nil, fmt.Errorf("HKDF-Expand-Label rx key: %w", err)
	}
	rxIV, err := expandLabel(hashFunc, rxSecret, "iv", nil, 12)
	if err != nil {
		zeroBytes(txKey)
		zeroBytes(txIV)
		zeroBytes(rxKey)
		return nil, fmt.Errorf("HKDF-Expand-Label rx iv: %w", err)
	}

	transferred = true
	return &tlsKeys{
		txKey:    txKey,
		txIV:     txIV,
		rxKey:    rxKey,
		rxIV:     rxIV,
		txSecret: txSecret,
		rxSecret: rxSecret,
	}, nil
}

// TLSRecordState holds fail-closed post-handshake record state extracted from
// crypto/tls.Conn or github.com/xtls/reality.Conn prior to kTLS promotion.
type TLSRecordState struct {
	TxSeq            []byte
	RxSeq            []byte
	inTrafficSecret  []byte
	outTrafficSecret []byte
	inputReader      *bytes.Reader
}

func (s TLSRecordState) drainInput() []byte {
	if s.inputReader == nil {
		return nil
	}
	defer s.inputReader.Reset(nil)
	if s.inputReader.Len() == 0 {
		return nil
	}
	b, _ := io.ReadAll(s.inputReader)
	if len(b) == 0 {
		return nil
	}
	return b
}

type tlsRecordLayout struct {
	err                  error
	handshakeCompleteOff uintptr
	closeNotifySentOff   uintptr
	inErrOff             uintptr
	outErrOff            uintptr
	inSeqOff             uintptr
	outSeqOff            uintptr
	inputOff             uintptr
	rawInputOff          uintptr
	rawInputPtr          bool
	handOff              uintptr
	handPtr              bool
	hasSmallInput        bool
	smallInputOff        uintptr
	hasBuffering         bool
	bufferingOff         uintptr
	hasSendBuf           bool
	sendBufOff           uintptr
	inSecretOff          uintptr
	outSecretOff         uintptr
}

var (
	tlsRecordLayoutCache sync.Map // reflect.Type -> *tlsRecordLayout

	atomicBoolType    = reflect.TypeOf(atomic.Bool{})
	errorIfaceType    = reflect.TypeOf((*error)(nil)).Elem()
	seqArrayType      = reflect.TypeOf([8]byte{})
	bytesReaderType   = reflect.TypeOf(bytes.Reader{})
	bytesBufferType   = reflect.TypeOf(bytes.Buffer{})
	bytesBufferPtrTyp = reflect.TypeOf((*bytes.Buffer)(nil))
	boolType          = reflect.TypeOf(false)
	byteSliceType     = reflect.TypeOf([]byte(nil))
)

func getTLSRecordLayout(structType reflect.Type) *tlsRecordLayout {
	if cached, ok := tlsRecordLayoutCache.Load(structType); ok {
		return cached.(*tlsRecordLayout)
	}
	layout := computeTLSRecordLayout(structType)
	actual, _ := tlsRecordLayoutCache.LoadOrStore(structType, layout)
	return actual.(*tlsRecordLayout)
}

func directField(t reflect.Type, name string) (reflect.StructField, bool) {
	f, ok := t.FieldByName(name)
	return f, ok && len(f.Index) == 1
}

func computeTLSRecordLayout(t reflect.Type) *tlsRecordLayout {
	layout := &tlsRecordLayout{}
	hsField, ok := directField(t, "isHandshakeComplete")
	if !ok || hsField.Type != atomicBoolType {
		layout.err = fmt.Errorf("ktls: %s missing/invalid isHandshakeComplete field", t)
		return layout
	}
	layout.handshakeCompleteOff = hsField.Offset

	cnField, ok := directField(t, "closeNotifySent")
	if !ok || cnField.Type != boolType {
		layout.err = fmt.Errorf("ktls: %s missing/invalid closeNotifySent field", t)
		return layout
	}
	layout.closeNotifySentOff = cnField.Offset

	inField, ok := directField(t, "in")
	if !ok || inField.Type.Kind() != reflect.Struct {
		layout.err = fmt.Errorf("ktls: %s missing halfConn struct field in", t)
		return layout
	}
	outField, ok := directField(t, "out")
	if !ok || outField.Type.Kind() != reflect.Struct {
		layout.err = fmt.Errorf("ktls: %s missing halfConn struct field out", t)
		return layout
	}
	inErrField, ok := directField(inField.Type, "err")
	if !ok || inErrField.Type != errorIfaceType {
		layout.err = fmt.Errorf("ktls: %s invalid in.err field", t)
		return layout
	}
	outErrField, ok := directField(outField.Type, "err")
	if !ok || outErrField.Type != errorIfaceType {
		layout.err = fmt.Errorf("ktls: %s invalid out.err field", t)
		return layout
	}
	layout.inErrOff = inField.Offset + inErrField.Offset
	layout.outErrOff = outField.Offset + outErrField.Offset

	inSeqField, ok := directField(inField.Type, "seq")
	if !ok || inSeqField.Type != seqArrayType {
		layout.err = fmt.Errorf("ktls: %s invalid in.seq field", t)
		return layout
	}
	outSeqField, ok := directField(outField.Type, "seq")
	if !ok || outSeqField.Type != seqArrayType {
		layout.err = fmt.Errorf("ktls: %s invalid out.seq field", t)
		return layout
	}
	layout.inSeqOff = inField.Offset + inSeqField.Offset
	layout.outSeqOff = outField.Offset + outSeqField.Offset

	inTSField, ok := directField(inField.Type, "trafficSecret")
	if !ok || inTSField.Type != byteSliceType {
		layout.err = fmt.Errorf("ktls: %s missing/invalid in.trafficSecret field", t)
		return layout
	}
	layout.inSecretOff = inField.Offset + inTSField.Offset

	outTSField, ok := directField(outField.Type, "trafficSecret")
	if !ok || outTSField.Type != byteSliceType {
		layout.err = fmt.Errorf("ktls: %s missing/invalid out.trafficSecret field", t)
		return layout
	}
	layout.outSecretOff = outField.Offset + outTSField.Offset

	inputField, ok := directField(t, "input")
	if !ok || inputField.Type != bytesReaderType {
		layout.err = fmt.Errorf("ktls: %s missing/invalid input field", t)
		return layout
	}
	layout.inputOff = inputField.Offset

	rawInputField, ok := directField(t, "rawInput")
	if !ok {
		layout.err = fmt.Errorf("ktls: %s missing rawInput field", t)
		return layout
	}
	switch rawInputField.Type {
	case bytesBufferType:
		layout.rawInputPtr = false
	case bytesBufferPtrTyp:
		layout.rawInputPtr = true
	default:
		layout.err = fmt.Errorf("ktls: %s unexpected rawInput type %s", t, rawInputField.Type)
		return layout
	}
	layout.rawInputOff = rawInputField.Offset

	handField, ok := directField(t, "hand")
	if !ok {
		layout.err = fmt.Errorf("ktls: %s missing hand field", t)
		return layout
	}
	switch handField.Type {
	case bytesBufferType:
		layout.handPtr = false
	case bytesBufferPtrTyp:
		layout.handPtr = true
	default:
		layout.err = fmt.Errorf("ktls: %s unexpected hand type %s", t, handField.Type)
		return layout
	}
	layout.handOff = handField.Offset

	if siField, ok := directField(t, "smallInput"); ok {
		if siField.Type != bytesBufferPtrTyp {
			layout.err = fmt.Errorf("ktls: %s unexpected smallInput type %s", t, siField.Type)
			return layout
		}
		layout.hasSmallInput = true
		layout.smallInputOff = siField.Offset
	}
	if bufField, ok := directField(t, "buffering"); ok {
		if bufField.Type != boolType {
			layout.err = fmt.Errorf("ktls: %s unexpected buffering type %s", t, bufField.Type)
			return layout
		}
		layout.hasBuffering = true
		layout.bufferingOff = bufField.Offset
	}
	if sbField, ok := directField(t, "sendBuf"); ok {
		if sbField.Type != byteSliceType {
			layout.err = fmt.Errorf("ktls: %s unexpected sendBuf type %s", t, sbField.Type)
			return layout
		}
		layout.hasSendBuf = true
		layout.sendBufOff = sbField.Offset
	}

	return layout
}

// ExtractTLSRecordState inspects a post-handshake *tls.Conn or *reality.Conn
// and fails closed if layout assumptions fail or unread ciphertext/handshake/send
// bytes remain buffered.
//
// Concurrency precondition: callers MUST ensure no concurrent Read or Write is
// in flight on conn while ExtractTLSRecordState executes, because internal
// fields are inspected without acquiring conn's in/out mutexes.
func ExtractTLSRecordState(conn any) (TLSRecordState, error) {
	if conn == nil {
		return TLSRecordState{}, fmt.Errorf("ktls: nil TLS connection")
	}
	rv := reflect.ValueOf(conn)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return TLSRecordState{}, fmt.Errorf("ktls: expected pointer to TLS conn struct, got %T", conn)
	}

	layout := getTLSRecordLayout(rv.Elem().Type())
	if layout.err != nil {
		return TLSRecordState{}, layout.err
	}

	base := rv.UnsafePointer()

	if !(*atomic.Bool)(unsafe.Add(base, layout.handshakeCompleteOff)).Load() {
		return TLSRecordState{}, fmt.Errorf("ktls: TLS handshake not complete")
	}
	if inErr := *(*error)(unsafe.Add(base, layout.inErrOff)); inErr != nil {
		return TLSRecordState{}, fmt.Errorf("ktls: TLS in.err already set: %w", inErr)
	}
	if outErr := *(*error)(unsafe.Add(base, layout.outErrOff)); outErr != nil {
		return TLSRecordState{}, fmt.Errorf("ktls: TLS out.err already set: %w", outErr)
	}
	if *(*bool)(unsafe.Add(base, layout.closeNotifySentOff)) {
		return TLSRecordState{}, fmt.Errorf("ktls: TLS close_notify already sent")
	}

	var rawInputBuf *bytes.Buffer
	if layout.rawInputPtr {
		rawInputBuf = *(*(*bytes.Buffer))(unsafe.Add(base, layout.rawInputOff))
	} else {
		rawInputBuf = (*bytes.Buffer)(unsafe.Add(base, layout.rawInputOff))
	}
	if rawInputBuf != nil && rawInputBuf.Len() != 0 {
		return TLSRecordState{}, fmt.Errorf("ktls: unread ciphertext in rawInput (%d bytes)", rawInputBuf.Len())
	}

	if layout.hasSmallInput {
		smallInputBuf := *(*(*bytes.Buffer))(unsafe.Add(base, layout.smallInputOff))
		if smallInputBuf != nil && smallInputBuf.Len() != 0 {
			return TLSRecordState{}, fmt.Errorf("ktls: unread ciphertext in smallInput (%d bytes)", smallInputBuf.Len())
		}
	}

	var handBuf *bytes.Buffer
	if layout.handPtr {
		handBuf = *(*(*bytes.Buffer))(unsafe.Add(base, layout.handOff))
	} else {
		handBuf = (*bytes.Buffer)(unsafe.Add(base, layout.handOff))
	}
	if handBuf != nil && handBuf.Len() != 0 {
		return TLSRecordState{}, fmt.Errorf("ktls: unread bytes in hand buffer (%d bytes)", handBuf.Len())
	}

	if layout.hasBuffering && *(*bool)(unsafe.Add(base, layout.bufferingOff)) {
		return TLSRecordState{}, fmt.Errorf("ktls: TLS conn still has buffering=true")
	}
	if layout.hasSendBuf && len(*(*[]byte)(unsafe.Add(base, layout.sendBufOff))) != 0 {
		return TLSRecordState{}, fmt.Errorf("ktls: TLS conn has unsent sendBuf bytes")
	}

	rxSeqArr := (*[8]byte)(unsafe.Add(base, layout.inSeqOff))
	txSeqArr := (*[8]byte)(unsafe.Add(base, layout.outSeqOff))
	rxSeq := make([]byte, 8)
	txSeq := make([]byte, 8)
	copy(rxSeq, rxSeqArr[:])
	copy(txSeq, txSeqArr[:])

	var inSecret, outSecret []byte
	if s := *(*[]byte)(unsafe.Add(base, layout.inSecretOff)); len(s) > 0 {
		inSecret = append([]byte(nil), s...)
	}
	if s := *(*[]byte)(unsafe.Add(base, layout.outSecretOff)); len(s) > 0 {
		outSecret = append([]byte(nil), s...)
	}

	return TLSRecordState{
		TxSeq:            txSeq,
		RxSeq:            rxSeq,
		inTrafficSecret:  inSecret,
		outTrafficSecret: outSecret,
		inputReader:      (*bytes.Reader)(unsafe.Add(base, layout.inputOff)),
	}, nil
}

// KTLSState tracks the kTLS state for a connection.
// Values must remain trivially copyable (no embedded mutexes).
type KTLSState struct {
	Enabled          bool
	TxReady          bool
	RxReady          bool
	tcpConn          *net.TCPConn
	keyUpdateHandler *KTLSKeyUpdateHandler
}

// TCPConn returns the underlying *net.TCPConn owned by this kTLS state, or nil.
func (s *KTLSState) TCPConn() *net.TCPConn {
	if s == nil {
		return nil
	}
	return s.tcpConn
}

// Read reads decrypted application data from the kTLS socket, pumping TLS 1.3
// control records on EIO / EKEYEXPIRED under rxMu.
func (s *KTLSState) Read(b []byte) (int, error) {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return 0, net.ErrClosed
	}
	return s.readWith(b, s.tcpConn.Read)
}

func (s *KTLSState) readWith(b []byte, readConn func([]byte) (int, error)) (int, error) {
	h := s.keyUpdateHandler
	h.rxMu.Lock()
	defer h.rxMu.Unlock()

	if h.closed.Load() || h.rxBroken.Load() {
		return 0, net.ErrClosed
	}
	if h.rxEOF.Load() {
		return 0, io.EOF
	}

	if len(h.pendingPlaintext) > 0 {
		if len(b) == 0 {
			return 0, nil
		}
		n := copy(b, h.pendingPlaintext)
		if n == len(h.pendingPlaintext) {
			zeroBytes(h.pendingPlaintext)
			h.pendingPlaintext = nil
		} else {
			copy(h.pendingPlaintext, h.pendingPlaintext[n:])
			tailStart := len(h.pendingPlaintext) - n
			zeroBytes(h.pendingPlaintext[tailStart:])
			h.pendingPlaintext = h.pendingPlaintext[:tailStart]
		}
		return n, nil
	}

	for range maxConsecutiveControlRecords {
		if h.closed.Load() || h.rxBroken.Load() {
			return 0, net.ErrClosed
		}
		if h.rxEOF.Load() {
			return 0, io.EOF
		}
		if len(h.handBuf) > 0 {
			cn, cerr := h.handleControlRecordLocked(b)
			if cerr != nil {
				return 0, cerr
			}
			if cn > 0 || (len(b) == 0 && len(h.pendingPlaintext) > 0) {
				return cn, nil
			}
			continue
		}

		n, err := readConn(b)
		if err == nil {
			return n, nil
		}
		if isEIO(err) || isKeyExpired(err) {
			if n > 0 {
				return n, nil
			}
			cn, cerr := h.handleControlRecordLocked(b)
			if cerr != nil {
				return 0, cerr
			}
			if cn > 0 || (len(b) == 0 && len(h.pendingPlaintext) > 0) {
				return cn, nil
			}
			continue
		}
		if errors.Is(err, unix.EBADMSG) || errors.Is(err, unix.EMSGSIZE) {
			h.clearHandBuf()
			h.failClosed()
		}
		return n, err
	}

	h.clearHandBuf()
	h.failClosed()
	return 0, fmt.Errorf("ktls: exceeded %d consecutive control records", maxConsecutiveControlRecords)
}

// getTXRecSeq queries the kernel's exact TLS_TX 64-bit record sequence number
// via getsockopt(SOL_TLS, TLS_TX) and immediately zeroes the returned crypto
// info struct containing live TX key and IV material. Caller MUST hold h.txMu.
func (h *KTLSKeyUpdateHandler) getTXRecSeq() (uint64, error) {
	if h.getTXRecSeqFn != nil {
		return h.getTXRecSeqFn()
	}
	if h.rawConn == nil {
		return 0, fmt.Errorf("ktls: nil rawConn")
	}
	var (
		seq    uint64
		optErr error
	)
	if err := h.rawConn.Control(func(fd uintptr) {
		seq, optErr = readKTLSTXRecSeqFD(int(fd), h.cipherSuiteID)
	}); err != nil {
		return 0, err
	}
	return seq, optErr
}

func (h *KTLSKeyUpdateHandler) recordPartialWriteLocked(n int64) uint64 {
	if n <= 0 {
		return h.writeRecords.Load()
	}
	records := uint64(n-1)/maxRecordPayload + 1
	total := h.writeRecords.Add(records)
	h.txUnreconciledBytes += uint64(n)
	return total
}

func (h *KTLSKeyUpdateHandler) reconcileTXRecSeqLocked(total uint64) uint64 {
	if total < keyUpdateThreshold && h.txUnreconciledBytes >= keyUpdateThreshold-total {
		h.txUnreconciledBytes = 0
		if kernelSeq, qerr := h.getTXRecSeq(); qerr == nil && kernelSeq > total {
			h.writeRecords.Store(kernelSeq)
			total = kernelSeq
		}
	}
	return total
}

func (s *KTLSState) rotateTXForThresholdLocked(total uint64) error {
	h := s.keyUpdateHandler
	h.writeRecords.Store(0)
	h.txUnreconciledBytes = 0
	wireSent, rerr := h.rotateTXLocked()
	if rerr == nil {
		return nil
	}
	if wireSent {
		xerrors.LogError(context.Background(), "ktls: TX key rotation failed after wire KeyUpdate, closing connection: ", rerr)
		if h.closeConn == nil && s.tcpConn != nil {
			_ = s.tcpConn.Close()
		}
		return rerr
	}
	h.writeRecords.Add(total)
	if h.rotationFailures.Add(1) >= maxRotationFailures {
		h.failClosed()
		xerrors.LogError(context.Background(), "ktls: TX key rotation failed ", maxRotationFailures, " times, closing connection: ", rerr)
		if h.closeConn == nil && s.tcpConn != nil {
			if cerr := s.tcpConn.Close(); cerr != nil {
				xerrors.LogWarning(context.Background(), "ktls: failed to close connection after key exhaustion: ", cerr)
			}
		}
		return rerr
	}
	xerrors.LogWarning(context.Background(), "ktls: TX key rotation failed: ", rerr)
	return nil
}

func (s *KTLSState) beforeWriteLocked(checkThreshold bool) (bool, error) {
	h := s.keyUpdateHandler
	if err := h.flushPendingTXKeyUpdateLocked(false); err != nil {
		return false, err
	}
	if !checkThreshold {
		return false, nil
	}
	total := h.reconcileTXRecSeqLocked(h.writeRecords.Load())
	if total < keyUpdateThreshold {
		return false, nil
	}
	if err := s.rotateTXForThresholdLocked(total); err != nil {
		return true, err
	}
	return h.writeRecords.Load() >= keyUpdateThreshold, nil
}

// afterWriteLocked accounts written plaintext bytes toward keyUpdateThreshold,
// periodically reconciles against the kernel's exact TLS_TX rec_seq, and runs
// inline proactive TX KeyUpdate when reached. Caller MUST hold h.txMu.
func (s *KTLSState) afterWriteLocked(n int64, skipRotate bool) error {
	h := s.keyUpdateHandler
	if n <= 0 || h == nil || h.IsClosed() || h.txBroken.Load() {
		return nil
	}
	total := h.recordPartialWriteLocked(n)
	if skipRotate {
		return nil
	}
	total = h.reconcileTXRecSeqLocked(total)
	if total < keyUpdateThreshold {
		return nil
	}
	return s.rotateTXForThresholdLocked(total)
}

// Write writes plaintext data to the kTLS socket serialized under txMu and
// applies post-write record accounting and proactive TX KeyUpdate.
func (s *KTLSState) Write(b []byte) (int, error) {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return 0, net.ErrClosed
	}
	h := s.keyUpdateHandler
	h.txMu.Lock()
	defer h.txMu.Unlock()

	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
		return 0, net.ErrClosed
	}
	skipRotate, err := s.beforeWriteLocked(len(b) > 0)
	if err != nil {
		return 0, err
	}

	n, err := s.tcpConn.Write(b)
	if err == nil && n > 0 {
		if rerr := s.afterWriteLocked(int64(n), skipRotate); rerr != nil {
			return n, rerr
		}
	} else if n > 0 && !h.IsClosed() {
		h.recordPartialWriteLocked(int64(n))
	}
	return n, err
}

// WriteMultiBuffer writes mb to the kTLS socket using writev(2) under a single
// txMu acquisition, avoiding intermediate 16 KiB scratch coalescing copies.
func (s *KTLSState) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)

	var nonEmpty int
	var single *buf.Buffer
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		nonEmpty++
		single = b
	}
	if nonEmpty == 0 {
		return nil
	}
	if nonEmpty == 1 {
		return buf.WriteAllBytes(s, single.Bytes(), nil)
	}
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return net.ErrClosed
	}

	h := s.keyUpdateHandler
	h.txMu.Lock()
	defer h.txMu.Unlock()

	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
		return net.ErrClosed
	}
	skipRotate, err := s.beforeWriteLocked(true)
	if err != nil {
		return err
	}

	txBufs := h.txBufs[:0]
	var remaining int64
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		bs := b.Bytes()
		remaining += int64(len(bs))
		txBufs = append(txBufs, bs)
	}
	nb := net.Buffers(txBufs)
	var written int64
	var werr error
	for remaining > 0 {
		var n int64
		n, werr = nb.WriteTo(s.tcpConn)
		written += n
		remaining -= n
		if werr != nil {
			break
		}
	}
	clear(txBufs)
	h.txBufs = txBufs[:0]

	if werr == nil && written > 0 {
		if rerr := s.afterWriteLocked(written, skipRotate); rerr != nil {
			return rerr
		}
	} else if written > 0 && !h.IsClosed() {
		h.recordPartialWriteLocked(written)
	}
	return werr
}

// ReadMultiBuffer reads decrypted application data from the kTLS socket into
// pooled buffers using adaptive 1..8 x 8 KiB readv(2) under rxMu.
func (s *KTLSState) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return nil, net.ErrClosed
	}
	h := s.keyUpdateHandler
	h.rxMu.Lock()
	defer h.rxMu.Unlock()

	if h.closed.Load() || h.rxBroken.Load() {
		return nil, net.ErrClosed
	}
	if h.rxEOF.Load() {
		return nil, io.EOF
	}

	if len(h.pendingPlaintext) > 0 {
		src := h.pendingPlaintext
		var mb buf.MultiBuffer
		for len(src) > 0 {
			b := buf.New()
			chunk := min(len(src), buf.Size)
			copy(b.ExtendNoClear(int32(chunk)), src[:chunk])
			src = src[chunk:]
			mb = append(mb, b)
		}
		zeroBytes(h.pendingPlaintext)
		h.pendingPlaintext = nil
		return mb, nil
	}

	for range maxConsecutiveControlRecords {
		if h.closed.Load() || h.rxBroken.Load() {
			return nil, net.ErrClosed
		}
		if h.rxEOF.Load() {
			return nil, io.EOF
		}
		if len(h.handBuf) > 0 {
			b := buf.New()
			cn, cerr := h.handleControlRecordLocked(b.ExtendNoClear(buf.Size))
			if cerr != nil {
				b.Release()
				return nil, cerr
			}
			if cn > 0 {
				b.Resize(0, int32(cn))
				return buf.MultiBuffer{b}, nil
			}
			b.Release()
			continue
		}

		nWant := int(h.rxAlloc)
		if nWant < 1 || h.rawConn == nil {
			nWant = 1
		} else if nWant > len(h.rxIovecs) {
			nWant = len(h.rxIovecs)
		}

		if nWant == 1 {
			b := buf.New()
			n, err := s.tcpConn.Read(b.BytesRange(0, 0)[:buf.Size])
			if err == nil {
				if n == 0 {
					b.Release()
					if len(h.handBuf) > 0 {
						h.clearHandBuf()
						h.failClosed()
						return nil, io.ErrUnexpectedEOF
					}
					h.rxEOF.Store(true)
					return nil, io.EOF
				}
				b.ExtendNoClear(int32(n))
				if n == buf.Size && h.rawConn != nil {
					h.rxAlloc = 2
				}
				return buf.MultiBuffer{b}, nil
			}
			if isEIO(err) || isKeyExpired(err) {
				if n > 0 {
					b.ExtendNoClear(int32(n))
					return buf.MultiBuffer{b}, nil
				}
				b.Release()
				pb := buf.New()
				cn, cerr := h.handleControlRecordLocked(pb.ExtendNoClear(buf.Size))
				if cerr != nil {
					pb.Release()
					return nil, cerr
				}
				if cn > 0 {
					pb.Resize(0, int32(cn))
					return buf.MultiBuffer{pb}, nil
				}
				pb.Release()
				continue
			}
			if errors.Is(err, io.EOF) {
				if n > 0 {
					b.ExtendNoClear(int32(n))
					return buf.MultiBuffer{b}, nil
				}
				b.Release()
				if len(h.handBuf) > 0 {
					h.clearHandBuf()
					h.failClosed()
					return nil, io.ErrUnexpectedEOF
				}
				h.rxEOF.Store(true)
				return nil, io.EOF
			}
			if errors.Is(err, unix.EBADMSG) || errors.Is(err, unix.EMSGSIZE) {
				h.clearHandBuf()
				h.failClosed()
			}
			if n > 0 {
				b.ExtendNoClear(int32(n))
				return buf.MultiBuffer{b}, err
			}
			b.Release()
			return nil, err
		}

		var bufs [8]*buf.Buffer
		for i := range nWant {
			b := buf.New()
			bufs[i] = b
			raw := b.BytesRange(0, 0)[:buf.Size]
			h.rxIovecs[i] = syscall.Iovec{Base: &raw[0]}
			h.rxIovecs[i].SetLen(buf.Size)
		}

		var nBytes int32
		var readErr error
		err := h.rawConn.Read(func(fd uintptr) bool {
			for {
				n, _, e := syscall.Syscall(syscall.SYS_READV, fd, uintptr(unsafe.Pointer(&h.rxIovecs[0])), uintptr(nWant))
				if e == 0 {
					nBytes = int32(n)
					return true
				}
				if e == syscall.EINTR {
					continue
				}
				if e == syscall.EAGAIN || e == syscall.EWOULDBLOCK {
					return false
				}
				readErr = e
				return true
			}
		})
		for i := range nWant {
			h.rxIovecs[i].Base = nil
		}

		if err != nil || readErr != nil {
			for i := range nWant {
				bufs[i].Release()
			}
			rerr := err
			if rerr == nil {
				rerr = readErr
			}
			if isEIO(rerr) || isKeyExpired(rerr) {
				pb := buf.New()
				cn, cerr := h.handleControlRecordLocked(pb.ExtendNoClear(buf.Size))
				if cerr != nil {
					pb.Release()
					return nil, cerr
				}
				if cn > 0 {
					pb.Resize(0, int32(cn))
					return buf.MultiBuffer{pb}, nil
				}
				pb.Release()
				continue
			}
			if errors.Is(rerr, unix.EBADMSG) || errors.Is(rerr, unix.EMSGSIZE) {
				h.clearHandBuf()
				h.failClosed()
			}
			return nil, rerr
		}

		if nBytes == 0 {
			for i := range nWant {
				bufs[i].Release()
			}
			if len(h.handBuf) > 0 {
				h.clearHandBuf()
				h.failClosed()
				return nil, io.ErrUnexpectedEOF
			}
			h.rxEOF.Store(true)
			return nil, io.EOF
		}

		nBuf := 0
		for nBuf < nWant && nBytes > 0 {
			chunk := min(nBytes, buf.Size)
			bufs[nBuf].ExtendNoClear(chunk)
			nBytes -= chunk
			nBuf++
		}
		for i := nBuf; i < nWant; i++ {
			bufs[i].Release()
		}
		if nBuf >= nWant {
			h.rxAlloc = uint32(min(8, nWant*2))
		} else {
			h.rxAlloc = uint32(max(1, nBuf))
		}
		mb := make(buf.MultiBuffer, nBuf)
		copy(mb, bufs[:nBuf])
		return mb, nil
	}

	h.clearHandBuf()
	h.failClosed()
	return nil, fmt.Errorf("ktls: exceeded %d consecutive control records", maxConsecutiveControlRecords)
}

// WithTXLock executes fn while holding the per-connection kTLS TX mutex so
// bounded zero-copy splice(2) operations (e.g. tcpConn.ReadFrom) serialize
// cleanly with TX KeyUpdate and close_notify. For n > 0 bytes written, record
// accounting and inline proactive TX KeyUpdate run under the same txMu.
func (s *KTLSState) WithTXLock(fn func(tcpConn *net.TCPConn) (int64, error)) (int64, error) {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return 0, net.ErrClosed
	}
	h := s.keyUpdateHandler
	h.txMu.Lock()
	defer h.txMu.Unlock()

	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
		return 0, net.ErrClosed
	}
	if fn == nil {
		return 0, nil
	}
	skipRotate, err := s.beforeWriteLocked(true)
	if err != nil {
		return 0, err
	}

	n, err := fn(s.tcpConn)
	if err == nil && n > 0 {
		if rerr := s.afterWriteLocked(n, skipRotate); rerr != nil {
			return n, rerr
		}
	} else if n > 0 && !h.IsClosed() {
		h.recordPartialWriteLocked(n)
	}
	return n, err
}

// CloseWrite half-closes the write direction of the kTLS socket. Unless
// suppressCloseNotify is true, it sends a TLS close_notify alert serialized
// under txMu before calling tcpConn.CloseWrite().
func (s *KTLSState) CloseWrite(suppressCloseNotify bool) error {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return net.ErrClosed
	}
	h := s.keyUpdateHandler
	h.txMu.Lock()
	defer h.txMu.Unlock()

	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
		return net.ErrClosed
	}
	h.txHalfClosed.Store(true)
	h.txKeyUpdatePending.Store(false)

	var alertErr error
	if !suppressCloseNotify {
		if err := s.tcpConn.SetWriteDeadline(time.Now().Add(tlsCloseTimeout)); err == nil || h.sendRecordFn != nil {
			alert := [2]byte{alertLevelWarning, alertCloseNotify}
			_, alertErr = h.sendRecord(recordTypeAlert, alert[:])
		} else {
			alertErr = err
		}
	}
	closeErr := s.tcpConn.CloseWrite()
	if alertErr != nil {
		return alertErr
	}
	return closeErr
}

// Close marks the kTLS state closed, optionally sends a best-effort TLS
// close_notify alert if TX is idle and unbroken (without blocking concurrent
// writers), closes the underlying TCP socket, and zeroes all session secrets.
func (s *KTLSState) Close(suppressCloseNotify bool) error {
	if s == nil {
		return nil
	}
	h := s.keyUpdateHandler
	if h != nil {
		firstClose := !h.closed.Swap(true)
		h.txKeyUpdatePending.Store(false)
		if firstClose && !suppressCloseNotify && h.txMu.TryLock() {
			wasBroken := h.txBroken.Swap(true)
			wasHalfClosed := h.txHalfClosed.Swap(true)
			h.txKeyUpdatePending.Store(false)
			if !wasBroken && !wasHalfClosed {
				alert := [2]byte{alertLevelWarning, alertCloseNotify}
				if h.sendRecordFn != nil {
					_, _ = h.sendRecord(recordTypeAlert, alert[:])
				} else if h.rawConn != nil {
					_, _ = h.sendRecordMode(recordTypeAlert, alert[:], true)
				}
			}
			h.txMu.Unlock()
		}
	}
	var err error
	if s.tcpConn != nil {
		err = s.tcpConn.Close()
	}
	if h != nil {
		h.Close()
	}
	return err
}

func installKTLSDirections(setULP, setRX, setTX func() error) (rxInstalled bool, err error) {
	if err := setULP(); err != nil {
		return false, err
	}
	if err := setRX(); err != nil {
		return false, err
	}
	if err := setTX(); err != nil {
		return true, err
	}
	return true, nil
}

// TryEnableKTLS attempts to enable bidirectional TLS 1.3 kernel TLS offload.
// Pre-promotion failures (kernel unsupported, buffered rawInput, or TLS_RX
// setup error) return (KTLSState{}, nil) so callers degrade to userspace TLS.
// Post-TLS_RX failures close the socket fail-closed and return an error
// wrapping ErrKTLSPromotionFatal.
func TryEnableKTLS(conn *Conn) (KTLSState, error) {
	if conn == nil || conn.Conn == nil {
		return KTLSState{}, nil
	}
	state, err := conn.promoteKTLS()
	if err != nil {
		return KTLSState{}, err
	}
	if state == nil {
		return KTLSState{}, nil
	}
	return *state, nil
}

func enableKTLS(conn *Conn) (*KTLSState, error) {
	if conn == nil || conn.Conn == nil {
		return nil, nil
	}
	if conn.capture != nil {
		defer conn.capture.Clear()
	}
	cs := conn.ConnectionState()
	if !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 || conn.capture == nil {
		return nil, nil
	}
	return PromoteTLS13Conn(conn.Conn, conn.NetConn(), cs.CipherSuite, conn.isClient, conn.capture)
}

// PromoteTLS13Conn promotes a completed TLS 1.3 *crypto/tls.Conn or
// *github.com/xtls/reality.Conn to all-or-nothing bidirectional kernel TLS
// (TLS_RX then TLS_TX). capture is always cleared before returning.
//
// Pre-promotion rejections (disabled via XRAY_KTLS, unsupported suite/kernel,
// non-TCP/unconsumed wrapper, incomplete handshake, buffered ciphertext, diverged
// traffic secret, or TCP_ULP/TLS_RX error) return (nil, nil) so the caller can
// continue safely in userspace TLS.
//
// If TLS_RX was already installed and a subsequent step fails, the socket is
// closed fail-closed and the returned error wraps ErrKTLSPromotionFatal.
func PromoteTLS13Conn(tlsConn any, rawConn net.Conn, cipherSuite uint16, isClient bool, capture *KeyCapture) (*KTLSState, error) {
	if capture != nil {
		defer capture.Clear()
	}
	if tlsConn == nil || capture == nil || KTLSDisabled() {
		return nil, nil
	}
	if !isKTLSCipherSuiteSupported(cipherSuite) {
		return nil, nil
	}
	tcpConn, ok := UnwrapTCPConn(rawConn)
	if !ok {
		return nil, nil
	}
	if !kernelKTLSSupportedCached() || !probeFullKTLSForSuiteCached(TLS_1_3_VERSION, cipherSuite) {
		return nil, nil
	}

	keys, err := deriveKeysFromCapture(capture, cipherSuite, isClient)
	if err != nil {
		return nil, nil
	}
	defer keys.zero()

	recState, err := ExtractTLSRecordState(tlsConn)
	if err != nil {
		xerrors.LogDebug(context.Background(), "ktls: record state check failed, staying in userspace: ", err)
		return nil, nil
	}
	defer func() {
		zeroBytes(recState.inTrafficSecret)
		zeroBytes(recState.outTrafficSecret)
	}()

	// Reject promotion if peer rotated keys before promotion (capture holds generation-0 secrets).
	if subtle.ConstantTimeCompare(recState.inTrafficSecret, keys.rxSecret) != 1 {
		xerrors.LogDebug(context.Background(), "ktls: rx traffic secret diverged from captured secret, staying in userspace")
		return nil, nil
	}
	if subtle.ConstantTimeCompare(recState.outTrafficSecret, keys.txSecret) != 1 {
		xerrors.LogDebug(context.Background(), "ktls: tx traffic secret diverged from captured secret, staying in userspace")
		return nil, nil
	}

	sc, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, nil
	}

	var rxInstalled bool
	var installErr error
	if controlErr := sc.Control(func(fd uintptr) {
		intFD := int(fd)
		rxInstalled, installErr = installKTLSDirections(
			func() error {
				return syscall.SetsockoptString(intFD, syscall.SOL_TCP, unix.TCP_ULP, "tls")
			},
			func() error {
				return setKTLSCryptoInfo(intFD, TLS_RX, TLS_1_3_VERSION, cipherSuite, keys.rxKey, keys.rxIV, recState.RxSeq)
			},
			func() error {
				return setKTLSCryptoInfo(intFD, TLS_TX, TLS_1_3_VERSION, cipherSuite, keys.txKey, keys.txIV, recState.TxSeq)
			},
		)
	}); controlErr != nil {
		if rxInstalled {
			_ = tcpConn.Close()
			return nil, fmt.Errorf("%w: SyscallConn control failed: %w", ErrKTLSPromotionFatal, controlErr)
		}
		return nil, nil
	}

	if installErr != nil {
		if rxInstalled {
			_ = tcpConn.Close()
			xerrors.LogError(context.Background(), "ktls: TLS_TX setup failed after TLS_RX succeeded; closing socket: ", installErr)
			return nil, fmt.Errorf("%w: TLS_TX setup failed: %w", ErrKTLSPromotionFatal, installErr)
		}
		xerrors.LogWarning(context.Background(), "ktls: setup failed before TLS_RX commit (staying in userspace): ", installErr)
		return nil, nil
	}

	// Only drain post-handshake buffered plaintext after BOTH TLS_RX and TLS_TX succeed.
	drained := recState.drainInput()

	handler := newKTLSKeyUpdateHandler(sc, cipherSuite, isClient, keys.rxSecret, keys.txSecret)
	if handler == nil {
		_ = tcpConn.Close()
		zeroBytes(drained)
		return nil, fmt.Errorf("%w: failed to initialize key update handler for suite 0x%04x", ErrKTLSPromotionFatal, cipherSuite)
	}
	handler.pendingPlaintext = drained
	handler.closeConn = tcpConn.Close
	if len(recState.TxSeq) == 8 {
		handler.writeRecords.Store(binary.BigEndian.Uint64(recState.TxSeq))
	}

	return &KTLSState{
		Enabled:          true,
		TxReady:          true,
		RxReady:          true,
		tcpConn:          tcpConn,
		keyUpdateHandler: handler,
	}, nil
}

var (
	ktlsSupportOnce sync.Once
	ktlsSupportOK   atomic.Bool
	ktlsProbeCache  sync.Map
)

func kernelKTLSSupportedCached() bool {
	ktlsSupportOnce.Do(func() {
		ktlsSupportOK.Store(KTLSSupported())
	})
	return ktlsSupportOK.Load()
}

// KTLSSupportedCached reports whether kernel TLS is available on this host,
// caching the loopback TCP_ULP probe after the first call.
func KTLSSupportedCached() bool {
	return kernelKTLSSupportedCached()
}

type ktlsProbeResult struct {
	once sync.Once
	ok   bool
}

func probeFullKTLSForSuiteCached(version uint16, cipherSuite uint16) bool {
	key := uint32(version)<<16 | uint32(cipherSuite)
	v, _ := ktlsProbeCache.LoadOrStore(key, &ktlsProbeResult{})
	entry := v.(*ktlsProbeResult)
	entry.once.Do(func() {
		entry.ok = probeFullKTLSForSuite(version, cipherSuite)
	})
	return entry.ok
}

func dialLoopbackTCPPair(timeout time.Duration) (client, server *net.TCPConn, ok bool) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: 0,
	})
	if err != nil {
		return nil, nil, false
	}
	defer ln.Close()
	_ = ln.SetDeadline(time.Now().Add(timeout))

	done := make(chan struct{})
	serverConnCh := make(chan *net.TCPConn)
	serverErrCh := make(chan error, 1)
	go func() {
		c, err := ln.AcceptTCP()
		if err != nil {
			serverErrCh <- err
			return
		}
		select {
		case serverConnCh <- c:
		case <-done:
			_ = c.Close()
		}
	}()

	d := net.Dialer{Timeout: timeout}
	rawClient, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		close(done)
		return nil, nil, false
	}
	client = rawClient.(*net.TCPConn)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case server = <-serverConnCh:
		return client, server, true
	case <-serverErrCh:
		close(done)
		_ = client.Close()
		return nil, nil, false
	case <-timer.C:
		close(done)
		_ = client.Close()
		return nil, nil, false
	}
}

func probeFullKTLSForSuite(version uint16, cipherSuite uint16) bool {
	keyLen, ok := ktlsKeyLen(cipherSuite)
	if !ok || version != TLS_1_3_VERSION {
		return false
	}

	client, server, ok := dialLoopbackTCPPair(500 * time.Millisecond)
	if !ok {
		return false
	}
	defer client.Close()
	defer server.Close()

	rawConn, err := client.SyscallConn()
	if err != nil {
		return false
	}

	var rxInstalled bool
	var probeErr error
	if err := rawConn.Control(func(fd uintptr) {
		intFD := int(fd)
		key := make([]byte, keyLen)
		iv := make([]byte, 12)
		seq := make([]byte, 8)
		rxInstalled, probeErr = installKTLSDirections(
			func() error {
				return syscall.SetsockoptString(intFD, syscall.SOL_TCP, unix.TCP_ULP, "tls")
			},
			func() error {
				return setKTLSCryptoInfo(intFD, TLS_RX, version, cipherSuite, key, iv, seq)
			},
			func() error {
				return setKTLSCryptoInfo(intFD, TLS_TX, version, cipherSuite, key, iv, seq)
			},
		)
	}); err != nil {
		return false
	}

	return rxInstalled && probeErr == nil
}

func ktlsKeyLen(cipherSuite uint16) (int, bool) {
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		return 16, true
	case tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256:
		return 32, true
	default:
		return 0, false
	}
}

// tlsKeys contains the extracted TLS session keys.
type tlsKeys struct {
	txKey, txIV        []byte
	rxKey, rxIV        []byte
	txSecret, rxSecret []byte // TLS 1.3 traffic secrets for KeyUpdate derivation
}

// zero overwrites all key material.
func (k *tlsKeys) zero() {
	zeroBytes(k.txKey)
	zeroBytes(k.txIV)
	zeroBytes(k.rxKey)
	zeroBytes(k.rxIV)
	zeroBytes(k.txSecret)
	zeroBytes(k.rxSecret)
}

// setKTLSSockopt performs the setsockopt syscall for kTLS crypto info.
func setKTLSSockopt(fd int, direction int, info unsafe.Pointer, size uintptr) error {
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(SOL_TLS),
		uintptr(direction),
		uintptr(info),
		size,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// getKTLSSockopt performs getsockopt(SOL_TLS, direction) into buf and returns
// the kernel-populated byte length.
func getKTLSSockopt(fd int, direction int, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, fmt.Errorf("ktls: empty getsockopt buffer")
	}
	optlen := uint32(len(buf))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(SOL_TLS),
		uintptr(direction),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&optlen)),
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(optlen), nil
}

func ktlsTXCryptoInfoSpec(cipherSuite uint16) (expectedSize int, expectedCipher uint16, err error) {
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		return int(unsafe.Sizeof(cryptoInfoAESGCM128{})), TLS_CIPHER_AES_GCM_128, nil
	case tls.TLS_AES_256_GCM_SHA384:
		return int(unsafe.Sizeof(cryptoInfoAESGCM256{})), TLS_CIPHER_AES_GCM_256, nil
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return int(unsafe.Sizeof(cryptoInfoChaCha20Poly1305{})), TLS_CIPHER_CHACHA20_POLY1305, nil
	default:
		return 0, 0, fmt.Errorf("ktls: unsupported cipher suite for TX rec_seq query: 0x%04x", cipherSuite)
	}
}

func parseKTLSTXRecSeq(buf []byte, n, expectedSize int, expectedCipher uint16) (uint64, error) {
	if n != expectedSize {
		return 0, fmt.Errorf("ktls: unexpected getsockopt(TLS_TX) length: got %d, want %d", n, expectedSize)
	}
	ver := binary.NativeEndian.Uint16(buf[0:2])
	ct := binary.NativeEndian.Uint16(buf[2:4])
	if ver != TLS_1_3_VERSION || ct != expectedCipher {
		return 0, fmt.Errorf("ktls: unexpected getsockopt(TLS_TX) header: version=0x%04x cipher=%d", ver, ct)
	}
	return binary.BigEndian.Uint64(buf[expectedSize-8 : expectedSize]), nil
}

// readKTLSTXRecSeqFD queries getsockopt(SOL_TLS, TLS_TX) directly on fd into a
// stack scratch buffer and zeroes all live TX key and IV bytes before returning.
func readKTLSTXRecSeqFD(fd int, cipherSuite uint16) (uint64, error) {
	expectedSize, expectedCipher, err := ktlsTXCryptoInfoSpec(cipherSuite)
	if err != nil {
		return 0, err
	}
	var scratch [64]byte
	buf := scratch[:expectedSize]
	n, err := getKTLSSockopt(fd, TLS_TX, buf)
	var seq uint64
	if err == nil {
		seq, err = parseKTLSTXRecSeq(buf, n, expectedSize, expectedCipher)
	}
	zeroBytes(scratch[:])
	return seq, err
}

// readKTLSTXRecSeq invokes getsockoptFn to read struct tls12_crypto_info_* for
// cipherSuite, extracts its big-endian 8-byte rec_seq, and zeroes the scratch
// buffer before returning.
func readKTLSTXRecSeq(cipherSuite uint16, getsockoptFn func(buf []byte) (int, error)) (uint64, error) {
	expectedSize, expectedCipher, err := ktlsTXCryptoInfoSpec(cipherSuite)
	if err != nil {
		return 0, err
	}

	var scratch [64]byte
	buf := scratch[:expectedSize]
	defer zeroBytes(scratch[:])

	n, err := getsockoptFn(buf)
	if err != nil {
		return 0, err
	}
	return parseKTLSTXRecSeq(buf, n, expectedSize, expectedCipher)
}

// setKTLSCryptoInfo configures kTLS for one direction (TX or RX).
func setKTLSCryptoInfo(fd int, direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error {
	if len(iv) != 12 {
		return fmt.Errorf("invalid IV length for TLS 1.3 kTLS: %d", len(iv))
	}
	if seq != nil && len(seq) != 8 {
		return fmt.Errorf("invalid RecSeq length for TLS 1.3 kTLS: %d", len(seq))
	}

	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		if len(key) != 16 {
			return fmt.Errorf("invalid key length for AES-128-GCM: %d", len(key))
		}
		info := cryptoInfoAESGCM128{
			Version:    version,
			CipherType: TLS_CIPHER_AES_GCM_128,
		}
		copy(info.Key[:], key)
		copy(info.Salt[:], iv[:4])
		copy(info.IV[:], iv[4:12])
		if seq != nil {
			copy(info.RecSeq[:], seq)
		}
		err := setKTLSSockopt(fd, direction, unsafe.Pointer(&info), unsafe.Sizeof(info))
		zeroCryptoInfo(unsafe.Pointer(&info), unsafe.Sizeof(info))
		return err

	case tls.TLS_AES_256_GCM_SHA384:
		if len(key) != 32 {
			return fmt.Errorf("invalid key length for AES-256-GCM: %d", len(key))
		}
		info := cryptoInfoAESGCM256{
			Version:    version,
			CipherType: TLS_CIPHER_AES_GCM_256,
		}
		copy(info.Key[:], key)
		copy(info.Salt[:], iv[:4])
		copy(info.IV[:], iv[4:12])
		if seq != nil {
			copy(info.RecSeq[:], seq)
		}
		err := setKTLSSockopt(fd, direction, unsafe.Pointer(&info), unsafe.Sizeof(info))
		zeroCryptoInfo(unsafe.Pointer(&info), unsafe.Sizeof(info))
		return err

	case tls.TLS_CHACHA20_POLY1305_SHA256:
		if len(key) != 32 {
			return fmt.Errorf("invalid key length for ChaCha20-Poly1305: %d", len(key))
		}
		info := cryptoInfoChaCha20Poly1305{
			Version:    version,
			CipherType: TLS_CIPHER_CHACHA20_POLY1305,
		}
		copy(info.Key[:], key)
		copy(info.IV[:], iv[:12])
		if seq != nil {
			copy(info.RecSeq[:], seq)
		}
		err := setKTLSSockopt(fd, direction, unsafe.Pointer(&info), unsafe.Sizeof(info))
		zeroCryptoInfo(unsafe.Pointer(&info), unsafe.Sizeof(info))
		return err

	default:
		return fmt.Errorf("unsupported cipher suite for kTLS: 0x%04x", cipherSuite)
	}
}

// zeroBytes overwrites b with zeros using the memzero assembly routine.
func zeroBytes(b []byte) {
	memzero(b)
}

// zeroCryptoInfo zeroes a stack-allocated crypto info struct after setsockopt
// copies it to kernel space.
func zeroCryptoInfo(ptr unsafe.Pointer, size uintptr) {
	memzero(unsafe.Slice((*byte)(ptr), size))
}

// KTLSSupported checks if kernel TLS is available.
// The probe uses a connected loopback TCP pair because modern kernels (6.x+)
// require TCP_ESTABLISHED state for setsockopt(TCP_ULP) and return ENOTCONN
// on unconnected sockets.
func KTLSSupported() bool {
	client, server, ok := dialLoopbackTCPPair(500 * time.Millisecond)
	if !ok {
		return false
	}
	defer client.Close()
	defer server.Close()

	rawConn, err := client.SyscallConn()
	if err != nil {
		return false
	}

	var ulpErr error
	if err := rawConn.Control(func(fd uintptr) {
		ulpErr = syscall.SetsockoptString(int(fd), syscall.SOL_TCP, unix.TCP_ULP, "tls")
	}); err != nil {
		return false
	}
	return ulpErr == nil
}
