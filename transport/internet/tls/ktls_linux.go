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
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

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

// keyCapture implements io.Writer to capture TLS 1.3 traffic secrets
// from the KeyLogWriter API (SSLKEYLOGFILE format).
type keyCapture struct {
	mu             sync.Mutex
	clientSecret   []byte
	serverSecret   []byte
	originalWriter io.Writer // chain to original KeyLogWriter if set
}

func (kc *keyCapture) Write(p []byte) (n int, err error) {
	kc.mu.Lock()
	line := string(p)
	if strings.HasPrefix(line, "CLIENT_TRAFFIC_SECRET_0 ") {
		parts := strings.Fields(line)
		if len(parts) >= 3 {
			kc.clientSecret, _ = hex.DecodeString(parts[2])
		}
	} else if strings.HasPrefix(line, "SERVER_TRAFFIC_SECRET_0 ") {
		parts := strings.Fields(line)
		if len(parts) >= 3 {
			kc.serverSecret, _ = hex.DecodeString(parts[2])
		}
	}
	kc.mu.Unlock()
	if kc.originalWriter != nil {
		return kc.originalWriter.Write(p)
	}
	return len(p), nil
}

func (kc *keyCapture) secrets() (clientSecret, serverSecret []byte) {
	kc.mu.Lock()
	defer kc.mu.Unlock()
	// Return copies because clear() zeroes the originals concurrently paths.
	return append([]byte(nil), kc.clientSecret...), append([]byte(nil), kc.serverSecret...)
}

// clear zeroes captured secrets.
func (kc *keyCapture) clear() {
	kc.mu.Lock()
	defer kc.mu.Unlock()
	zeroBytes(kc.clientSecret)
	zeroBytes(kc.serverSecret)
}

// setupKeyCapture clones the TLS config and installs a KeyLogWriter on the
// clone to capture traffic secrets for TLS 1.3 kTLS key derivation.
// When config is nil or XRAY_KTLS is disabled, no clone or capture is created.
func setupKeyCapture(config *tls.Config) (*tls.Config, *keyCapture) {
	if config == nil || KTLSDisabled() {
		return config, nil
	}
	cloned := config.Clone()
	capture := &keyCapture{
		originalWriter: cloned.KeyLogWriter,
	}
	cloned.KeyLogWriter = capture
	return cloned, capture
}

// deriveKeysFromCapture derives kTLS keys from TLS 1.3 traffic secrets
// captured via KeyLogWriter.
func deriveKeysFromCapture(capture *keyCapture, cipherSuite uint16, isClient bool) (*tlsKeys, error) {
	clientSecret, serverSecret := capture.secrets()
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
		zeroBytes(clientSecret)
		zeroBytes(serverSecret)
		return nil, fmt.Errorf("HKDF-Expand-Label tx key: %w", err)
	}
	txIV, err := expandLabel(hashFunc, txSecret, "iv", nil, 12)
	if err != nil {
		zeroBytes(txKey)
		zeroBytes(clientSecret)
		zeroBytes(serverSecret)
		return nil, fmt.Errorf("HKDF-Expand-Label tx iv: %w", err)
	}
	rxKey, err := expandLabel(hashFunc, rxSecret, "key", nil, keyLen)
	if err != nil {
		zeroBytes(txKey)
		zeroBytes(txIV)
		zeroBytes(clientSecret)
		zeroBytes(serverSecret)
		return nil, fmt.Errorf("HKDF-Expand-Label rx key: %w", err)
	}
	rxIV, err := expandLabel(hashFunc, rxSecret, "iv", nil, 12)
	if err != nil {
		zeroBytes(txKey)
		zeroBytes(txIV)
		zeroBytes(rxKey)
		zeroBytes(clientSecret)
		zeroBytes(serverSecret)
		return nil, fmt.Errorf("HKDF-Expand-Label rx iv: %w", err)
	}

	return &tlsKeys{
		txKey:    txKey,
		txIV:     txIV,
		txSeq:    make([]byte, 8),
		rxKey:    rxKey,
		rxIV:     rxIV,
		rxSeq:    make([]byte, 8),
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
	if s.inputReader == nil || s.inputReader.Len() == 0 {
		return nil
	}
	b, _ := io.ReadAll(s.inputReader)
	if len(b) == 0 {
		return nil
	}
	return b
}

type tlsRecordLayout struct {
	err           error
	inSeqOff      uintptr
	outSeqOff     uintptr
	inputOff      uintptr
	rawInputOff   uintptr
	rawInputPtr   bool
	handOff       uintptr
	handPtr       bool
	hasSmallInput bool
	smallInputOff uintptr
	hasBuffering  bool
	bufferingOff  uintptr
	hasSendBuf    bool
	sendBufOff    uintptr
	hasInSecret   bool
	inSecretOff   uintptr
	hasOutSecret  bool
	outSecretOff  uintptr
}

var (
	tlsRecordLayoutCache sync.Map // reflect.Type -> *tlsRecordLayout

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

func computeTLSRecordLayout(t reflect.Type) *tlsRecordLayout {
	layout := &tlsRecordLayout{}
	inField, ok := t.FieldByName("in")
	if !ok || inField.Type.Kind() != reflect.Struct {
		layout.err = fmt.Errorf("ktls: %s missing halfConn struct field in", t)
		return layout
	}
	outField, ok := t.FieldByName("out")
	if !ok || outField.Type.Kind() != reflect.Struct {
		layout.err = fmt.Errorf("ktls: %s missing halfConn struct field out", t)
		return layout
	}
	inSeqField, ok := inField.Type.FieldByName("seq")
	if !ok || inSeqField.Type != seqArrayType {
		layout.err = fmt.Errorf("ktls: %s invalid in.seq field", t)
		return layout
	}
	outSeqField, ok := outField.Type.FieldByName("seq")
	if !ok || outSeqField.Type != seqArrayType {
		layout.err = fmt.Errorf("ktls: %s invalid out.seq field", t)
		return layout
	}
	layout.inSeqOff = inField.Offset + inSeqField.Offset
	layout.outSeqOff = outField.Offset + outSeqField.Offset

	if tsField, ok := inField.Type.FieldByName("trafficSecret"); ok {
		if tsField.Type != byteSliceType {
			layout.err = fmt.Errorf("ktls: %s unexpected in.trafficSecret type %s", t, tsField.Type)
			return layout
		}
		layout.hasInSecret = true
		layout.inSecretOff = inField.Offset + tsField.Offset
	}
	if tsField, ok := outField.Type.FieldByName("trafficSecret"); ok {
		if tsField.Type != byteSliceType {
			layout.err = fmt.Errorf("ktls: %s unexpected out.trafficSecret type %s", t, tsField.Type)
			return layout
		}
		layout.hasOutSecret = true
		layout.outSecretOff = outField.Offset + tsField.Offset
	}

	inputField, ok := t.FieldByName("input")
	if !ok || inputField.Type != bytesReaderType {
		layout.err = fmt.Errorf("ktls: %s missing/invalid input field", t)
		return layout
	}
	layout.inputOff = inputField.Offset

	rawInputField, ok := t.FieldByName("rawInput")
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

	handField, ok := t.FieldByName("hand")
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

	if siField, ok := t.FieldByName("smallInput"); ok {
		if siField.Type != bytesBufferPtrTyp {
			layout.err = fmt.Errorf("ktls: %s unexpected smallInput type %s", t, siField.Type)
			return layout
		}
		layout.hasSmallInput = true
		layout.smallInputOff = siField.Offset
	}
	if bufField, ok := t.FieldByName("buffering"); ok {
		if bufField.Type != boolType {
			layout.err = fmt.Errorf("ktls: %s unexpected buffering type %s", t, bufField.Type)
			return layout
		}
		layout.hasBuffering = true
		layout.bufferingOff = bufField.Offset
	}
	if sbField, ok := t.FieldByName("sendBuf"); ok {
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
	if layout.hasInSecret {
		if s := *(*[]byte)(unsafe.Add(base, layout.inSecretOff)); len(s) > 0 {
			inSecret = append([]byte(nil), s...)
		}
	}
	if layout.hasOutSecret {
		if s := *(*[]byte)(unsafe.Add(base, layout.outSecretOff)); len(s) > 0 {
			outSecret = append([]byte(nil), s...)
		}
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

func (s *KTLSState) read(b []byte) (int, error) {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return 0, net.ErrClosed
	}
	h := s.keyUpdateHandler
	h.rxMu.Lock()
	defer h.rxMu.Unlock()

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

	if len(b) == 0 {
		if len(h.handBuf) > 0 {
			return 0, nil
		}
		return s.tcpConn.Read(b)
	}

	for range maxConsecutiveControlRecords {
		if h.closed.Load() {
			return 0, net.ErrClosed
		}
		if len(h.handBuf) > 0 {
			cn, cerr := h.handleControlRecordLocked(b)
			if cerr != nil {
				return 0, cerr
			}
			if cn > 0 {
				return cn, nil
			}
			continue
		}

		n, err := s.tcpConn.Read(b)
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
			if cn > 0 {
				return cn, nil
			}
			continue
		}
		return n, err
	}

	return 0, fmt.Errorf("ktls: exceeded %d consecutive control records", maxConsecutiveControlRecords)
}

func (s *KTLSState) write(b []byte, writeRecords *atomic.Uint64, rotationFailures *atomic.Uint32) (int, error) {
	if s == nil || s.tcpConn == nil || s.keyUpdateHandler == nil {
		return 0, net.ErrClosed
	}
	h := s.keyUpdateHandler
	h.txMu.Lock()
	defer h.txMu.Unlock()

	if h.closed.Load() || h.txBroken.Load() {
		return 0, net.ErrClosed
	}

	n, err := s.tcpConn.Write(b)
	if err == nil && n > 0 && !h.IsClosed() {
		records := uint64((n + maxRecordPayload - 1) / maxRecordPayload)
		total := writeRecords.Add(records)
		if total >= keyUpdateThreshold {
			writeRecords.Store(0)
			wireSent, rerr := h.rotateTXLocked()
			if rerr == nil {
				rotationFailures.Store(0)
			} else if wireSent {
				xerrors.LogError(context.Background(), "ktls: TX key rotation failed after wire KeyUpdate, closing connection: ", rerr)
				return n, rerr
			} else {
				writeRecords.Add(total)
				if rotationFailures.Add(1) >= maxRotationFailures {
					h.txBroken.Store(true)
					xerrors.LogError(context.Background(), "ktls: TX key rotation failed ", maxRotationFailures, " times, closing connection: ", rerr)
					if cerr := s.tcpConn.Close(); cerr != nil {
						xerrors.LogWarning(context.Background(), "ktls: failed to close connection after key exhaustion: ", cerr)
					}
				} else {
					xerrors.LogWarning(context.Background(), "ktls: TX key rotation failed: ", rerr)
				}
			}
		}
	}
	return n, err
}

func (s *KTLSState) close(fallback net.Conn) error {
	if s == nil {
		return nil
	}
	if s.keyUpdateHandler != nil {
		s.keyUpdateHandler.markClosed()
	}
	var err error
	if s.tcpConn != nil {
		err = s.tcpConn.Close()
	} else if fallback != nil {
		err = fallback.Close()
	}
	if s.keyUpdateHandler != nil {
		s.keyUpdateHandler.Close()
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
// setup error) return an empty KTLSState so callers degrade to userspace TLS.
func TryEnableKTLS(conn *Conn) KTLSState {
	state, _ := enableKTLS(conn)
	return state
}

func enableKTLS(conn *Conn) (KTLSState, error) {
	var empty KTLSState
	if conn == nil || conn.Conn == nil {
		return empty, nil
	}
	if conn.capture != nil {
		defer conn.capture.clear()
	}
	if KTLSDisabled() {
		return empty, nil
	}

	tcpConn, ok := UnwrapTCPConn(conn.NetConn())
	if !ok {
		return empty, nil
	}

	cs := conn.ConnectionState()
	if cs.Version != tls.VersionTLS13 || conn.capture == nil {
		return empty, nil
	}
	if !isKTLSCipherSuiteSupported(cs.CipherSuite) {
		return empty, nil
	}
	if !kernelKTLSSupportedCached() || !probeFullKTLSForSuiteCached(TLS_1_3_VERSION, cs.CipherSuite) {
		return empty, nil
	}

	keys, err := deriveKeysFromCapture(conn.capture, cs.CipherSuite, conn.isClient)
	if err != nil {
		return empty, nil
	}
	defer keys.zero()

	recState, err := ExtractTLSRecordState(conn.Conn)
	if err != nil {
		xerrors.LogDebug(context.Background(), "ktls: record state check failed, staying in userspace: ", err)
		return empty, nil
	}
	defer func() {
		zeroBytes(recState.inTrafficSecret)
		zeroBytes(recState.outTrafficSecret)
	}()

	// Reject promotion if peer rotated keys before EnableKTLS (capture holds generation-0 secrets).
	if len(recState.inTrafficSecret) > 0 && subtle.ConstantTimeCompare(recState.inTrafficSecret, keys.rxSecret) != 1 {
		xerrors.LogDebug(context.Background(), "ktls: rx traffic secret diverged from captured secret, staying in userspace")
		return empty, nil
	}
	if len(recState.outTrafficSecret) > 0 && subtle.ConstantTimeCompare(recState.outTrafficSecret, keys.txSecret) != 1 {
		xerrors.LogDebug(context.Background(), "ktls: tx traffic secret diverged from captured secret, staying in userspace")
		return empty, nil
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return empty, nil
	}

	var rxInstalled bool
	var installErr error
	if controlErr := rawConn.Control(func(fd uintptr) {
		intFD := int(fd)
		rxInstalled, installErr = installKTLSDirections(
			func() error {
				return syscall.SetsockoptString(intFD, syscall.SOL_TCP, unix.TCP_ULP, "tls")
			},
			func() error {
				return setKTLSCryptoInfo(intFD, TLS_RX, TLS_1_3_VERSION, cs.CipherSuite, keys.rxKey, keys.rxIV, recState.RxSeq)
			},
			func() error {
				return setKTLSCryptoInfo(intFD, TLS_TX, TLS_1_3_VERSION, cs.CipherSuite, keys.txKey, keys.txIV, recState.TxSeq)
			},
		)
	}); controlErr != nil {
		if rxInstalled {
			_ = tcpConn.Close()
			return empty, fmt.Errorf("ktls: SyscallConn control failed after TLS_RX was installed: %w", controlErr)
		}
		return empty, nil
	}

	if installErr != nil {
		if rxInstalled {
			_ = tcpConn.Close()
			xerrors.LogError(context.Background(), "ktls: TLS_TX setup failed after TLS_RX succeeded; closing socket: ", installErr)
			return empty, fmt.Errorf("ktls: TLS_TX setup failed after TLS_RX succeeded: %w", installErr)
		}
		xerrors.LogWarning(context.Background(), "ktls: setup failed before TLS_RX commit (staying in userspace): ", installErr)
		return empty, nil
	}

	// Only drain post-handshake buffered plaintext after BOTH TLS_RX and TLS_TX succeed.
	drained := recState.drainInput()

	handler := newKTLSKeyUpdateHandler(rawConn, cs.CipherSuite, keys.rxSecret, keys.txSecret)
	if handler == nil {
		_ = tcpConn.Close()
		zeroBytes(drained)
		return empty, fmt.Errorf("ktls: failed to initialize key update handler for suite 0x%04x", cs.CipherSuite)
	}
	handler.pendingPlaintext = drained
	handler.closeConn = tcpConn.Close

	return KTLSState{
		Enabled:          true,
		TxReady:          true,
		RxReady:          true,
		tcpConn:          tcpConn,
		keyUpdateHandler: handler,
	}, nil
}

var (
	ktlsSupportOnce         sync.Once
	ktlsSupportOK           atomic.Bool
	ktlsProbeCache          sync.Map
	ktlsProbeRefreshes      atomic.Uint64
	ktlsProbeRefreshSuccess atomic.Uint64
	ktlsProbeMu             sync.Mutex
)

func kernelKTLSSupportedCached() bool {
	ktlsProbeMu.Lock()
	defer ktlsProbeMu.Unlock()
	return kernelKTLSSupportedCachedLocked()
}

// kernelKTLSSupportedCachedLocked requires ktlsProbeMu.
func kernelKTLSSupportedCachedLocked() bool {
	if ktlsSupportOK.Load() {
		return true
	}
	ktlsSupportOnce.Do(func() {
		ktlsSupportOK.Store(KTLSSupported())
	})
	return ktlsSupportOK.Load()
}

// forceRefreshKTLSSupport clears cached kTLS kernel support and reprobes once.
func forceRefreshKTLSSupport() bool {
	ktlsProbeMu.Lock()
	defer ktlsProbeMu.Unlock()
	ktlsSupportOnce = sync.Once{}
	ktlsSupportOK.Store(false)
	ktlsProbeRefreshes.Add(1)
	ok := KTLSSupported()
	ktlsSupportOK.Store(ok)
	if ok {
		ktlsProbeRefreshSuccess.Add(1)
	}
	return ok
}

// KTLSProbeRefreshEpoch reports the number of forced kTLS capability refreshes.
func KTLSProbeRefreshEpoch() uint64 {
	return ktlsProbeRefreshes.Load()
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

func probeFullKTLSForSuite(version uint16, cipherSuite uint16) bool {
	keyLen, ok := ktlsKeyLen(cipherSuite)
	if !ok || version != TLS_1_3_VERSION {
		return false
	}

	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: 0,
	})
	if err != nil {
		return false
	}
	defer ln.Close()

	serverConnCh := make(chan *net.TCPConn, 1)
	serverErrCh := make(chan error, 1)
	go func() {
		c, err := ln.AcceptTCP()
		if err != nil {
			serverErrCh <- err
			return
		}
		serverConnCh <- c
	}()

	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		return false
	}
	defer client.Close()

	var server *net.TCPConn
	select {
	case server = <-serverConnCh:
	case <-serverErrCh:
		return false
	case <-time.After(500 * time.Millisecond):
		return false
	}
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
	txKey, txIV, txSeq []byte
	rxKey, rxIV, rxSeq []byte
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
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: 0,
	})
	if err != nil {
		return false
	}
	defer ln.Close()

	serverCh := make(chan *net.TCPConn, 1)
	go func() {
		c, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		serverCh <- c
	}()

	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		return false
	}
	defer client.Close()

	select {
	case srv := <-serverCh:
		defer srv.Close()
	case <-time.After(500 * time.Millisecond):
		return false
	}

	rawConn, err := client.SyscallConn()
	if err != nil {
		return false
	}

	var ulpErr error
	rawConn.Control(func(fd uintptr) {
		ulpErr = syscall.SetsockoptString(int(fd), syscall.SOL_TCP, unix.TCP_ULP, "tls")
	})
	return ulpErr == nil
}
