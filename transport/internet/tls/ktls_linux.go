// ktls_linux.go — kernel TLS offload for Linux.
//
// TLS 1.3 KeyLogWriter capture: The Go TLS config is cloned per-connection with
// a keyCapture writer that intercepts CLIENT/SERVER_TRAFFIC_SECRET_0 lines.
// Keys are derived via HKDF-Expand-Label; only sequence numbers use minimal
// reflection.
//
// Probe caching: kernelKTLSSupportedCached() (basic ULP probe) and
// probeFullKTLSForSuiteCached() (per-suite TX+RX probe) are cached via
// sync.Once / sync.Map to avoid repeated loopback socket pairs.

//go:build linux

package tls

import (
	"context"
	"crypto"
	"crypto/tls"
	"encoding/binary"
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

	TLS_1_2_VERSION = 0x0303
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
	// Return copies — the caller reads these after releasing the lock, but
	// clear() may zero the originals concurrently. Without copies, a race
	// between deriveKeysFromCapture and clear could produce partially-zeroed
	// key material, potentially configuring kTLS with a known-zero key.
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
// Cloning avoids mutating shared listener/client configs across connections.
func setupKeyCapture(config *tls.Config) (*tls.Config, *keyCapture) {
	if config == nil {
		return nil, nil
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
		return nil, fmt.Errorf("HKDF-Expand-Label tx key: %w", err)
	}
	txIV, err := expandLabel(hashFunc, txSecret, "iv", nil, 12)
	if err != nil {
		return nil, fmt.Errorf("HKDF-Expand-Label tx iv: %w", err)
	}
	rxKey, err := expandLabel(hashFunc, rxSecret, "key", nil, keyLen)
	if err != nil {
		return nil, fmt.Errorf("HKDF-Expand-Label rx key: %w", err)
	}
	rxIV, err := expandLabel(hashFunc, rxSecret, "iv", nil, 12)
	if err != nil {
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

// extractSeqOnly extracts only the sequence numbers from a tls.Conn using
// minimal reflection. This is much more stable than full key extraction
// because it only accesses the seq field (a simple [8]byte array) from
// the out and in halfConn structures.
func extractSeqOnly(conn *tls.Conn) (txSeq, rxSeq []byte, err error) {
	connVal := reflect.ValueOf(conn).Elem()

	outVal := connVal.FieldByName("out")
	inVal := connVal.FieldByName("in")
	if !outVal.IsValid() || !inVal.IsValid() {
		return nil, nil, fmt.Errorf("cannot access tls.Conn out/in fields")
	}

	txSeqField := outVal.FieldByName("seq")
	rxSeqField := inVal.FieldByName("seq")
	if !txSeqField.IsValid() || !rxSeqField.IsValid() {
		return nil, nil, fmt.Errorf("cannot access halfConn.seq fields")
	}

	txSeq = make([]byte, txSeqField.Len())
	rxSeq = make([]byte, rxSeqField.Len())
	for i := 0; i < txSeqField.Len(); i++ {
		txSeq[i] = byte(txSeqField.Index(i).Uint())
	}
	for i := 0; i < rxSeqField.Len(); i++ {
		rxSeq[i] = byte(rxSeqField.Index(i).Uint())
	}

	return txSeq, rxSeq, nil
}

// KTLSState tracks the kTLS state for a connection.
type KTLSState struct {
	Enabled          bool
	TxReady          bool
	RxReady          bool
	keyUpdateHandler *KTLSKeyUpdateHandler
}

// TryEnableKTLS attempts to enable kernel TLS on the given connection.
// It extracts the TLS keys after handshake and configures the kernel.
// Returns the kTLS state (which may be partially enabled if only TX or RX succeeded).
//
// Requirements:
// - Linux 4.13+ for TLS_TX
// - Linux 4.17+ for TLS_RX
// - Standard crypto/tls connection (not uTLS or REALITY)
// - TLS 1.2 or 1.3
// - AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305
func TryEnableKTLS(conn *Conn) KTLSState {
	state := KTLSState{}

	// Ensure captured traffic secrets are always zeroed, regardless of
	// which return path is taken (early error, partial setup, success).
	if conn.capture != nil {
		defer conn.capture.clear()
	}

	// Get the underlying TCP connection
	tcpConn, ok := conn.NetConn().(*net.TCPConn)
	if !ok {
		return state
	}

	// Get the TLS connection state
	cs := conn.ConnectionState()

	// Only support TLS 1.3 with KeyLogWriter capture
	if cs.Version != tls.VersionTLS13 || conn.capture == nil {
		return state
	}
	tlsVersion := uint16(TLS_1_3_VERSION)
	if !isKTLSCipherSuiteSupported(cs.CipherSuite) {
		return state
	}
	if !kernelKTLSSupportedCached() {
		return state
	}

	keys, err := deriveKeysFromCapture(conn.capture, cs.CipherSuite, conn.isClient)
	if err != nil {
		return state
	}
	// Get actual sequence numbers via minimal reflection; fail closed if unavailable
	// so we never program zeroed sequences onto an already-active TLS socket.
	txSeq, rxSeq, seqErr := extractSeqOnly(conn.Conn)
	if seqErr != nil {
		keys.zero()
		return state
	}
	keys.txSeq = txSeq
	keys.rxSeq = rxSeq

	// Get the file descriptor
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return state
	}

	// Perform all kTLS setup in a single Control call to minimize
	// runtime fd-lock acquisitions (3 → 1).
	var setupErr error
	var txErr error
	var rxErr error
	if err := rawConn.Control(func(fd uintptr) {
		intFD := int(fd)

		// Set TCP_ULP to "tls"
		if err := syscall.SetsockoptString(intFD, syscall.SOL_TCP, unix.TCP_ULP, "tls"); err != nil {
			setupErr = fmt.Errorf("setsockopt TCP_ULP=tls: %w", err)
			return
		}

		state.Enabled = true

		// Configure TX (send direction)
		if err := setKTLSCryptoInfo(intFD, TLS_TX, tlsVersion, cs.CipherSuite, keys.txKey, keys.txIV, keys.txSeq); err == nil {
			state.TxReady = true
		} else {
			txErr = err
		}

		// Configure RX (receive direction)
		if err := setKTLSCryptoInfo(intFD, TLS_RX, tlsVersion, cs.CipherSuite, keys.rxKey, keys.rxIV, keys.rxSeq); err == nil {
			state.RxReady = true
		} else {
			rxErr = err
		}

		// Only report as enabled if at least one direction succeeded.
		// ULP installation alone is a no-op without crypto info.
		if !state.TxReady && !state.RxReady {
			state.Enabled = false
			if setupErr == nil && txErr != nil && rxErr != nil {
				setupErr = fmt.Errorf("kTLS TX+RX setup failed (tx=%v, rx=%v)", txErr, rxErr)
			}
		}

		// For TLS 1.3 with RX offload, create a KeyUpdate handler so we can
		// process EKEYEXPIRED errors when the peer rotates traffic keys.
		if state.RxReady && cs.Version == tls.VersionTLS13 && keys.rxSecret != nil {
			state.keyUpdateHandler = newKTLSKeyUpdateHandler(
				intFD, cs.CipherSuite, keys.rxSecret, keys.txSecret,
			)
		}
	}); err != nil {
		keys.zero()
		return state
	}

	if setupErr != nil {
		xerrors.LogWarning(
			context.Background(),
			"ktls: setup failed version=", cs.Version,
			" cipherSuite=0x", fmt.Sprintf("%04x", cs.CipherSuite),
			": ", setupErr,
		)
	} else if txErr != nil || rxErr != nil {
		xerrors.LogWarning(
			context.Background(),
			"ktls: partial setup version=", cs.Version,
			" cipherSuite=0x", fmt.Sprintf("%04x", cs.CipherSuite),
			" txReady=", state.TxReady,
			" rxReady=", state.RxReady,
			" txErr=", txErr,
			" rxErr=", rxErr,
		)
	}

	// Zero key material now that it's been handed to the kernel / KeyUpdate handler.
	keys.zero()

	return state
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
	if !ok {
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

	var txErr error
	var rxErr error
	if err := rawConn.Control(func(fd uintptr) {
		intFD := int(fd)
		if ulpErr := syscall.SetsockoptString(intFD, syscall.SOL_TCP, unix.TCP_ULP, "tls"); ulpErr != nil {
			txErr = ulpErr
			return
		}
		key := make([]byte, keyLen)
		iv := make([]byte, 12)
		seq := make([]byte, 8)
		txErr = setKTLSCryptoInfo(intFD, TLS_TX, version, cipherSuite, key, iv, seq)
		rxErr = setKTLSCryptoInfo(intFD, TLS_RX, version, cipherSuite, key, iv, seq)
	}); err != nil {
		return false
	}

	return txErr == nil && rxErr == nil
}

func ktlsKeyLen(cipherSuite uint16) (int, bool) {
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		return 16, true
	case tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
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
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		if len(key) != 16 {
			return fmt.Errorf("invalid key length for AES-128-GCM: %d", len(key))
		}
		info := cryptoInfoAESGCM128{
			Version:    version,
			CipherType: TLS_CIPHER_AES_GCM_128,
		}
		copy(info.Key[:], key)
		if len(iv) >= 12 {
			copy(info.Salt[:], iv[:4])
			copy(info.IV[:], iv[4:12])
		} else if len(iv) >= 4 {
			copy(info.Salt[:], iv[:4])
		}
		if seq != nil {
			copy(info.RecSeq[:], seq)
		}
		err := setKTLSSockopt(fd, direction, unsafe.Pointer(&info), unsafe.Sizeof(info))
		zeroCryptoInfo(unsafe.Pointer(&info), unsafe.Sizeof(info))
		return err

	case tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		if len(key) != 32 {
			return fmt.Errorf("invalid key length for AES-256-GCM: %d", len(key))
		}
		info := cryptoInfoAESGCM256{
			Version:    version,
			CipherType: TLS_CIPHER_AES_GCM_256,
		}
		copy(info.Key[:], key)
		if len(iv) >= 12 {
			copy(info.Salt[:], iv[:4])
			copy(info.IV[:], iv[4:12])
		} else if len(iv) >= 4 {
			copy(info.Salt[:], iv[:4])
		}
		if seq != nil {
			copy(info.RecSeq[:], seq)
		}
		err := setKTLSSockopt(fd, direction, unsafe.Pointer(&info), unsafe.Sizeof(info))
		zeroCryptoInfo(unsafe.Pointer(&info), unsafe.Sizeof(info))
		return err

	case tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		if len(key) != 32 {
			return fmt.Errorf("invalid key length for ChaCha20-Poly1305: %d", len(key))
		}
		info := cryptoInfoChaCha20Poly1305{
			Version:    version,
			CipherType: TLS_CIPHER_CHACHA20_POLY1305,
		}
		copy(info.Key[:], key)
		if len(iv) >= 12 {
			copy(info.IV[:], iv[:12])
		}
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

// getRecordSeq reads the current TLS record sequence number from the kernel
// via getsockopt(SOL_TLS, direction). The rec_seq field is an 8-byte big-endian
// counter at a cipher-dependent offset within the tls_crypto_info struct.
func getRecordSeq(fd int, direction int, cipherSuiteID uint16) (uint64, error) {
	var size uint32
	var recSeqOffset int
	switch cipherSuiteID {
	case tls.TLS_AES_128_GCM_SHA256:
		size = uint32(unsafe.Sizeof(cryptoInfoAESGCM128{}))
		recSeqOffset = 32
	case tls.TLS_AES_256_GCM_SHA384:
		size = uint32(unsafe.Sizeof(cryptoInfoAESGCM256{}))
		recSeqOffset = 48
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		size = uint32(unsafe.Sizeof(cryptoInfoChaCha20Poly1305{}))
		recSeqOffset = 48
	default:
		return 0, fmt.Errorf("unsupported cipher suite for getRecordSeq: 0x%04x", cipherSuiteID)
	}

	buf := make([]byte, int(size))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(SOL_TLS),
		uintptr(direction),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	if int(size) < recSeqOffset+8 {
		return 0, fmt.Errorf("short SOL_TLS getsockopt payload: got %d bytes", size)
	}

	seq := binary.BigEndian.Uint64(buf[recSeqOffset : recSeqOffset+8])
	zeroBytes(buf) // zero full crypto_info (contains key material from kernel)
	return seq, nil
}

// zeroBytes overwrites b with zeros using the memzero assembly routine.
//
// Why not clear(b): Go 1.26's compiler eliminates clear() on dead buffers
// (verified: a function that fills a stack buffer then calls clear() compiles
// to a bare RET).  memzero is implemented in assembly with //go:noescape,
// making it immune to dead-store elimination.  See memzero_asm.go for the
// full analysis and the migration checklist for when a stdlib secure-zero
// API (crypto/subtle.Zero or stable runtime/secret) becomes available.
func zeroBytes(b []byte) {
	memzero(b)
}

// zeroCryptoInfo zeroes a stack-allocated crypto info struct after setsockopt
// copies it to kernel space, preventing key material from lingering on the
// stack.  Uses memzero (assembly, DSE-immune) via unsafe.Slice.
//
// Migrate to crypto/subtle.Zero or runtime/secret when available — see
// memzero_asm.go for the checklist.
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
