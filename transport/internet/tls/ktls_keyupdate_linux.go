//go:build linux

package tls

import (
	"crypto"
	"crypto/hkdf"
	gotls "crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/bytespool"
	"golang.org/x/sys/unix"
)

const (
	TLS_SET_RECORD_TYPE = 1
	TLS_GET_RECORD_TYPE = 2

	recordTypeChangeCipherSpec byte = 20
	recordTypeAlert            byte = 21
	recordTypeHandshake        byte = 22
	recordTypeApplicationData  byte = 23

	alertCloseNotify byte = 0

	typeNewSessionTicket byte = 4
	typeKeyUpdate        byte = 24

	// minKeyUpdateInterval is the minimum interval between peer-initiated KeyUpdates.
	minKeyUpdateInterval = 100 * time.Millisecond

	maxHandshakeFragmentBytes    = 64 * 1024
	maxConsecutiveControlRecords = 32
)

type keyRotationDesyncError struct {
	err error
}

func (e *keyRotationDesyncError) Error() string {
	return e.err.Error()
}

func (e *keyRotationDesyncError) Unwrap() error {
	return e.err
}

func isKeyRotationDesync(err error) bool {
	var target *keyRotationDesyncError
	return errors.As(err, &target)
}

// KTLSKeyUpdateHandler handles TLS 1.3 post-handshake control records and
// KeyUpdate rotation for kTLS connections without taking ownership of a raw fd.
// Lock ordering invariant: whenever both mutexes are held, rxMu MUST be acquired
// before txMu. Never acquire rxMu while holding txMu.
type KTLSKeyUpdateHandler struct {
	rxMu             sync.Mutex
	txMu             sync.Mutex
	rawConn          syscall.RawConn
	closeConn        func() error
	cipherSuiteID    uint16
	hashFunc         crypto.Hash
	keyLen           int
	rxSecret         []byte
	txSecret         []byte
	pendingPlaintext []byte
	handBuf          []byte
	lastKeyUpdate    time.Time
	closed           atomic.Bool
	zeroed           atomic.Bool
	txBroken         atomic.Bool

	// Injectable hooks for deterministic unit testing.
	recvRecordFn    func(buf []byte) (recordType byte, n int, err error)
	sendRecordFn    func(recordType byte, data []byte) error
	setCryptoInfoFn func(direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error
	nowFn           func() time.Time
}

func newKTLSKeyUpdateHandler(rawConn syscall.RawConn, cipherSuiteID uint16, rxSecret, txSecret []byte) *KTLSKeyUpdateHandler {
	var hashFunc crypto.Hash
	var keyLen int
	switch cipherSuiteID {
	case gotls.TLS_AES_128_GCM_SHA256:
		hashFunc = crypto.SHA256
		keyLen = 16
	case gotls.TLS_AES_256_GCM_SHA384:
		hashFunc = crypto.SHA384
		keyLen = 32
	case gotls.TLS_CHACHA20_POLY1305_SHA256:
		hashFunc = crypto.SHA256
		keyLen = 32
	default:
		return nil
	}

	return &KTLSKeyUpdateHandler{
		rawConn:       rawConn,
		cipherSuiteID: cipherSuiteID,
		hashFunc:      hashFunc,
		keyLen:        keyLen,
		rxSecret:      append([]byte(nil), rxSecret...),
		txSecret:      append([]byte(nil), txSecret...),
	}
}

// CipherSuiteID returns the TLS cipher suite ID used by this handler.
func (h *KTLSKeyUpdateHandler) CipherSuiteID() uint16 {
	return h.cipherSuiteID
}

func (h *KTLSKeyUpdateHandler) now() time.Time {
	if h.nowFn != nil {
		return h.nowFn()
	}
	return time.Now()
}

func (h *KTLSKeyUpdateHandler) recvRecord(buf []byte) (byte, int, error) {
	if h.recvRecordFn != nil {
		return h.recvRecordFn(buf)
	}
	return recvControlRecord(h.rawConn, buf)
}

func (h *KTLSKeyUpdateHandler) sendRecord(recordType byte, data []byte) error {
	if h.sendRecordFn != nil {
		return h.sendRecordFn(recordType, data)
	}
	return sendControlRecord(h.rawConn, recordType, data)
}

func (h *KTLSKeyUpdateHandler) setCryptoInfo(direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error {
	if h.setCryptoInfoFn != nil {
		return h.setCryptoInfoFn(direction, version, cipherSuite, key, iv, seq)
	}
	return setKTLSCryptoInfoRaw(h.rawConn, direction, version, cipherSuite, key, iv, seq)
}

// Handle processes one pending TLS control record under rxMu.
func (h *KTLSKeyUpdateHandler) Handle() error {
	if h == nil || h.closed.Load() {
		return fmt.Errorf("ktls: handler closed")
	}
	h.rxMu.Lock()
	defer h.rxMu.Unlock()
	_, err := h.handleControlRecordLocked(nil)
	return err
}

// handleControlRecordLocked reads and processes one control record from the
// kernel under rxMu. If the kernel delivered decrypted ApplicationData via recvmsg,
// up to len(dst) bytes are copied into dst and any overflow is saved in pendingPlaintext.
func (h *KTLSKeyUpdateHandler) handleControlRecordLocked(dst []byte) (int, error) {
	if h.closed.Load() {
		return 0, fmt.Errorf("ktls: handler closed")
	}

	scratch := bytespool.Alloc(maxRecordPayload)
	defer bytespool.Free(scratch)
	scratch = scratch[:maxRecordPayload]

	recordType, n, err := h.recvRecord(scratch)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("ktls: recvControlRecord: %w", err)
	}
	data := scratch[:n]

	switch recordType {
	case recordTypeAlert:
		if len(data) == 2 && data[1] == alertCloseNotify {
			return 0, io.EOF
		}
		if len(data) >= 2 {
			return 0, fmt.Errorf("ktls: received TLS alert (level=%d, description=%d)", data[0], data[1])
		}
		return 0, fmt.Errorf("ktls: malformed TLS alert record (len=%d)", len(data))

	case recordTypeApplicationData:
		if len(h.handBuf) > 0 {
			return 0, fmt.Errorf("ktls: application data interleaved with fragmented handshake message")
		}
		if len(data) == 0 {
			return 0, nil
		}
		copied := copy(dst, data)
		if copied < len(data) {
			h.pendingPlaintext = append(h.pendingPlaintext, data[copied:]...)
		}
		return copied, nil

	case recordTypeHandshake:
		if len(data) == 0 {
			return 0, fmt.Errorf("ktls: empty TLS 1.3 handshake record")
		}
		if len(h.handBuf)+len(data) > maxHandshakeFragmentBytes {
			return 0, fmt.Errorf("ktls: handshake fragment buffer exceeded %d bytes", maxHandshakeFragmentBytes)
		}
		h.handBuf = append(h.handBuf, data...)

		off := 0
		for off+4 <= len(h.handBuf) {
			msgType := h.handBuf[off]
			msgLen := int(h.handBuf[off+1])<<16 | int(h.handBuf[off+2])<<8 | int(h.handBuf[off+3])
			if msgLen > maxHandshakeFragmentBytes {
				return 0, fmt.Errorf("ktls: handshake message length %d exceeds limit %d", msgLen, maxHandshakeFragmentBytes)
			}
			if off+4+msgLen > len(h.handBuf) {
				break
			}
			body := h.handBuf[off+4 : off+4+msgLen]
			off += 4 + msgLen

			switch msgType {
			case typeNewSessionTicket:
				// Post-handshake tickets do not rotate traffic keys and are skipped
				// without counting against KeyUpdate rate limits.
			case typeKeyUpdate:
				if msgLen != 1 {
					return 0, fmt.Errorf("ktls: unexpected KeyUpdate body length: %d", msgLen)
				}
				updateRequested := body[0]
				if updateRequested != 0 && updateRequested != 1 {
					return 0, fmt.Errorf("ktls: invalid KeyUpdate update_requested value: %d", updateRequested)
				}
				if off != len(h.handBuf) {
					return 0, fmt.Errorf("ktls: trailing data (%d bytes) after KeyUpdate in handshake record", len(h.handBuf)-off)
				}
				h.handBuf = nil

				now := h.now()
				if !h.lastKeyUpdate.IsZero() && now.Sub(h.lastKeyUpdate) < minKeyUpdateInterval {
					return 0, fmt.Errorf("ktls: KeyUpdate rate exceeded (interval=%v)", now.Sub(h.lastKeyUpdate))
				}
				h.lastKeyUpdate = now

				if err := h.rotateRXLocked(); err != nil {
					return 0, err
				}

				if updateRequested == 1 {
					h.txMu.Lock()
					if h.closed.Load() || h.txBroken.Load() {
						h.txMu.Unlock()
						return 0, net.ErrClosed
					}
					_, err := h.rotateTXLocked()
					h.txMu.Unlock()
					if err != nil {
						return 0, err
					}
				}
				return 0, nil

			default:
				return 0, fmt.Errorf("ktls: unsupported post-handshake message type %d", msgType)
			}
		}

		if off == len(h.handBuf) {
			h.handBuf = nil
		} else if off > 0 {
			h.handBuf = append(h.handBuf[:0], h.handBuf[off:]...)
		}
		return 0, nil

	case recordTypeChangeCipherSpec:
		return 0, fmt.Errorf("ktls: unexpected ChangeCipherSpec record after handshake")

	default:
		return 0, fmt.Errorf("ktls: unexpected TLS record type %d", recordType)
	}
}

func (h *KTLSKeyUpdateHandler) rotateRXLocked() error {
	hashSize := h.hashFunc.Size()
	newRxSecret, err := expandLabel(h.hashFunc, h.rxSecret, "traffic upd", nil, hashSize)
	if err != nil {
		return fmt.Errorf("ktls: HKDF-Expand-Label rx secret: %w", err)
	}
	newRxKey, err := expandLabel(h.hashFunc, newRxSecret, "key", nil, h.keyLen)
	if err != nil {
		zeroBytes(newRxSecret)
		return fmt.Errorf("ktls: HKDF-Expand-Label rx key: %w", err)
	}
	newRxIV, err := expandLabel(h.hashFunc, newRxSecret, "iv", nil, 12)
	if err != nil {
		zeroBytes(newRxKey)
		zeroBytes(newRxSecret)
		return fmt.Errorf("ktls: HKDF-Expand-Label rx iv: %w", err)
	}

	var zeroSeq [8]byte
	err = h.setCryptoInfo(TLS_RX, TLS_1_3_VERSION, h.cipherSuiteID, newRxKey, newRxIV, zeroSeq[:])
	zeroBytes(newRxKey)
	zeroBytes(newRxIV)
	if err != nil {
		zeroBytes(newRxSecret)
		if errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("ktls: kernel rejected TLS_RX rekey with EBUSY: %w", err)
		}
		return fmt.Errorf("ktls: setsockopt TLS_RX: %w", err)
	}

	old := h.rxSecret
	h.rxSecret = newRxSecret
	zeroBytes(old)
	return nil
}

// rotateTXLocked sends KeyUpdate(update_not_requested=0) and updates TLS_TX keys.
// Caller MUST hold txMu. wireSent is true only if the KeyUpdate record was handed
// to the kernel/peer before a subsequent TLS_TX setsockopt failure.
func (h *KTLSKeyUpdateHandler) rotateTXLocked() (wireSent bool, err error) {
	hashSize := h.hashFunc.Size()
	newTxSecret, err := expandLabel(h.hashFunc, h.txSecret, "traffic upd", nil, hashSize)
	if err != nil {
		return false, fmt.Errorf("ktls: HKDF-Expand-Label tx secret: %w", err)
	}
	newTxKey, err := expandLabel(h.hashFunc, newTxSecret, "key", nil, h.keyLen)
	if err != nil {
		zeroBytes(newTxSecret)
		return false, fmt.Errorf("ktls: HKDF-Expand-Label tx key: %w", err)
	}
	newTxIV, err := expandLabel(h.hashFunc, newTxSecret, "iv", nil, 12)
	if err != nil {
		zeroBytes(newTxKey)
		zeroBytes(newTxSecret)
		return false, fmt.Errorf("ktls: HKDF-Expand-Label tx iv: %w", err)
	}

	kuMsg := [5]byte{typeKeyUpdate, 0, 0, 1, 0}
	if err := h.sendRecord(recordTypeHandshake, kuMsg[:]); err != nil {
		zeroBytes(newTxKey)
		zeroBytes(newTxIV)
		zeroBytes(newTxSecret)
		return false, fmt.Errorf("ktls: sendmsg KeyUpdate: %w", err)
	}

	var zeroSeq [8]byte
	err = h.setCryptoInfo(TLS_TX, TLS_1_3_VERSION, h.cipherSuiteID, newTxKey, newTxIV, zeroSeq[:])
	zeroBytes(newTxKey)
	zeroBytes(newTxIV)
	if err != nil {
		zeroBytes(newTxSecret)
		h.txBroken.Store(true)
		if h.closeConn != nil {
			_ = h.closeConn()
		}
		if errors.Is(err, unix.EBUSY) {
			return true, &keyRotationDesyncError{
				err: fmt.Errorf("ktls: setsockopt TLS_TX rekey returned EBUSY (Linux 6.13+ required for TX rekey): %w", err),
			}
		}
		return true, &keyRotationDesyncError{
			err: fmt.Errorf("ktls: setsockopt TLS_TX: %w", err),
		}
	}

	old := h.txSecret
	h.txSecret = newTxSecret
	zeroBytes(old)
	return true, nil
}

// InitiateUpdate proactively rotates the TX key by sending a KeyUpdate
// message (update_not_requested) and deriving new TX traffic keys.
func (h *KTLSKeyUpdateHandler) InitiateUpdate() error {
	if h == nil || h.closed.Load() {
		return fmt.Errorf("ktls: handler closed")
	}
	h.txMu.Lock()
	defer h.txMu.Unlock()
	if h.closed.Load() || h.txBroken.Load() {
		return fmt.Errorf("ktls: handler closed")
	}
	_, err := h.rotateTXLocked()
	return err
}

func (h *KTLSKeyUpdateHandler) markClosed() {
	if h != nil {
		h.closed.Store(true)
	}
}

// Close zeroes all secret and buffered material held by this handler.
func (h *KTLSKeyUpdateHandler) Close() {
	if h == nil {
		return
	}
	h.closed.Store(true)
	if !h.zeroed.CompareAndSwap(false, true) {
		return
	}
	h.rxMu.Lock()
	h.txMu.Lock()
	zeroBytes(h.rxSecret)
	zeroBytes(h.txSecret)
	zeroBytes(h.pendingPlaintext)
	zeroBytes(h.handBuf)
	h.rxSecret = nil
	h.txSecret = nil
	h.pendingPlaintext = nil
	h.handBuf = nil
	h.txMu.Unlock()
	h.rxMu.Unlock()
}

// IsClosed reports whether the handler has been closed.
func (h *KTLSKeyUpdateHandler) IsClosed() bool {
	if h == nil {
		return true
	}
	return h.closed.Load()
}

// expandLabel implements HKDF-Expand-Label from RFC 8446 Section 7.1.
func expandLabel(hashFunc crypto.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	hkdfLabel := make([]byte, 0, 2+1+6+len(label)+1+len(context))
	hkdfLabel = binary.BigEndian.AppendUint16(hkdfLabel, uint16(length))
	hkdfLabel = append(hkdfLabel, byte(6+len(label)))
	hkdfLabel = append(hkdfLabel, "tls13 "...)
	hkdfLabel = append(hkdfLabel, label...)
	hkdfLabel = append(hkdfLabel, byte(len(context)))
	hkdfLabel = append(hkdfLabel, context...)
	return hkdf.Expand(hashFunc.New, secret, string(hkdfLabel), length)
}

func recvControlRecord(rawConn syscall.RawConn, buf []byte) (recordType byte, n int, err error) {
	if rawConn == nil {
		return 0, 0, fmt.Errorf("ktls: nil rawConn")
	}
	oobSpace := syscall.CmsgSpace(1)
	var stackOOB [24]byte
	oob := stackOOB[:]
	if oobSpace > len(oob) {
		oob = make([]byte, oobSpace)
	} else {
		oob = oob[:oobSpace]
	}

	var (
		oobn  int
		flags int
		opErr error
	)
	readErr := rawConn.Read(func(fd uintptr) bool {
		n, oobn, flags, _, opErr = syscall.Recvmsg(int(fd), buf, oob, 0)
		if opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK || opErr == syscall.EINTR {
			return false
		}
		return true
	})
	if readErr != nil {
		return 0, 0, fmt.Errorf("recvmsg poll: %w", readErr)
	}
	if opErr != nil {
		return 0, 0, fmt.Errorf("recvmsg: %w", opErr)
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return 0, 0, fmt.Errorf("ktls: control record truncated (MSG_TRUNC)")
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		return 0, 0, fmt.Errorf("ktls: control message truncated (MSG_CTRUNC)")
	}
	if n == 0 && oobn == 0 {
		return 0, 0, io.EOF
	}

	cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, 0, fmt.Errorf("parse cmsg: %w", err)
	}
	for _, cmsg := range cmsgs {
		if cmsg.Header.Level == SOL_TLS && cmsg.Header.Type == TLS_GET_RECORD_TYPE && len(cmsg.Data) >= 1 {
			recordType = cmsg.Data[0]
		}
	}
	if recordType == 0 {
		return 0, 0, fmt.Errorf("no TLS_GET_RECORD_TYPE cmsg")
	}
	return recordType, n, nil
}

func sendControlRecord(rawConn syscall.RawConn, recordType byte, data []byte) error {
	if rawConn == nil {
		return fmt.Errorf("ktls: nil rawConn")
	}
	oob := make([]byte, syscall.CmsgSpace(1))
	cmsg := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	cmsg.Level = SOL_TLS
	cmsg.Type = TLS_SET_RECORD_TYPE
	cmsg.SetLen(syscall.CmsgLen(1))
	oob[syscall.CmsgLen(0)] = recordType

	var (
		sent  int
		opErr error
	)
	writeErr := rawConn.Write(func(fd uintptr) bool {
		sent, opErr = unix.SendmsgN(int(fd), data, oob, nil, 0)
		if opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK || opErr == syscall.EINTR {
			return false
		}
		return true
	})
	if writeErr != nil {
		return fmt.Errorf("sendmsg poll: %w", writeErr)
	}
	if opErr != nil {
		return opErr
	}
	if sent != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func setKTLSCryptoInfoRaw(rawConn syscall.RawConn, direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error {
	if rawConn == nil {
		return fmt.Errorf("ktls: nil rawConn")
	}
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = setKTLSCryptoInfo(int(fd), direction, version, cipherSuite, key, iv, seq)
	}); err != nil {
		return err
	}
	return sockErr
}

// IsKeyExpired checks if an error indicates the kernel's kTLS keys have expired
// due to a TLS 1.3 KeyUpdate.
func IsKeyExpired(err error) bool {
	return isKeyExpired(err)
}

func isKeyExpired(err error) bool {
	return errors.Is(err, unix.EKEYEXPIRED)
}

func isEIO(err error) bool {
	return errors.Is(err, unix.EIO)
}
