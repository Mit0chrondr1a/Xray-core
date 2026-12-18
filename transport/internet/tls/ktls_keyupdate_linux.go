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

	alertLevelWarning byte = 1
	alertCloseNotify  byte = 0
	alertUserCanceled byte = 90

	typeNewSessionTicket byte = 4
	typeKeyUpdate        byte = 24

	// minKeyUpdateInterval is the minimum interval between peer-initiated KeyUpdates.
	minKeyUpdateInterval = 100 * time.Millisecond

	maxHandshakeFragmentBytes    = 64 * 1024
	maxConsecutiveControlRecords = 32
)

var errWouldBlock = errors.New("ktls: control record send would block")

func isWouldBlock(err error) bool {
	return errors.Is(err, errWouldBlock) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK)
}

type controlRecordProtocolError struct {
	err error
}

func (e *controlRecordProtocolError) Error() string {
	return e.err.Error()
}

func (e *controlRecordProtocolError) Unwrap() error {
	return e.err
}

func isControlRecordProtocolError(err error) bool {
	var target *controlRecordProtocolError
	return errors.As(err, &target)
}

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
	rxMu                sync.Mutex
	txMu                sync.Mutex
	rawConn             syscall.RawConn
	closeConn           func() error
	cipherSuiteID       uint16
	isClient            bool
	hashFunc            crypto.Hash
	keyLen              int
	rxSecret            []byte
	txSecret            []byte
	pendingPlaintext    []byte
	handBuf             []byte
	lastKeyUpdate       time.Time
	closed              atomic.Bool
	zeroOnce            sync.Once
	txBroken            atomic.Bool
	txHalfClosed        atomic.Bool
	txKeyUpdatePending  atomic.Bool
	rxBroken            atomic.Bool
	rxEOF               atomic.Bool
	socketClosed        atomic.Bool
	writeRecords        atomic.Uint64
	rotationFailures    atomic.Uint32
	rxAlloc             uint32           // guarded by rxMu
	rxIovecs            [8]syscall.Iovec // guarded by rxMu
	txBufs              [][]byte         // guarded by txMu
	txUnreconciledBytes uint64           // guarded by txMu

	// Injectable hooks for deterministic unit testing.
	recvRecordFn    func(buf []byte) (recordType byte, n int, err error)
	sendRecordFn    func(recordType byte, data []byte) (wireSent bool, err error)
	setCryptoInfoFn func(direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error
	getTXRecSeqFn   func() (uint64, error)
	nowFn           func() time.Time
}

func newKTLSKeyUpdateHandler(rawConn syscall.RawConn, cipherSuiteID uint16, isClient bool, rxSecret, txSecret []byte) *KTLSKeyUpdateHandler {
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
	wantLen := hashFunc.Size()
	if len(rxSecret) != wantLen || len(txSecret) != wantLen {
		return nil
	}

	return &KTLSKeyUpdateHandler{
		rawConn:       rawConn,
		cipherSuiteID: cipherSuiteID,
		isClient:      isClient,
		hashFunc:      hashFunc,
		keyLen:        keyLen,
		rxSecret:      append([]byte(nil), rxSecret...),
		txSecret:      append([]byte(nil), txSecret...),
		rxAlloc:       1,
	}
}

// CipherSuiteID returns the TLS cipher suite ID used by this handler.
func (h *KTLSKeyUpdateHandler) CipherSuiteID() uint16 {
	if h == nil {
		return 0
	}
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

func (h *KTLSKeyUpdateHandler) sendRecord(recordType byte, data []byte) (bool, error) {
	return h.sendRecordMode(recordType, data, false)
}

func (h *KTLSKeyUpdateHandler) sendRecordMode(recordType byte, data []byte, nonBlock bool) (bool, error) {
	if h.sendRecordFn != nil {
		return h.sendRecordFn(recordType, data)
	}
	if nonBlock {
		return sendControlRecordNonBlock(h.rawConn, recordType, data)
	}
	return sendControlRecord(h.rawConn, recordType, data)
}

func (h *KTLSKeyUpdateHandler) appendHandBuf(data []byte) {
	if len(h.handBuf)+len(data) <= cap(h.handBuf) {
		h.handBuf = append(h.handBuf, data...)
		return
	}
	newCap := max(len(h.handBuf)+len(data), cap(h.handBuf)*2)
	if newCap > maxHandshakeFragmentBytes {
		newCap = maxHandshakeFragmentBytes
	}
	next := make([]byte, len(h.handBuf)+len(data), newCap)
	copy(next, h.handBuf)
	copy(next[len(h.handBuf):], data)
	zeroBytes(h.handBuf)
	h.handBuf = next
}

func (h *KTLSKeyUpdateHandler) clearHandBuf() {
	if h.handBuf != nil {
		zeroBytes(h.handBuf)
		h.handBuf = nil
	}
}

func (h *KTLSKeyUpdateHandler) closeSocketOnce() {
	if h.closeConn != nil && h.socketClosed.CompareAndSwap(false, true) {
		_ = h.closeConn()
	}
}

func (h *KTLSKeyUpdateHandler) markTXKeyUpdatePending() {
	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
		return
	}
	h.txKeyUpdatePending.Store(true)
	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
		h.txKeyUpdatePending.Store(false)
	}
}

func (h *KTLSKeyUpdateHandler) failClosedTX() {
	h.rxBroken.Store(true)
	h.txBroken.Store(true)
	h.txKeyUpdatePending.Store(false)
	h.closeSocketOnce()
}

func (h *KTLSKeyUpdateHandler) failClosed() {
	h.rxBroken.Store(true)
	h.txBroken.Store(true)
	h.txKeyUpdatePending.Store(false)
	h.closeSocketOnce()
}

func (h *KTLSKeyUpdateHandler) setCryptoInfo(direction int, version uint16, cipherSuite uint16, key, iv, seq []byte) error {
	if h.setCryptoInfoFn != nil {
		return h.setCryptoInfoFn(direction, version, cipherSuite, key, iv, seq)
	}
	return setKTLSCryptoInfoRaw(h.rawConn, direction, version, cipherSuite, key, iv, seq)
}

// Handle processes one pending TLS control record under rxMu.
func (h *KTLSKeyUpdateHandler) Handle() error {
	if h == nil || h.closed.Load() || h.rxBroken.Load() {
		return fmt.Errorf("ktls: handler closed: %w", net.ErrClosed)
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
	if h.closed.Load() || h.rxBroken.Load() {
		return 0, fmt.Errorf("ktls: handler closed: %w", net.ErrClosed)
	}
	if h.rxEOF.Load() {
		return 0, io.EOF
	}

	scratch := bytespool.Alloc(maxRecordPayload)
	scratch = scratch[:maxRecordPayload]
	defer func() {
		zeroBytes(scratch)
		bytespool.Free(scratch)
	}()

	recordType, n, err := h.recvRecord(scratch)
	if err != nil {
		if errors.Is(err, io.EOF) {
			if len(h.handBuf) > 0 {
				h.clearHandBuf()
				h.failClosed()
				return 0, io.ErrUnexpectedEOF
			}
			h.rxEOF.Store(true)
			return 0, io.EOF
		}
		if isControlRecordProtocolError(err) || errors.Is(err, unix.EBADMSG) || errors.Is(err, unix.EMSGSIZE) {
			h.clearHandBuf()
			h.failClosed()
		}
		return 0, fmt.Errorf("ktls: recvControlRecord: %w", err)
	}
	data := scratch[:n]

	switch recordType {
	case recordTypeAlert:
		if len(data) != 2 {
			h.clearHandBuf()
			h.failClosed()
			return 0, fmt.Errorf("ktls: malformed TLS alert record (len=%d)", len(data))
		}
		if data[1] == alertCloseNotify {
			// RFC 8446 §6.1: ignore any data after receiving close_notify.
			h.clearHandBuf()
			h.rxEOF.Store(true)
			return 0, io.EOF
		}
		if data[0] == alertLevelWarning && data[1] == alertUserCanceled {
			if len(h.handBuf) > 0 {
				h.clearHandBuf()
				h.failClosed()
				return 0, fmt.Errorf("ktls: user_canceled alert interleaved with fragmented handshake message")
			}
			return 0, nil
		}
		// RFC 8446 §6.2: all non-closure alerts other than user_canceled terminate the connection.
		h.clearHandBuf()
		h.failClosed()
		return 0, fmt.Errorf("ktls: received TLS alert (level=%d, description=%d)", data[0], data[1])

	case recordTypeApplicationData:
		if len(h.handBuf) > 0 {
			h.clearHandBuf()
			h.failClosed()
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
			h.clearHandBuf()
			h.failClosed()
			return 0, fmt.Errorf("ktls: empty TLS 1.3 handshake record")
		}
		if len(h.handBuf)+len(data) > maxHandshakeFragmentBytes {
			h.clearHandBuf()
			h.failClosed()
			return 0, fmt.Errorf("ktls: handshake fragment buffer exceeded %d bytes", maxHandshakeFragmentBytes)
		}
		h.appendHandBuf(data)

		off := 0
		for off+4 <= len(h.handBuf) {
			msgType := h.handBuf[off]
			msgLen := int(h.handBuf[off+1])<<16 | int(h.handBuf[off+2])<<8 | int(h.handBuf[off+3])
			if 4+msgLen > maxHandshakeFragmentBytes {
				h.clearHandBuf()
				h.failClosed()
				return 0, fmt.Errorf("ktls: handshake message length %d exceeds limit %d", msgLen, maxHandshakeFragmentBytes-4)
			}
			if msgType == typeNewSessionTicket && !h.isClient {
				// RFC 8446 §4.6.1: only servers may send NewSessionTicket.
				h.clearHandBuf()
				h.failClosed()
				return 0, fmt.Errorf("ktls: unexpected NewSessionTicket from client")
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
					h.clearHandBuf()
					h.failClosed()
					return 0, fmt.Errorf("ktls: unexpected KeyUpdate body length: %d", msgLen)
				}
				updateRequested := body[0]
				if updateRequested != 0 && updateRequested != 1 {
					h.clearHandBuf()
					h.failClosed()
					return 0, fmt.Errorf("ktls: invalid KeyUpdate update_requested value: %d", updateRequested)
				}
				if off != len(h.handBuf) {
					trailing := len(h.handBuf) - off
					h.clearHandBuf()
					h.failClosed()
					return 0, fmt.Errorf("ktls: trailing data (%d bytes) after KeyUpdate in handshake record", trailing)
				}
				h.clearHandBuf()

				now := h.now()
				if !h.lastKeyUpdate.IsZero() && now.Sub(h.lastKeyUpdate) < minKeyUpdateInterval {
					// KeyUpdate was already dequeued from the socket; fail closed to avoid RX key desync.
					h.failClosed()
					return 0, fmt.Errorf("ktls: KeyUpdate rate exceeded (interval=%v)", now.Sub(h.lastKeyUpdate))
				}

				if err := h.rotateRXLocked(); err != nil {
					h.failClosed()
					return 0, err
				}
				h.lastKeyUpdate = now

				if updateRequested == 1 {
					// RFC 8446 §4.6.3 allows deferring KeyUpdate(0) until prior to the next TX Application Data.
					if h.closed.Load() || h.txBroken.Load() {
						return 0, net.ErrClosed
					}
					if !h.txHalfClosed.Load() {
						h.markTXKeyUpdatePending()
						if h.txKeyUpdatePending.Load() && h.txMu.TryLock() {
							err := h.flushPendingTXKeyUpdateLocked(true)
							h.txMu.Unlock()
							if err != nil {
								return 0, err
							}
						} else if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
							h.txKeyUpdatePending.Store(false)
							if h.closed.Load() || h.txBroken.Load() {
								return 0, net.ErrClosed
							}
						}
					}
				}
				return 0, nil

			default:
				h.clearHandBuf()
				h.failClosed()
				return 0, fmt.Errorf("ktls: unsupported post-handshake message type %d", msgType)
			}
		}

		if off == len(h.handBuf) {
			h.clearHandBuf()
		} else if off > 0 {
			rem := len(h.handBuf) - off
			copy(h.handBuf, h.handBuf[off:])
			zeroBytes(h.handBuf[rem:])
			h.handBuf = h.handBuf[:rem]
		}
		return 0, nil

	case recordTypeChangeCipherSpec:
		h.clearHandBuf()
		h.failClosed()
		return 0, fmt.Errorf("ktls: unexpected ChangeCipherSpec record after handshake")

	default:
		h.clearHandBuf()
		h.failClosed()
		return 0, fmt.Errorf("ktls: unexpected TLS record type %d", recordType)
	}
}

// flushPendingTXKeyUpdateLocked sends a deferred KeyUpdate(0) response and
// rotates TLS_TX keys if txKeyUpdatePending is set. Caller MUST hold txMu.
func (h *KTLSKeyUpdateHandler) flushPendingTXKeyUpdateLocked(nonBlock bool) error {
	if !h.txKeyUpdatePending.Load() {
		return nil
	}
	if h.closed.Load() || h.txBroken.Load() {
		h.txKeyUpdatePending.Store(false)
		return net.ErrClosed
	}
	if h.txHalfClosed.Load() {
		// RFC 8446 §4.6.3 / §6.1: after sending close_notify no further
		// records may be sent; skip KeyUpdate(0) and keep RX open.
		h.txKeyUpdatePending.Store(false)
		return nil
	}
	wireSent, err := h.rotateTXLockedMode(nonBlock)
	if err != nil {
		if nonBlock && !wireSent && isWouldBlock(err) {
			return nil
		}
		// RFC 8446 §4.6.3 requires sending KeyUpdate(0) before further TX data.
		h.failClosedTX()
		return err
	}
	return nil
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
	return h.rotateTXLockedMode(false)
}

func (h *KTLSKeyUpdateHandler) rotateTXLockedMode(nonBlock bool) (wireSent bool, err error) {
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

	// Swap before send so a concurrent KeyUpdate(1) arriving during send is not lost.
	wasPending := h.txKeyUpdatePending.Swap(false)
	kuMsg := [5]byte{typeKeyUpdate, 0, 0, 1, 0}
	sent, err := h.sendRecordMode(recordTypeHandshake, kuMsg[:], nonBlock)
	if err != nil {
		zeroBytes(newTxKey)
		zeroBytes(newTxIV)
		zeroBytes(newTxSecret)
		if sent {
			h.failClosedTX()
			return true, &keyRotationDesyncError{
				err: fmt.Errorf("ktls: partial sendmsg KeyUpdate: %w", err),
			}
		}
		if wasPending {
			h.markTXKeyUpdatePending()
		}
		return false, fmt.Errorf("ktls: sendmsg KeyUpdate: %w", err)
	}

	var zeroSeq [8]byte
	err = h.setCryptoInfo(TLS_TX, TLS_1_3_VERSION, h.cipherSuiteID, newTxKey, newTxIV, zeroSeq[:])
	zeroBytes(newTxKey)
	zeroBytes(newTxIV)
	if err != nil {
		zeroBytes(newTxSecret)
		h.failClosedTX()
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
	h.writeRecords.Store(0)
	h.rotationFailures.Store(0)
	h.txUnreconciledBytes = 0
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
	if h.closed.Load() || h.txBroken.Load() || h.txHalfClosed.Load() {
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
// Concurrent callers block until zeroing completes.
func (h *KTLSKeyUpdateHandler) Close() {
	if h == nil {
		return
	}
	h.closed.Store(true)
	h.txKeyUpdatePending.Store(false)
	h.zeroOnce.Do(func() {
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
	})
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

func parseTLSRecordTypeCmsg(oob []byte) (byte, error) {
	hdrLen := syscall.CmsgLen(0)
	var recordType byte
	for i := 0; i+hdrLen <= len(oob); {
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[i]))
		cmsgLen := uint64(h.Len)
		if cmsgLen < uint64(hdrLen) || cmsgLen > uint64(len(oob)-i) {
			return 0, &controlRecordProtocolError{err: fmt.Errorf("parse cmsg: %w", syscall.EINVAL)}
		}
		dataLen := int(cmsgLen - uint64(hdrLen))
		if h.Level == SOL_TLS && h.Type == TLS_GET_RECORD_TYPE && dataLen >= 1 {
			recordType = oob[i+hdrLen]
		}
		step := syscall.CmsgSpace(dataLen)
		if step <= 0 {
			return 0, &controlRecordProtocolError{err: fmt.Errorf("parse cmsg: %w", syscall.EINVAL)}
		}
		i += step
	}
	if recordType == 0 {
		return 0, &controlRecordProtocolError{err: fmt.Errorf("no TLS_GET_RECORD_TYPE cmsg")}
	}
	return recordType, nil
}

func finishRecvControlRecord(oob []byte, n, oobn, flags int, readErr, opErr error) (byte, int, error) {
	if readErr != nil {
		return 0, 0, fmt.Errorf("recvmsg poll: %w", readErr)
	}
	if opErr != nil {
		return 0, 0, fmt.Errorf("recvmsg: %w", opErr)
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return 0, 0, &controlRecordProtocolError{err: fmt.Errorf("ktls: control record truncated (MSG_TRUNC)")}
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		return 0, 0, &controlRecordProtocolError{err: fmt.Errorf("ktls: control message truncated (MSG_CTRUNC)")}
	}
	if n == 0 && oobn == 0 {
		return 0, 0, io.EOF
	}
	recordType, err := parseTLSRecordTypeCmsg(oob[:oobn])
	if err != nil {
		return 0, 0, err
	}
	return recordType, n, nil
}

func recvControlRecord(rawConn syscall.RawConn, buf []byte) (recordType byte, n int, err error) {
	if rawConn == nil {
		return 0, 0, fmt.Errorf("ktls: nil rawConn")
	}
	oobSpace := syscall.CmsgSpace(1)
	var (
		oobn     int
		flags    int
		opErr    error
		parseErr error
	)
	readErr := rawConn.Read(func(fd uintptr) bool {
		var stackOOB [3]uint64
		oob := unsafe.Slice((*byte)(unsafe.Pointer(&stackOOB[0])), len(stackOOB)*8)
		if oobSpace > len(oob) {
			oob = make([]byte, oobSpace)
		} else {
			oob = oob[:oobSpace]
		}
		for {
			n, oobn, flags, _, opErr = syscall.Recvmsg(int(fd), buf, oob, 0)
			if opErr == syscall.EINTR {
				continue
			}
			if opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK {
				return false
			}
			if opErr == nil && flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) == 0 && (n != 0 || oobn != 0) {
				recordType, parseErr = parseTLSRecordTypeCmsg(oob[:oobn])
			}
			return true
		}
	})
	if readErr != nil {
		return 0, 0, fmt.Errorf("recvmsg poll: %w", readErr)
	}
	if opErr != nil {
		return 0, 0, fmt.Errorf("recvmsg: %w", opErr)
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return 0, 0, &controlRecordProtocolError{err: fmt.Errorf("ktls: control record truncated (MSG_TRUNC)")}
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		return 0, 0, &controlRecordProtocolError{err: fmt.Errorf("ktls: control message truncated (MSG_CTRUNC)")}
	}
	if n == 0 && oobn == 0 {
		return 0, 0, io.EOF
	}
	if parseErr != nil {
		return 0, 0, parseErr
	}
	return recordType, n, nil
}

func recvControlRecordWith(
	rawConn syscall.RawConn,
	buf []byte,
	recvmsg func(fd int, p, oob []byte, flags int) (n, oobn, recvflags int, from syscall.Sockaddr, err error),
) (recordType byte, n int, err error) {
	if rawConn == nil {
		return 0, 0, fmt.Errorf("ktls: nil rawConn")
	}
	oobSpace := syscall.CmsgSpace(1)
	var stackOOB [3]uint64
	oob := unsafe.Slice((*byte)(unsafe.Pointer(&stackOOB[0])), len(stackOOB)*8)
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
		for {
			n, oobn, flags, _, opErr = recvmsg(int(fd), buf, oob, 0)
			if opErr == syscall.EINTR {
				continue
			}
			if opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK {
				return false
			}
			return true
		}
	})
	return finishRecvControlRecord(oob, n, oobn, flags, readErr, opErr)
}

func encodeTLSRecordTypeCmsg(oob []byte, recordType byte) {
	cmsg := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	cmsg.Level = SOL_TLS
	cmsg.Type = TLS_SET_RECORD_TYPE
	cmsg.SetLen(syscall.CmsgLen(1))
	oob[syscall.CmsgLen(0)] = recordType
}

func sendControlRecord(rawConn syscall.RawConn, recordType byte, data []byte) (wireSent bool, err error) {
	if rawConn == nil {
		return false, fmt.Errorf("ktls: nil rawConn")
	}
	oobSpace := syscall.CmsgSpace(1)
	var (
		sent  int
		opErr error
	)
	writeErr := rawConn.Write(func(fd uintptr) bool {
		var stackOOB [3]uint64
		oob := unsafe.Slice((*byte)(unsafe.Pointer(&stackOOB[0])), len(stackOOB)*8)
		if oobSpace > len(oob) {
			oob = make([]byte, oobSpace)
		} else {
			oob = oob[:oobSpace]
		}
		encodeTLSRecordTypeCmsg(oob, recordType)
		for {
			sent, opErr = unix.SendmsgN(int(fd), data, oob, nil, 0)
			if opErr == syscall.EINTR {
				sent = 0
				continue
			}
			if (opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK) && sent <= 0 {
				sent = 0
				return false
			}
			return true
		}
	})
	return finishSendControlRecord(len(data), sent, writeErr, opErr)
}

func sendControlRecordNonBlock(rawConn syscall.RawConn, recordType byte, data []byte) (wireSent bool, err error) {
	if rawConn == nil {
		return false, fmt.Errorf("ktls: nil rawConn")
	}
	oobSpace := syscall.CmsgSpace(1)
	var (
		sent  int
		opErr error
	)
	// Use Control + MSG_DONTWAIT rather than Write so a peer parked in
	// RawConn.Write (holding poll.FD writeLock) cannot stall RX KeyUpdate(1).
	ctrlErr := rawConn.Control(func(fd uintptr) {
		var stackOOB [3]uint64
		oob := unsafe.Slice((*byte)(unsafe.Pointer(&stackOOB[0])), len(stackOOB)*8)
		if oobSpace > len(oob) {
			oob = make([]byte, oobSpace)
		} else {
			oob = oob[:oobSpace]
		}
		encodeTLSRecordTypeCmsg(oob, recordType)
		for {
			sent, opErr = unix.SendmsgN(int(fd), data, oob, nil, unix.MSG_DONTWAIT)
			if opErr == syscall.EINTR {
				sent = 0
				continue
			}
			if (opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK) && sent <= 0 {
				sent = 0
				opErr = errWouldBlock
			}
			return
		}
	})
	return finishSendControlRecord(len(data), sent, ctrlErr, opErr)
}

func sendControlRecordWith(
	rawConn syscall.RawConn,
	recordType byte,
	data []byte,
	sendmsgN func(fd int, p, oob []byte, to unix.Sockaddr, flags int) (int, error),
) (wireSent bool, err error) {
	return sendControlRecordModeWith(rawConn, recordType, data, false, sendmsgN)
}

func sendControlRecordNonBlockWith(
	rawConn syscall.RawConn,
	recordType byte,
	data []byte,
	sendmsgN func(fd int, p, oob []byte, to unix.Sockaddr, flags int) (int, error),
) (wireSent bool, err error) {
	return sendControlRecordModeWith(rawConn, recordType, data, true, sendmsgN)
}

func sendControlRecordModeWith(
	rawConn syscall.RawConn,
	recordType byte,
	data []byte,
	nonBlock bool,
	sendmsgN func(fd int, p, oob []byte, to unix.Sockaddr, flags int) (int, error),
) (wireSent bool, err error) {
	if rawConn == nil {
		return false, fmt.Errorf("ktls: nil rawConn")
	}
	oobSpace := syscall.CmsgSpace(1)
	var stackOOB [3]uint64
	oob := unsafe.Slice((*byte)(unsafe.Pointer(&stackOOB[0])), len(stackOOB)*8)
	if oobSpace > len(oob) {
		oob = make([]byte, oobSpace)
	} else {
		oob = oob[:oobSpace]
	}
	encodeTLSRecordTypeCmsg(oob, recordType)

	var (
		sent    int
		opErr   error
		pollErr error
	)
	if nonBlock {
		pollErr = rawConn.Control(func(fd uintptr) {
			for {
				sent, opErr = sendmsgN(int(fd), data, oob, nil, unix.MSG_DONTWAIT)
				if opErr == syscall.EINTR {
					sent = 0
					continue
				}
				if (opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK) && sent <= 0 {
					sent = 0
					opErr = errWouldBlock
				}
				return
			}
		})
	} else {
		pollErr = rawConn.Write(func(fd uintptr) bool {
			for {
				sent, opErr = sendmsgN(int(fd), data, oob, nil, 0)
				if opErr == syscall.EINTR {
					sent = 0
					continue
				}
				if (opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK) && sent <= 0 {
					sent = 0
					return false
				}
				return true
			}
		})
	}
	return finishSendControlRecord(len(data), sent, pollErr, opErr)
}

func finishSendControlRecord(wantLen, sent int, pollErr, opErr error) (bool, error) {
	if pollErr != nil {
		return sent > 0, fmt.Errorf("sendmsg poll: %w", pollErr)
	}
	if opErr != nil {
		return sent > 0, opErr
	}
	if sent != wantLen {
		return sent > 0, io.ErrShortWrite
	}
	return true, nil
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
