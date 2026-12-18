//go:build !linux

package tls

import (
	gotls "crypto/tls"
	"errors"
	"io"
	gonet "net"

	"github.com/xtls/xray-core/common/buf"
)

// ErrKTLSPromotionFatal indicates that kTLS promotion failed after TLS_RX was
// already installed on the socket and the socket has been closed fail-closed.
var ErrKTLSPromotionFatal = errors.New("ktls: fatal promotion error after TLS_RX commit; socket closed")

var errKTLSUnsupported = errors.New("ktls: unsupported on this platform")

// TLSRecordState holds post-handshake record state extracted prior to kTLS
// promotion (unused stub on non-Linux platforms).
type TLSRecordState struct {
	TxSeq []byte
	RxSeq []byte
}

// ExtractTLSRecordState always fails closed on non-Linux platforms.
func ExtractTLSRecordState(conn any) (TLSRecordState, error) {
	return TLSRecordState{}, errKTLSUnsupported
}

// KTLSState tracks the kTLS state for a connection.
type KTLSState struct {
	Enabled          bool
	TxReady          bool
	RxReady          bool
	keyUpdateHandler *KTLSKeyUpdateHandler
}

// Read returns net.ErrClosed on non-Linux platforms where kTLS is never enabled.
func (s *KTLSState) Read([]byte) (int, error) {
	return 0, gonet.ErrClosed
}

// Write returns net.ErrClosed on non-Linux platforms where kTLS is never enabled.
func (s *KTLSState) Write([]byte) (int, error) {
	return 0, gonet.ErrClosed
}

// WriteMultiBuffer returns net.ErrClosed on non-Linux platforms where kTLS is never enabled.
func (s *KTLSState) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return gonet.ErrClosed
}

// ReadMultiBuffer returns net.ErrClosed on non-Linux platforms where kTLS is never enabled.
func (s *KTLSState) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return nil, gonet.ErrClosed
}

// CloseWrite returns net.ErrClosed on non-Linux platforms where kTLS is never enabled.
func (s *KTLSState) CloseWrite(bool) error {
	return gonet.ErrClosed
}

// Close is a no-op on non-Linux platforms.
func (s *KTLSState) Close(bool) error {
	return nil
}

// TCPConn returns nil on non-Linux platforms.
func (s *KTLSState) TCPConn() *gonet.TCPConn {
	return nil
}

// WithTXLock returns net.ErrClosed on non-Linux platforms where kTLS is never enabled.
func (s *KTLSState) WithTXLock(func(tcpConn *gonet.TCPConn) (int64, error)) (int64, error) {
	return 0, gonet.ErrClosed
}

// KeyCapture is a no-op stub on non-Linux platforms.
type KeyCapture struct {
	originalWriter io.Writer
}

// NewKeyCapture returns a no-op KeyCapture on non-Linux platforms.
func NewKeyCapture(onServerTrafficSecret func()) *KeyCapture {
	return &KeyCapture{}
}

// WrapKeyLogWriter returns prev unchanged on non-Linux platforms.
func (kc *KeyCapture) WrapKeyLogWriter(prev io.Writer) io.Writer {
	return prev
}

// Write forwards to any wrapped writer on non-Linux platforms.
func (kc *KeyCapture) Write(p []byte) (int, error) {
	if kc != nil && kc.originalWriter != nil {
		return kc.originalWriter.Write(p)
	}
	return len(p), nil
}

// Clear is a no-op on non-Linux platforms.
func (kc *KeyCapture) Clear() {}

// setupKeyCapture is a no-op on non-Linux platforms.
func setupKeyCapture(config *gotls.Config) (*gotls.Config, *KeyCapture) {
	return config, nil
}

// PromoteTLS13Conn is a no-op on non-Linux platforms, returning (nil, nil) so
// callers stay in userspace TLS.
func PromoteTLS13Conn(tlsConn any, rawConn gonet.Conn, cipherSuite uint16, isClient bool, capture *KeyCapture) (*KTLSState, error) {
	if capture != nil {
		capture.Clear()
	}
	return nil, nil
}

func enableKTLS(conn *Conn) (*KTLSState, error) {
	return nil, nil
}

// TryEnableKTLS is a no-op on non-Linux platforms.
func TryEnableKTLS(conn *Conn) (KTLSState, error) {
	return KTLSState{}, nil
}

// KTLSSupported returns false on non-Linux platforms.
func KTLSSupported() bool {
	return false
}

// KTLSSupportedCached returns false on non-Linux platforms.
func KTLSSupportedCached() bool {
	return false
}
