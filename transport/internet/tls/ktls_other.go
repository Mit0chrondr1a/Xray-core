//go:build !linux

package tls

import (
	gotls "crypto/tls"
	gonet "net"
	"sync/atomic"
)

// KTLSState tracks the kTLS state for a connection.
type KTLSState struct {
	Enabled          bool
	TxReady          bool
	RxReady          bool
	keyUpdateHandler *KTLSKeyUpdateHandler
}

func (s *KTLSState) read([]byte) (int, error) {
	return 0, gonet.ErrClosed
}

func (s *KTLSState) write([]byte, *atomic.Uint64, *atomic.Uint32) (int, error) {
	return 0, gonet.ErrClosed
}

func (s *KTLSState) close(fallback gonet.Conn) error {
	if fallback != nil {
		return fallback.Close()
	}
	return nil
}

// keyCapture is unused on non-Linux platforms.
type keyCapture struct{}

// setupKeyCapture is a no-op on non-Linux platforms.
func setupKeyCapture(config *gotls.Config) (*gotls.Config, *keyCapture) {
	return config, nil
}

func enableKTLS(conn *Conn) (KTLSState, error) {
	return KTLSState{}, nil
}

// TryEnableKTLS is a no-op on non-Linux platforms.
func TryEnableKTLS(conn *Conn) KTLSState {
	return KTLSState{}
}

// KTLSSupported returns false on non-Linux platforms.
func KTLSSupported() bool {
	return false
}

// KTLSProbeRefreshEpoch returns zero on non-Linux platforms.
func KTLSProbeRefreshEpoch() uint64 {
	return 0
}
