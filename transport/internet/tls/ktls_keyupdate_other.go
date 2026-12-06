//go:build !linux

package tls

import "syscall"

// KTLSKeyUpdateHandler is a no-op on non-Linux platforms.
type KTLSKeyUpdateHandler struct{}

// CipherSuiteID returns 0 on non-Linux platforms.
func (h *KTLSKeyUpdateHandler) CipherSuiteID() uint16 { return 0 }

// Handle is a no-op on non-Linux platforms.
func (h *KTLSKeyUpdateHandler) Handle() error { return nil }

// InitiateUpdate is a no-op on non-Linux platforms.
func (h *KTLSKeyUpdateHandler) InitiateUpdate() error { return nil }

// Close is a no-op on non-Linux platforms.
func (h *KTLSKeyUpdateHandler) Close() {}

// IsClosed always returns true on non-Linux platforms.
func (h *KTLSKeyUpdateHandler) IsClosed() bool { return true }

func newKTLSKeyUpdateHandler(rawConn syscall.RawConn, cipherSuiteID uint16, isClient bool, rxSecret, txSecret []byte) *KTLSKeyUpdateHandler {
	return nil
}

// IsKeyExpired always returns false on non-Linux platforms.
func IsKeyExpired(err error) bool { return false }

func isKeyExpired(err error) bool { return false }

func isEIO(err error) bool { return false }

func isKeyRotationDesync(err error) bool { return false }
