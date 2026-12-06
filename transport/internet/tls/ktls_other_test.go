//go:build !linux

package tls

import (
	"bytes"
	"errors"
	gonet "net"
	"testing"
)

func TestKTLSNotSupported(t *testing.T) {
	if KTLSSupported() {
		t.Fatal("KTLSSupported should return false on non-Linux")
	}
	if ErrKTLSPromotionFatal == nil {
		t.Fatal("ErrKTLSPromotionFatal must be non-nil on non-Linux")
	}

	state, err := TryEnableKTLS(&Conn{})
	if err != nil {
		t.Fatalf("TryEnableKTLS err = %v, want nil", err)
	}
	if state.Enabled || state.TxReady || state.RxReady {
		t.Fatal("TryEnableKTLS should return empty state on non-Linux")
	}
	var nilHandler *KTLSKeyUpdateHandler
	if !nilHandler.IsClosed() || !(&KTLSKeyUpdateHandler{}).IsClosed() {
		t.Fatal("KTLSKeyUpdateHandler.IsClosed should return true on non-Linux")
	}
	var nilConn *Conn
	nilConn.ClearKeyCapture()

	if _, err := ExtractTLSRecordState(nil); err == nil {
		t.Fatal("ExtractTLSRecordState should fail closed on non-Linux")
	}
	var _ TLSRecordState

	var buf bytes.Buffer
	kc := NewKeyCapture(func() {})
	if got := kc.WrapKeyLogWriter(&buf); got != &buf {
		t.Fatal("WrapKeyLogWriter should return prev unchanged on non-Linux")
	}
	if st, err := PromoteTLS13Conn(nil, nil, 0x1301, false, kc); st != nil || err != nil {
		t.Fatalf("PromoteTLS13Conn = (%v, %v), want (nil, nil)", st, err)
	}
	kc.Clear()

	if _, err := state.Read(nil); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("Read err = %v, want net.ErrClosed", err)
	}
	if _, err := state.Write(nil); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("Write err = %v, want net.ErrClosed", err)
	}
	if err := state.CloseWrite(false); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("CloseWrite err = %v, want net.ErrClosed", err)
	}
	if err := state.Close(false); err != nil {
		t.Fatalf("Close err = %v, want nil", err)
	}
	if state.TCPConn() != nil {
		t.Fatal("TCPConn should return nil on non-Linux")
	}
	if _, err := state.WithTXLock(nil); !errors.Is(err, gonet.ErrClosed) {
		t.Fatalf("WithTXLock err = %v, want net.ErrClosed", err)
	}
}
