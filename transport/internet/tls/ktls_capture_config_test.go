//go:build linux

package tls

import (
	"bytes"
	gotls "crypto/tls"
	"encoding/hex"
	"sync"
	"testing"
)

func TestSetupKeyCaptureClonesConfig(t *testing.T) {
	var original bytes.Buffer
	config := &gotls.Config{
		KeyLogWriter: &original,
	}
	originalWriter := config.KeyLogWriter

	cloned, capture := setupKeyCapture(config)
	if cloned == nil {
		t.Fatal("expected cloned config")
	}
	if capture == nil {
		t.Fatal("expected key capture")
	}
	if cloned == config {
		t.Fatal("expected setupKeyCapture to clone tls.Config")
	}
	if config.KeyLogWriter != originalWriter {
		t.Fatal("expected original tls.Config.KeyLogWriter to stay unchanged")
	}
	if capture.originalWriter != originalWriter {
		t.Fatal("expected capture to chain original writer")
	}
	if _, ok := cloned.KeyLogWriter.(*KeyCapture); !ok {
		t.Fatal("expected cloned config KeyLogWriter to be *KeyCapture")
	}
}

func TestKeyCaptureOnServerTrafficSecretAndWrap(t *testing.T) {
	var events []string
	var hookCount int
	var kc *KeyCapture
	kc = NewKeyCapture(func() {
		hookCount++
		events = append(events, "hook")
		// Calling secrets() inside the hook proves kc.mu is NOT held during callback.
		_, ss := kc.secrets()
		if len(ss) != 32 {
			t.Errorf("expected 32-byte server secret inside hook, got %d", len(ss))
		}
	})

	var chained bytes.Buffer
	prev := &testWriter{onWrite: func(p []byte) (int, error) {
		events = append(events, "chain")
		return chained.Write(p)
	}}
	w := kc.WrapKeyLogWriter(prev)
	if w != kc {
		t.Fatal("expected WrapKeyLogWriter to return kc")
	}
	// Self-wrap must not create an infinite cycle.
	kc.WrapKeyLogWriter(kc)

	clientHex := "0011223344556677889900aabbccddeeff0011223344556677889900aabbccddeeff"
	serverHex := "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211"
	if _, err := w.Write([]byte("CLIENT_TRAFFIC_SECRET_0 0000 " + clientHex + "\n")); err != nil {
		t.Fatal(err)
	}
	if hookCount != 0 {
		t.Fatalf("hook should not fire on CLIENT_TRAFFIC_SECRET_0, got %d", hookCount)
	}

	// Malformed hex must not fire hook.
	if _, err := w.Write([]byte("SERVER_TRAFFIC_SECRET_0 0000 nothex!\n")); err != nil {
		t.Fatal(err)
	}
	if hookCount != 0 {
		t.Fatalf("hook should not fire on malformed hex, got %d", hookCount)
	}

	if _, err := w.Write([]byte("SERVER_TRAFFIC_SECRET_0 0000 " + serverHex + "\n")); err != nil {
		t.Fatal(err)
	}
	if hookCount != 1 {
		t.Fatalf("expected hook to fire once, got %d", hookCount)
	}
	// Hook fires synchronously before chained writer returns.
	if len(events) < 2 || events[len(events)-2] != "hook" || events[len(events)-1] != "chain" {
		t.Fatalf("unexpected callback ordering: %v", events)
	}

	// Second SERVER_TRAFFIC_SECRET_0 must NOT fire hook again.
	if _, err := w.Write([]byte("SERVER_TRAFFIC_SECRET_0 0000 " + serverHex + "\n")); err != nil {
		t.Fatal(err)
	}
	if hookCount != 1 {
		t.Fatalf("expected hook to fire at most once, got %d", hookCount)
	}

	cs, ss := kc.secrets()
	wantC, _ := hex.DecodeString(clientHex)
	wantS, _ := hex.DecodeString(serverHex)
	if !bytes.Equal(cs, wantC) || !bytes.Equal(ss, wantS) {
		t.Fatal("captured secrets mismatch")
	}

	// Concurrent idempotent Clear() and Write() must be race-free.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kc.Clear()
		}()
	}
	wg.Wait()

	// Post-Clear writes still chain to original writer, but do not repopulate secrets.
	if _, err := w.Write([]byte("SERVER_TRAFFIC_SECRET_0 0000 " + serverHex + "\n")); err != nil {
		t.Fatal(err)
	}
	if cs2, ss2 := kc.secrets(); cs2 != nil || ss2 != nil {
		t.Fatalf("expected nil secrets after Clear, got len=%d/%d", len(cs2), len(ss2))
	}
	if chained.Len() == 0 {
		t.Fatal("expected original writer to receive chained lines")
	}

	// Nil receiver Clear and WrapKeyLogWriter are safe.
	var nilKC *KeyCapture
	nilKC.Clear()
	if got := nilKC.WrapKeyLogWriter(prev); got != prev {
		t.Fatal("expected nil KeyCapture.WrapKeyLogWriter to return prev")
	}
}
