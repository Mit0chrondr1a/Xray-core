package encryption

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestStoreSessionUsesEncodedTicketLifetime(t *testing.T) {
	i := &ServerInstance{
		Lasts:    make(map[int64][][16]byte),
		Sessions: make(map[[16]byte]*ServerSession),
	}

	rawSeconds := 90000
	ticket := [16]byte{}
	copy(ticket[:], EncodeLength(rawSeconds))
	pfsKey := []byte{1, 2, 3, 4}
	nowUnix := int64(1_700_000_000)

	if ok := i.storeSession(ticket, pfsKey, nowUnix); !ok {
		t.Fatal("storeSession should keep a ticket with positive encoded lifetime")
	}

	encodedSeconds := int64(DecodeLength(ticket[:2]))
	wantMinute := (nowUnix+encodedSeconds)/60 + 2
	got := i.Lasts[wantMinute]
	if len(got) != 1 || got[0] != ticket {
		t.Fatalf("Lasts[%d] = %x, want [%x]", wantMinute, got, ticket)
	}

	legacyMinute := (nowUnix+86400)/60 + 2
	if legacyMinute != wantMinute {
		if got := i.Lasts[legacyMinute]; len(got) > 0 {
			t.Fatalf("ticket retained at legacy capped minute %d; expected encoded lifetime minute %d", legacyMinute, wantMinute)
		}
	}
	if s := i.Sessions[ticket]; s == nil {
		t.Fatal("session was not stored")
	}
}

func TestStoreSessionRejectsZeroEncodedLifetime(t *testing.T) {
	i := &ServerInstance{
		Lasts:    make(map[int64][][16]byte),
		Sessions: make(map[[16]byte]*ServerSession),
	}

	ticket := [16]byte{}
	copy(ticket[:], EncodeLength(1<<16))
	pfsKey := []byte{9, 8, 7, 6}

	if ok := i.storeSession(ticket, pfsKey, 0); ok {
		t.Fatal("storeSession should reject a ticket with zero encoded lifetime")
	}
	if len(i.Lasts) != 0 {
		t.Fatalf("Lasts should be empty, got %d entries", len(i.Lasts))
	}
	if len(i.Sessions) != 0 {
		t.Fatalf("Sessions should be empty, got %d entries", len(i.Sessions))
	}
	for idx, b := range pfsKey {
		if b != 0 {
			t.Fatalf("pfsKey[%d] = %d, want 0 after clear()", idx, b)
		}
	}
}

func TestEvictionUsesExpiryOrderWithMixedTicketLifetimes(t *testing.T) {
	i := &ServerInstance{
		Lasts:    make(map[int64][][16]byte),
		Sessions: make(map[[16]byte]*ServerSession),
	}

	nowUnix := int64(1_700_000_000)
	longTicket := [16]byte{}
	shortTicket := [16]byte{}
	copy(longTicket[:], EncodeLength(180))
	copy(shortTicket[:], EncodeLength(60))

	if ok := i.storeSession(longTicket, []byte{1}, nowUnix); !ok {
		t.Fatal("failed to store long ticket")
	}
	if ok := i.storeSession(shortTicket, []byte{2}, nowUnix); !ok {
		t.Fatal("failed to store short ticket")
	}

	shortMinute := (nowUnix+int64(DecodeLength(shortTicket[:2])))/60 + 2
	longMinute := (nowUnix+int64(DecodeLength(longTicket[:2])))/60 + 2
	if shortMinute >= longMinute {
		t.Fatalf("expected short expiry minute < long expiry minute, got short=%d long=%d", shortMinute, longMinute)
	}

	i.RWLock.Lock()
	i.evictExpiredSessionsLocked(shortMinute)
	i.RWLock.Unlock()
	if i.Sessions[shortTicket] != nil {
		t.Fatal("short-lived ticket should be evicted at its expiry minute")
	}
	if i.Sessions[longTicket] == nil {
		t.Fatal("long-lived ticket was evicted too early")
	}

	i.RWLock.Lock()
	i.evictExpiredSessionsLocked(longMinute)
	i.RWLock.Unlock()
	if i.Sessions[longTicket] != nil {
		t.Fatal("long-lived ticket should be evicted at its expiry minute")
	}
}

func TestServerInstanceCloseClearsKeysAndRejectsStore(t *testing.T) {
	i := &ServerInstance{
		Lasts:    make(map[int64][][16]byte),
		Sessions: make(map[[16]byte]*ServerSession),
		stopCh:   make(chan struct{}),
	}
	pfs := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ticket := [16]byte{}
	copy(ticket[:], EncodeLength(120))
	if !i.storeSession(ticket, pfs, 1_700_000_000) {
		t.Fatal("storeSession failed")
	}
	_ = i.Close()
	for idx, b := range pfs {
		if b != 0 {
			t.Fatalf("pfs[%d] = %d, want 0 after Close()", idx, b)
		}
	}
	pfs2 := []byte{9, 9, 9, 9}
	var t2 [16]byte
	copy(t2[:], EncodeLength(120))
	t2[15] = 1
	if i.storeSession(t2, pfs2, 1_700_000_000) {
		t.Fatal("storeSession should reject writes after Close()")
	}
}

func TestCommonConnWriteMultiBufferRoundTrip(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	key := make([]byte, 96)
	for idx := range key {
		key[idx] = byte(idx + 1)
	}
	writer := NewCommonConn(left, true)
	writer.UnitedKey = key
	writer.AEAD = NewAEAD([]byte("w"), key, true)
	writer.PeerAEAD = NewAEAD([]byte("r"), key, true)
	reader := NewCommonConn(right, true)
	reader.UnitedKey = key
	reader.AEAD = NewAEAD([]byte("r"), key, true)
	reader.PeerAEAD = NewAEAD([]byte("w"), key, true)

	want := bytes.Repeat([]byte("A"), 9000)
	var mb buf.MultiBuffer
	b1 := buf.New()
	b1.Write(want[:100])
	b2 := buf.New()
	b2.Write(want[100:200])
	b3 := buf.New()
	b3.Write(want[200:8392])
	b4 := buf.New()
	b4.Write(want[8392:])
	mb = append(mb, b1, b2, b3, b4)

	errCh := make(chan error, 1)
	go func() {
		errCh <- writer.WriteMultiBuffer(mb)
		if err := left.Close(); err != nil {
			_ = err
		}
	}()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("ReadFull error = %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMultiBuffer error = %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("round-trip mismatch")
	}
}

type closeWriteRecorderConn struct {
	net.Conn
	closeWrites int
	closes      int
}

func (c *closeWriteRecorderConn) CloseWrite() error {
	c.closeWrites++
	return nil
}

func (c *closeWriteRecorderConn) Close() error {
	c.closes++
	return c.Conn.Close()
}

func TestCommonConnCloseWritePreservesHalfClose(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()

	rec := &closeWriteRecorderConn{Conn: left}
	cc := NewCommonConn(rec, true)
	w := buf.NewWriter(cc)
	cw, ok := w.(interface{ Close() error })
	if !ok {
		t.Fatalf("expected buf.Writer to implement Close, got %T", w)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}
	if rec.closeWrites != 1 {
		t.Fatalf("closeWrites = %d, want 1", rec.closeWrites)
	}
	if rec.closes != 0 {
		t.Fatalf("closes = %d, want 0 (half-close must not full-close)", rec.closes)
	}
	_ = left.Close()
}
