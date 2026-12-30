package encoding_test

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vmess"
	. "github.com/xtls/xray-core/proxy/vmess/encoding"
)

func toAccount(a *vmess.Account) protocol.Account {
	account, err := a.AsAccount()
	common.Must(err)
	return account
}

func TestRequestSerialization(t *testing.T) {
	user := &protocol.MemoryUser{
		Level: 0,
		Email: "test@example.com",
	}
	id := uuid.New()
	account := &vmess.Account{
		Id: id.String(),
	}
	user.Account = toAccount(account)

	expectedRequest := &protocol.RequestHeader{
		Version:  1,
		User:     user,
		Command:  protocol.RequestCommandTCP,
		Address:  net.DomainAddress("www.example.com"),
		Port:     net.Port(443),
		Security: protocol.SecurityType_AES128_GCM,
	}

	buffer := buf.New()
	client := NewClientSession(context.TODO(), 0)
	common.Must(client.EncodeRequestHeader(expectedRequest, buffer))

	buffer2 := buf.New()
	buffer2.Write(buffer.Bytes())

	sessionHistory := NewSessionHistory()
	defer common.Close(sessionHistory)

	userValidator := vmess.NewTimedUserValidator()
	userValidator.Add(user)
	defer common.Close(userValidator)

	server := NewServerSession(userValidator, sessionHistory)
	actualRequest, err := server.DecodeRequestHeader(buffer, false)
	common.Must(err)

	if r := cmp.Diff(actualRequest, expectedRequest, cmp.AllowUnexported(protocol.ID{})); r != "" {
		t.Error(r)
	}

	_, err = server.DecodeRequestHeader(buffer2, false)
	// anti replay attack
	if err == nil {
		t.Error("nil error")
	}
}

func TestInvalidRequest(t *testing.T) {
	user := &protocol.MemoryUser{
		Level: 0,
		Email: "test@example.com",
	}
	id := uuid.New()
	account := &vmess.Account{
		Id: id.String(),
	}
	user.Account = toAccount(account)

	expectedRequest := &protocol.RequestHeader{
		Version:  1,
		User:     user,
		Command:  protocol.RequestCommand(100),
		Address:  net.DomainAddress("www.example.com"),
		Port:     net.Port(443),
		Security: protocol.SecurityType_AES128_GCM,
	}

	buffer := buf.New()
	client := NewClientSession(context.TODO(), 0)
	common.Must(client.EncodeRequestHeader(expectedRequest, buffer))

	buffer2 := buf.New()
	buffer2.Write(buffer.Bytes())

	sessionHistory := NewSessionHistory()
	defer common.Close(sessionHistory)

	userValidator := vmess.NewTimedUserValidator()
	userValidator.Add(user)
	defer common.Close(userValidator)

	server := NewServerSession(userValidator, sessionHistory)
	_, err := server.DecodeRequestHeader(buffer, false)
	if err == nil {
		t.Error("nil error")
	}
}

func TestMuxRequest(t *testing.T) {
	user := &protocol.MemoryUser{
		Level: 0,
		Email: "test@example.com",
	}
	id := uuid.New()
	account := &vmess.Account{
		Id: id.String(),
	}
	user.Account = toAccount(account)

	expectedRequest := &protocol.RequestHeader{
		Version:  1,
		User:     user,
		Command:  protocol.RequestCommandMux,
		Security: protocol.SecurityType_AES128_GCM,
		Address:  net.DomainAddress("v1.mux.cool"),
	}

	buffer := buf.New()
	client := NewClientSession(context.TODO(), 0)
	common.Must(client.EncodeRequestHeader(expectedRequest, buffer))

	buffer2 := buf.New()
	buffer2.Write(buffer.Bytes())

	sessionHistory := NewSessionHistory()
	defer common.Close(sessionHistory)

	userValidator := vmess.NewTimedUserValidator()
	userValidator.Add(user)
	defer common.Close(userValidator)

	server := NewServerSession(userValidator, sessionHistory)
	actualRequest, err := server.DecodeRequestHeader(buffer, false)
	common.Must(err)

	if r := cmp.Diff(actualRequest, expectedRequest, cmp.AllowUnexported(protocol.ID{})); r != "" {
		t.Error(r)
	}
}

func TestGenerateChunkNonceStopsAfterUint16Max(t *testing.T) {
	base := make([]byte, 12)
	gen := GenerateChunkNonce(base, 12)
	for i := 0; i <= 65535; i++ {
		if iv := gen(); len(iv) != 12 {
			t.Fatalf("nonce %d len = %d, want 12", i, len(iv))
		}
	}
	if iv := gen(); iv != nil {
		t.Fatalf("expected nil after 65536 nonces, got %x", iv)
	}

	auth := &crypto.AEADAuthenticator{
		AEAD:           crypto.NewAesGcm(make([]byte, 16)),
		NonceGenerator: gen,
	}
	if _, err := auth.Seal(nil, []byte("x")); err == nil {
		t.Fatal("expected AEADAuthenticator.Seal to fail after nonce exhaustion")
	}
}

func TestDecodeRequestHeaderSkipsDrainWhenShouldDrainFalse(t *testing.T) {
	user := &protocol.MemoryUser{
		Level: 0,
		Email: "test@example.com",
	}
	id := uuid.New()
	user.Account = toAccount(&vmess.Account{Id: id.String()})

	buffer := buf.New()
	defer buffer.Release()
	client := NewClientSession(context.TODO(), 0)
	common.Must(client.EncodeRequestHeader(&protocol.RequestHeader{
		Version:  1,
		User:     user,
		Command:  protocol.RequestCommandTCP,
		Address:  net.DomainAddress("www.example.com"),
		Port:     net.Port(443),
		Security: protocol.SecurityType_AES128_GCM,
	}, buffer))

	// Truncate right after authID (16 bytes) + partial header length so OpenVMessAEADHeader returns shouldDrain=false.
	truncated := bytes.NewReader(buffer.Bytes()[:20])

	sessionHistory := NewSessionHistory()
	defer common.Close(sessionHistory)
	userValidator := vmess.NewTimedUserValidator()
	common.Must(userValidator.Add(user))
	defer common.Close(userValidator)

	server := NewServerSession(userValidator, sessionHistory)
	_, err := server.DecodeRequestHeader(truncated, true)
	if err == nil {
		t.Fatal("expected error for truncated AEAD header")
	}
	if got := err.Error(); !bytes.Contains([]byte(got), []byte("drain skipped")) {
		t.Fatalf("expected drain skipped error, got %q", got)
	}
}

func TestAEADAuthenticatedLengthNonceExhaustionReturnsError(t *testing.T) {
	run := func(t *testing.T, name string, cmd protocol.RequestCommand, clientSide bool) {
		t.Run(name, func(t *testing.T) {
			user := &protocol.MemoryUser{Level: 0, Email: "test@example.com"}
			id := uuid.New()
			user.Account = toAccount(&vmess.Account{Id: id.String()})
			req := &protocol.RequestHeader{
				Version:  1,
				User:     user,
				Command:  cmd,
				Option:   protocol.RequestOptionChunkStream | protocol.RequestOptionAuthenticatedLength,
				Address:  net.DomainAddress("example.com"),
				Port:     net.Port(443),
				Security: protocol.SecurityType_AES128_GCM,
			}

			var writer buf.Writer
			if clientSide {
				client := NewClientSession(context.TODO(), 0)
				hdr := buf.New()
				common.Must(client.EncodeRequestHeader(req, hdr))
				hdr.Release()
				w, err := client.EncodeRequestBody(req, io.Discard)
				common.Must(err)
				writer = w
			} else {
				hdr := buf.New()
				defer hdr.Release()
				client := NewClientSession(context.TODO(), 0)
				common.Must(client.EncodeRequestHeader(req, hdr))
				sh := NewSessionHistory()
				defer common.Close(sh)
				uv := vmess.NewTimedUserValidator()
				common.Must(uv.Add(user))
				defer common.Close(uv)
				server := NewServerSession(uv, sh)
				_, err := server.DecodeRequestHeader(hdr, false)
				common.Must(err)
				w, err := server.EncodeResponseBody(req, io.Discard)
				common.Must(err)
				writer = w
			}

			const maxChunks = 1 << 16
			for i := 0; i < maxChunks; i++ {
				b := buf.New()
				_ = b.WriteByte('x')
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
					t.Fatalf("unexpected error before nonce exhaustion at chunk %d: %v", i, err)
				}
			}
			b := buf.New()
			_ = b.WriteByte('x')
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); err == nil {
				t.Fatal("expected nonce exhaustion error on chunk 65536, got nil")
			}
		})
	}

	run(t, "client_stream", protocol.RequestCommandTCP, true)
	run(t, "server_stream", protocol.RequestCommandTCP, false)
	run(t, "client_packet", protocol.RequestCommandUDP, true)
	run(t, "server_packet", protocol.RequestCommandUDP, false)
}

func TestAEADPacketNonceExhaustionWithoutAuthLengthReturnsError(t *testing.T) {
	user := &protocol.MemoryUser{Level: 0, Email: "test@example.com"}
	id := uuid.New()
	user.Account = toAccount(&vmess.Account{Id: id.String()})
	req := &protocol.RequestHeader{
		Version:  1,
		User:     user,
		Command:  protocol.RequestCommandUDP,
		Option:   protocol.RequestOptionChunkStream,
		Address:  net.DomainAddress("example.com"),
		Port:     net.Port(53),
		Security: protocol.SecurityType_AES128_GCM,
	}
	client := NewClientSession(context.TODO(), 0)
	hdr := buf.New()
	common.Must(client.EncodeRequestHeader(req, hdr))
	hdr.Release()
	writer, err := client.EncodeRequestBody(req, io.Discard)
	common.Must(err)

	const maxChunks = 1 << 16
	for i := 0; i < maxChunks; i++ {
		b := buf.New()
		_ = b.WriteByte('u')
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("unexpected error before nonce exhaustion at packet %d: %v", i, err)
		}
	}
	b := buf.New()
	_ = b.WriteByte('u')
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); err == nil {
		t.Fatal("expected nonce exhaustion error on UDP packet 65536, got nil")
	}
}

