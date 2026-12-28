package quic

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"golang.org/x/crypto/hkdf"
)

func buildTestQUICInitial(t *testing.T, cryptoPayload []byte) []byte {
	t.Helper()
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	// Frame: CRYPTO (0x06), offset=0, length=len(cryptoPayload), data
	frame := []byte{0x06, 0x00}
	if len(cryptoPayload) < 64 {
		frame = append(frame, byte(len(cryptoPayload)))
	} else {
		frame = append(frame, byte(0x40|(len(cryptoPayload)>>8)), byte(len(cryptoPayload)))
	}
	frame = append(frame, cryptoPayload...)
	// Pad plaintext so packet has >= 16 bytes sample after pn.
	for len(frame) < 32 {
		frame = append(frame, 0x00)
	}

	// Build unprotected header with 1-byte pn (0x00).
	hdr := []byte{0xc0, 0x00, 0x00, 0x00, 0x01} // Initial, v1, pnLen=1
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // scid len 0
	hdr = append(hdr, 0x00) // token len 0
	pktLen := len(frame) + 1 + 16
	hdr = append(hdr, byte(0x40|(pktLen>>8)), byte(pktLen))
	pnOffset := len(hdr)
	hdr = append(hdr, 0x00) // pn = 0

	initialSecret := hkdf.Extract(crypto.SHA256.New, dcid, quicV1.initialSalt)
	secret := hkdfExpandLabel(initialSecret, "client in", crypto.SHA256.Size())
	key := hkdfExpandLabel(secret, quicV1.labelPrefix+" key", 16)
	iv := hkdfExpandLabel(secret, quicV1.labelPrefix+" iv", 12)
	hpKey := hkdfExpandLabel(secret, quicV1.labelPrefix+" hp", 16)
	keyBlock, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(keyBlock)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, iv, frame, hdr)

	pkt := append(hdr, ciphertext...)
	block, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	var mask [16]byte
	block.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+4+16])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	return pkt
}

func buildTestClientHelloNoSNI() []byte {
	// Body: version(2) + random(32) + sidLen(1=0) + csLen(2=2) + cs(2) + compLen(1=1) + comp(1) + extLen(2=4) + ext(type=0x0017, len=0)
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)                   // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suite
	body = append(body, 0x01, 0x00)             // compression methods
	body = append(body, 0x00, 0x04)             // extensions len
	body = append(body, 0x00, 0x17, 0x00, 0x00) // extended_master_secret, len 0

	msg := make([]byte, 4+len(body))
	msg[0] = 0x01 // ClientHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	_ = binary.BigEndian
	return msg
}

func TestSniffQUICNoSNICompleteClientHelloFailsImmediately(t *testing.T) {
	ch := buildTestClientHelloNoSNI()
	pkt := buildTestQUICInitial(t, ch)

	_, err := SniffQUIC(pkt)
	if err == nil {
		t.Fatal("expected error for ClientHello without SNI")
	}
	if errors.Is(err, protocol.ErrProtoNeedMoreData) {
		t.Fatalf("expected definitive error for complete SNI-less ClientHello, got ErrProtoNeedMoreData")
	}

	// Incomplete ClientHello (truncated before msgLen) must still return ErrProtoNeedMoreData.
	incomplete := buildTestQUICInitial(t, ch[:20])
	_, err = SniffQUIC(incomplete)
	if !errors.Is(err, protocol.ErrProtoNeedMoreData) {
		t.Fatalf("expected ErrProtoNeedMoreData for truncated ClientHello, got %v", err)
	}
}
