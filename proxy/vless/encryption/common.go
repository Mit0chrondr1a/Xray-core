package encryption

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

var OutBytesPool = sync.Pool{
	New: func() any {
		return make([]byte, 5+8192+16)
	},
}

var outBytesPtrPool = sync.Pool{
	New: func() any {
		b := make([]byte, 5+8192+16)
		return &b
	},
}

var gatherBytesPtrPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8192)
		return &b
	},
}

var _ buf.Writer = (*CommonConn)(nil)

type CommonConn struct {
	net.Conn
	UseAES      bool
	Client      *ClientInstance
	UnitedKey   []byte
	PreWrite    []byte
	AEAD        *AEAD
	PeerAEAD    *AEAD
	PeerPadding []byte
	rawInput    bytes.Buffer
	input       bytes.Reader
}

func NewCommonConn(conn net.Conn, useAES bool) *CommonConn {
	return &CommonConn{
		Conn:   conn,
		UseAES: useAES,
	}
}

func (c *CommonConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *CommonConn) sealAndWriteChunk(chunk []byte, outBytes []byte) error {
	headerAndData := outBytes[:5+len(chunk)+16]
	EncodeHeader(headerAndData, len(chunk)+16)
	max := c.AEAD.Nonce == maxNonceArr
	c.AEAD.Seal(headerAndData[:5], nil, chunk, headerAndData[:5])
	if max {
		c.AEAD = NewAEAD(headerAndData, c.UnitedKey, c.UseAES)
	}
	if c.PreWrite != nil {
		headerAndData = append(c.PreWrite, headerAndData...)
		c.PreWrite = nil
	}
	_, err := c.Conn.Write(headerAndData)
	return err
}

func (c *CommonConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	ptr := outBytesPtrPool.Get().(*[]byte)
	defer outBytesPtrPool.Put(ptr)
	outBytes := *ptr
	for n := 0; n < len(b); {
		chunk := b[n:]
		if len(chunk) > 8192 {
			chunk = chunk[:8192] // for avoiding another copy() in peer's Read()
		}
		n += len(chunk)
		if err := c.sealAndWriteChunk(chunk, outBytes); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (c *CommonConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	if mb.IsEmpty() {
		return nil
	}
	ptr := outBytesPtrPool.Get().(*[]byte)
	defer outBytesPtrPool.Put(ptr)
	outBytes := *ptr

	var gatherPtr *[]byte
	var gather []byte

	i := 0
	for i < len(mb) {
		b := mb[i]
		if b == nil || b.IsEmpty() {
			i++
			continue
		}
		if b.Len() >= 8192 {
			data := b.Bytes()
			for n := 0; n < len(data); {
				chunk := data[n:]
				if len(chunk) > 8192 {
					chunk = chunk[:8192]
				}
				n += len(chunk)
				if err := c.sealAndWriteChunk(chunk, outBytes); err != nil {
					return err
				}
			}
			b.Release()
			mb[i] = nil
			i++
			continue
		}
		if i+1 >= len(mb) || mb[i+1] == nil || mb[i+1].IsEmpty() {
			if err := c.sealAndWriteChunk(b.Bytes(), outBytes); err != nil {
				return err
			}
			b.Release()
			mb[i] = nil
			i++
			continue
		}
		if gatherPtr == nil {
			gatherPtr = gatherBytesPtrPool.Get().(*[]byte)
			defer gatherBytesPtrPool.Put(gatherPtr)
			gather = *gatherPtr
		}
		filled := 0
		for i < len(mb) && filled < 8192 {
			cur := mb[i]
			if cur == nil || cur.IsEmpty() {
				i++
				continue
			}
			n := copy(gather[filled:], cur.Bytes())
			filled += n
			if int32(n) == cur.Len() {
				cur.Release()
				mb[i] = nil
				i++
			} else {
				cur.Advance(int32(n))
			}
		}
		if filled > 0 {
			if err := c.sealAndWriteChunk(gather[:filled], outBytes); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *CommonConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.PeerAEAD == nil { // client's 0-RTT
		serverRandom := make([]byte, 16)
		if _, err := io.ReadFull(c.Conn, serverRandom); err != nil {
			return 0, err
		}
		c.PeerAEAD = NewAEAD(serverRandom, c.UnitedKey, c.UseAES)
		if xorConn, ok := c.Conn.(*XorConn); ok {
			xorConn.PeerCTR = NewCTR(c.UnitedKey, serverRandom)
		}
	}
	if c.PeerPadding != nil { // client's 1-RTT
		if _, err := io.ReadFull(c.Conn, c.PeerPadding); err != nil {
			return 0, err
		}
		if _, err := c.PeerAEAD.Open(c.PeerPadding[:0], nil, c.PeerPadding, nil); err != nil {
			return 0, err
		}
		c.PeerPadding = nil
	}
	if c.input.Len() > 0 {
		return c.input.Read(b)
	}
	peerHeader := [5]byte{}
	if _, err := io.ReadFull(c.Conn, peerHeader[:]); err != nil {
		return 0, err
	}
	l, err := DecodeHeader(peerHeader[:]) // l: 17~16640
	if err != nil {
		if c.Client != nil && strings.Contains(err.Error(), "invalid header: ") { // client's 0-RTT
			c.Client.RWLock.Lock()
			if bytes.HasPrefix(c.UnitedKey, c.Client.PfsKey) {
				c.Client.Expire = time.Now() // expired
			}
			c.Client.RWLock.Unlock()
			return 0, errors.New("new handshake needed")
		}
		return 0, err
	}
	c.Client = nil
	if c.rawInput.Cap() < l {
		c.rawInput.Grow(l) // no need to use sync.Pool, because we are always reading
	}
	peerData := c.rawInput.Bytes()[:l]
	if _, err := io.ReadFull(c.Conn, peerData); err != nil {
		return 0, err
	}
	dst := peerData[:l-16]
	if len(dst) <= len(b) {
		dst = b[:len(dst)] // avoids another copy()
	}
	var newAEAD *AEAD
	if c.PeerAEAD.Nonce == maxNonceArr {
		newAEAD = NewAEAD(append(peerHeader[:], peerData...), c.UnitedKey, c.UseAES)
	}
	_, err = c.PeerAEAD.Open(dst[:0], nil, peerData, peerHeader[:])
	if newAEAD != nil {
		c.PeerAEAD = newAEAD
	}
	if err != nil {
		return 0, err
	}
	if len(dst) > len(b) {
		c.input.Reset(dst[copy(b, dst):])
		dst = b // for len(dst)
	}
	return len(dst), nil
}

type AEAD struct {
	cipher.AEAD
	Nonce [12]byte
}

func NewAEAD(ctx, key []byte, useAES bool) *AEAD {
	k := make([]byte, 32)
	blake3.DeriveKey(k, string(ctx), key)
	var aead cipher.AEAD
	if useAES {
		block := common.Must2(aes.NewCipher(k))
		aead = common.Must2(cipher.NewGCM(block))
	} else {
		aead = common.Must2(chacha20poly1305.New(k))
	}
	return &AEAD{AEAD: aead}
}

func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if nonce == nil {
		nonce = IncreaseNonce(a.Nonce[:])
	}
	return a.AEAD.Seal(dst, nonce, plaintext, additionalData)
}

func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if nonce == nil {
		nonce = IncreaseNonce(a.Nonce[:])
	}
	return a.AEAD.Open(dst, nonce, ciphertext, additionalData)
}

func IncreaseNonce(nonce []byte) []byte {
	for i := range 12 {
		nonce[11-i]++
		if nonce[11-i] != 0 {
			break
		}
	}
	return nonce
}

var MaxNonce = bytes.Repeat([]byte{255}, 12)

var maxNonceArr = [12]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}

func EncodeLength(l int) []byte {
	return []byte{byte(l >> 8), byte(l)}
}

func DecodeLength(b []byte) int {
	return int(b[0])<<8 | int(b[1])
}

func EncodeHeader(h []byte, l int) {
	h[0] = 23
	h[1] = 3
	h[2] = 3
	h[3] = byte(l >> 8)
	h[4] = byte(l)
}

func DecodeHeader(h []byte) (l int, err error) {
	l = int(h[3])<<8 | int(h[4])
	if h[0] != 23 || h[1] != 3 || h[2] != 3 {
		l = 0
	}
	if l < 17 || l > 16640 { // TLS 1.3 max record: 16384 + 256 (RFC 8446 §5.2)
		// DO NOT CHANGE format: relied by client's Read()
		err = errors.New("invalid header: [" +
			strconv.Itoa(int(h[0])) + " " +
			strconv.Itoa(int(h[1])) + " " +
			strconv.Itoa(int(h[2])) + " " +
			strconv.Itoa(int(h[3])) + " " +
			strconv.Itoa(int(h[4])) + "]")
	}
	return
}

func ParsePadding(padding string, paddingLens, paddingGaps *[][3]int) (err error) {
	if padding == "" {
		return
	}
	maxLen := 0
	for i, s := range strings.Split(padding, ".") {
		x := strings.Split(s, "-")
		if len(x) < 3 || x[0] == "" || x[1] == "" || x[2] == "" {
			return errors.New("invalid padding lenth/gap parameter: " + s)
		}
		y := [3]int{}
		if y[0], err = strconv.Atoi(x[0]); err != nil {
			return
		}
		if y[1], err = strconv.Atoi(x[1]); err != nil {
			return
		}
		if y[2], err = strconv.Atoi(x[2]); err != nil {
			return
		}
		if i == 0 && (y[0] < 100 || y[1] < 18+17 || y[2] < 18+17) {
			return errors.New("first padding length must not be smaller than 35")
		}
		if i%2 == 0 {
			*paddingLens = append(*paddingLens, y)
			maxLen += max(y[1], y[2])
		} else {
			*paddingGaps = append(*paddingGaps, y)
		}
	}
	if maxLen > 18+65535 {
		return errors.New("total padding length must not be larger than 65553")
	}
	return
}

func CreatPadding(paddingLens, paddingGaps [][3]int) (length int, lens []int, gaps []time.Duration) {
	if len(paddingLens) == 0 {
		paddingLens = [][3]int{{100, 111, 1111}, {50, 0, 3333}}
		paddingGaps = [][3]int{{75, 0, 111}}
	}
	for _, y := range paddingLens {
		l := 0
		if y[0] >= int(crypto.RandBetween(0, 100)) {
			l = int(crypto.RandBetween(int64(y[1]), int64(y[2])))
		}
		lens = append(lens, l)
		length += l
	}
	for _, y := range paddingGaps {
		g := 0
		if y[0] >= int(crypto.RandBetween(0, 100)) {
			g = int(crypto.RandBetween(int64(y[1]), int64(y[2])))
		}
		gaps = append(gaps, time.Duration(g)*time.Millisecond)
	}
	return
}
