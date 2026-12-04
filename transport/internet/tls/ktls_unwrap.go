package tls

import (
	"bufio"
	"io"
	gonet "net"
	"os"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
)

// KTLSDisabled reports whether kernel TLS offload is disabled by the
// XRAY_KTLS kill-switch environment variable.
func KTLSDisabled() bool {
	v := strings.TrimSpace(os.Getenv("XRAY_KTLS"))
	return v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "off")
}

var (
	proxyProtoLayoutOnce      sync.Once
	proxyProtoLayoutValid     bool
	proxyProtoBufReaderOffset uintptr
)

func initProxyProtoLayout() {
	f, ok := reflect.TypeOf(proxyproto.Conn{}).FieldByName("bufReader")
	if !ok || f.Type != reflect.TypeOf((*bufio.Reader)(nil)) {
		return
	}
	proxyProtoBufReaderOffset = f.Offset
	proxyProtoLayoutValid = true
}

func proxyProtoDrained(pc *proxyproto.Conn) bool {
	if pc == nil {
		return false
	}
	proxyProtoLayoutOnce.Do(initProxyProtoLayout)
	if !proxyProtoLayoutValid {
		return false
	}
	// Derive directly from pc pointer to satisfy Go's checkptr checks.
	brPtr := (**bufio.Reader)(unsafe.Add(unsafe.Pointer(pc), proxyProtoBufReaderOffset))
	return *brPtr == nil
}

// UnwrapTCPConn extracts the underlying *net.TCPConn when safe to operate directly
// on the socket (including kTLS offload). It fails closed on unread wrappers
// such as an unconsumed *proxyproto.Conn buffer.
func UnwrapTCPConn(conn gonet.Conn) (*gonet.TCPConn, bool) {
	for range 8 {
		if conn == nil {
			return nil, false
		}
		switch c := conn.(type) {
		case *gonet.TCPConn:
			return c, c != nil
		case interface{ UnderlyingTCPConn() (*gonet.TCPConn, bool) }:
			return c.UnderlyingTCPConn()
		case *proxyproto.Conn:
			if c == nil || !proxyProtoDrained(c) {
				return nil, false
			}
			conn = c.Raw()
		default:
			return nil, false
		}
	}
	return nil, false
}

// WriteCoalesced coalesces multi-buffer frames into pooled up-to-16 KiB chunks
// before writing to w, avoiding per-buffer TLS records (e.g., XUDP/Mux batches).
// A single non-empty buffer bypasses copying and writes directly.
func WriteCoalesced(w io.Writer, mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)

	var total int
	var nonEmpty int
	var single *buf.Buffer
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		total += int(b.Len())
		nonEmpty++
		single = b
	}
	if total == 0 {
		return nil
	}
	if nonEmpty == 1 {
		return buf.WriteAllBytes(w, single.Bytes(), nil)
	}

	chunkCap := total
	if chunkCap > maxRecordPayload {
		chunkCap = maxRecordPayload
	}
	scratch := bytespool.Alloc(int32(chunkCap))
	defer bytespool.Free(scratch)
	chunk := scratch[:chunkCap]

	off := 0
	for i, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		data := b.Bytes()
		for len(data) > 0 {
			n := copy(chunk[off:], data)
			off += n
			data = data[n:]
			if off == len(chunk) {
				if err := buf.WriteAllBytes(w, chunk, nil); err != nil {
					return err
				}
				off = 0
			}
		}
		b.Release()
		mb[i] = nil
	}
	if off > 0 {
		return buf.WriteAllBytes(w, chunk[:off], nil)
	}
	return nil
}
