// Package proxy contains all proxies used by Xray.
//
// To implement an inbound or outbound proxy, one needs to do the following:
// 1. Implement the interface(s) below.
// 2. Register a config creator through common.RegisterConfig.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	gonet "net"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var (
	Tls13SupportedVersions  = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	TlsClientHandShakeStart = []byte{0x16, 0x03}
	TlsServerHandShakeStart = []byte{0x16, 0x03, 0x03}
	TlsApplicationDataStart = []byte{0x17, 0x03, 0x03}

	Tls13CipherSuiteDic = map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0x1304: "TLS_AES_128_CCM_SHA256",
		0x1305: "TLS_AES_128_CCM_8_SHA256",
	}
)

const (
	TlsHandshakeTypeClientHello byte = 0x01
	TlsHandshakeTypeServerHello byte = 0x02

	CommandPaddingContinue byte = 0x00
	CommandPaddingEnd      byte = 0x01
	CommandPaddingDirect   byte = 0x02
)

// An Inbound processes inbound connections.
type Inbound interface {
	// Network returns a list of networks that this inbound supports. Connections with not-supported networks will not be passed into Process().
	Network() []net.Network

	// Process processes a connection of given network. If necessary, the Inbound can dispatch the connection to an Outbound.
	Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error
}

// An Outbound process outbound connections.
type Outbound interface {
	// Process processes the given connection. The given dialer may be used to dial a system outbound connection.
	Process(context.Context, *transport.Link, internet.Dialer) error
}

// UserManager is the interface for Inbounds and Outbounds that can manage their users.
type UserManager interface {
	// AddUser adds a new user.
	AddUser(context.Context, *protocol.MemoryUser) error

	// RemoveUser removes a user by email.
	RemoveUser(context.Context, string) error

	// Get user by email.
	GetUser(context.Context, string) *protocol.MemoryUser

	// Get all users.
	GetUsers(context.Context) []*protocol.MemoryUser

	// Get users count.
	GetUsersCount(context.Context) int64
}

type GetInbound interface {
	GetInbound() Inbound
}

type GetOutbound interface {
	GetOutbound() Outbound
}

// TrafficState is used to track uplink and downlink of one connection
// It is used by XTLS to determine if switch to raw copy mode, It is used by Vision to calculate padding
type TrafficState struct {
	mu                     sync.Mutex
	UserUUID               []byte
	NumberOfPacketToFilter int
	uplinkPacketsToFilter  int
	EnableXtls             bool
	IsTLS12orAbove         bool
	IsTLS                  bool
	Cipher                 uint16
	RemainingServerHello   int32
	serverHelloLen         int32
	serverHelloHdr         [79]byte
	serverHelloHdrLen      int
	serverHelloTail        [5]byte
	serverHelloTailLen     int
	serverHelloCipherDone  bool
	Inbound                InboundState
	Outbound               OutboundState
}

type InboundState struct {
	// reader link state
	WithinPaddingBuffers   bool
	UplinkReaderDirectCopy bool
	RemainingCommand       int32
	RemainingContent       int32
	RemainingPadding       int32
	CurrentCommand         int
	// write link state
	IsPadding                bool
	DownlinkWriterDirectCopy bool
}

type OutboundState struct {
	// reader link state
	WithinPaddingBuffers     bool
	DownlinkReaderDirectCopy bool
	RemainingCommand         int32
	RemainingContent         int32
	RemainingPadding         int32
	CurrentCommand           int
	// write link state
	IsPadding              bool
	UplinkWriterDirectCopy bool
}

func NewTrafficState(userUUID []byte) *TrafficState {
	return &TrafficState{
		UserUUID:               userUUID,
		NumberOfPacketToFilter: 8,
		uplinkPacketsToFilter:  8,
		EnableXtls:             false,
		IsTLS12orAbove:         false,
		IsTLS:                  false,
		Cipher:                 0,
		RemainingServerHello:   -1,
		Inbound: InboundState{
			WithinPaddingBuffers:     true,
			UplinkReaderDirectCopy:   false,
			RemainingCommand:         -1,
			RemainingContent:         -1,
			RemainingPadding:         -1,
			CurrentCommand:           0,
			IsPadding:                true,
			DownlinkWriterDirectCopy: false,
		},
		Outbound: OutboundState{
			WithinPaddingBuffers:     true,
			DownlinkReaderDirectCopy: false,
			RemainingCommand:         -1,
			RemainingContent:         -1,
			RemainingPadding:         -1,
			CurrentCommand:           0,
			IsPadding:                true,
			UplinkWriterDirectCopy:   false,
		},
	}
}

// VisionReader is used to read xtls vision protocol
// Note Vision probably only make sense as the inner most layer of reader, since it need assess traffic state from origin proxy traffic
type VisionReader struct {
	buf.Reader
	trafficState *TrafficState
	ctx          context.Context
	isUplink     bool
	conn         net.Conn
	input        *bytes.Reader
	rawInput     **bytes.Buffer
	ob           *session.Outbound

	// internal
	directReadCounter stats.Counter
	pendingHdr        [21]byte
	pendingLen        int
}

func NewVisionReader(reader buf.Reader, trafficState *TrafficState, isUplink bool, ctx context.Context, conn net.Conn, input *bytes.Reader, rawInput **bytes.Buffer, ob *session.Outbound) *VisionReader {
	return &VisionReader{
		Reader:       reader,
		trafficState: trafficState,
		ctx:          ctx,
		isUplink:     isUplink,
		conn:         conn,
		input:        input,
		rawInput:     rawInput,
		ob:           ob,
	}
}

func (w *VisionReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		buffer, err := w.Reader.ReadMultiBuffer()
		if buffer.IsEmpty() {
			w.trafficState.mu.Lock()
			if w.pendingLen > 0 && err != nil {
				hb := buf.New()
				hb.Write(w.pendingHdr[:w.pendingLen])
				w.pendingLen = 0
				w.trafficState.mu.Unlock()
				buf.ReleaseMulti(buffer)
				return buf.MultiBuffer{hb}, err
			}
			w.trafficState.mu.Unlock()
			return buffer, err
		}

		w.trafficState.mu.Lock()
		var withinPaddingBuffers *bool
		var remainingCommand *int32
		var remainingContent *int32
		var remainingPadding *int32
		var currentCommand *int
		var switchToDirectCopy *bool
		if w.isUplink {
			withinPaddingBuffers = &w.trafficState.Inbound.WithinPaddingBuffers
			remainingCommand = &w.trafficState.Inbound.RemainingCommand
			remainingContent = &w.trafficState.Inbound.RemainingContent
			remainingPadding = &w.trafficState.Inbound.RemainingPadding
			currentCommand = &w.trafficState.Inbound.CurrentCommand
			switchToDirectCopy = &w.trafficState.Inbound.UplinkReaderDirectCopy
		} else {
			withinPaddingBuffers = &w.trafficState.Outbound.WithinPaddingBuffers
			remainingCommand = &w.trafficState.Outbound.RemainingCommand
			remainingContent = &w.trafficState.Outbound.RemainingContent
			remainingPadding = &w.trafficState.Outbound.RemainingPadding
			currentCommand = &w.trafficState.Outbound.CurrentCommand
			switchToDirectCopy = &w.trafficState.Outbound.DownlinkReaderDirectCopy
		}

		if *switchToDirectCopy {
			w.trafficState.mu.Unlock()
			if w.directReadCounter != nil {
				w.directReadCounter.Add(int64(buffer.Len()))
			}
			return buffer, err
		}

		filterEnabled := w.trafficState.NumberOfPacketToFilter > 0
		if w.isUplink {
			filterEnabled = w.trafficState.uplinkPacketsToFilter > 0
		}
		if *withinPaddingBuffers || filterEnabled {
			mb2 := make(buf.MultiBuffer, 0, len(buffer))
			for idx, b := range buffer {
				if b == nil {
					continue
				}
				buffer[idx] = nil
				if *withinPaddingBuffers && *currentCommand == 0 && *remainingCommand == -1 && *remainingContent == -1 && *remainingPadding == -1 {
					if w.pendingLen > 0 || (b.Len() < 21 && len(w.trafficState.UserUUID) == 16) {
						need := 21 - w.pendingLen
						if int(b.Len()) < need {
							n := copy(w.pendingHdr[w.pendingLen:], b.Bytes())
							w.pendingLen += n
							b.Release()
							cmpLen := min(w.pendingLen, len(w.trafficState.UserUUID))
							if len(w.trafficState.UserUUID) != 16 || !bytes.Equal(w.trafficState.UserUUID[:cmpLen], w.pendingHdr[:cmpLen]) {
								hb := buf.New()
								hb.Write(w.pendingHdr[:w.pendingLen])
								w.pendingLen = 0
								mb2 = append(mb2, hb)
							}
							continue
						}
						copy(w.pendingHdr[w.pendingLen:], b.BytesTo(int32(need)))
						b.Advance(int32(need))
						w.pendingLen = 0
						hb := buf.New()
						hb.Write(w.pendingHdr[:21])
						hdrOut := XtlsUnpadding(hb, w.trafficState, w.isUplink, w.ctx)
						if hdrOut.Len() > 0 {
							mb2 = append(mb2, hdrOut)
						} else {
							hdrOut.Release()
						}
						if b.IsEmpty() {
							b.Release()
							continue
						}
					}
				}
				newbuffer := XtlsUnpadding(b, w.trafficState, w.isUplink, w.ctx)
				if newbuffer.Len() > 0 {
					mb2 = append(mb2, newbuffer)
				} else {
					newbuffer.Release()
				}
			}
			if w.pendingLen > 0 && err != nil {
				hb := buf.New()
				hb.Write(w.pendingHdr[:w.pendingLen])
				w.pendingLen = 0
				mb2 = append(mb2, hb)
			}
			if w.pendingLen > 0 && len(mb2) == 0 && err == nil {
				w.trafficState.mu.Unlock()
				continue
			}
			buffer = mb2
			if *remainingCommand > 0 || *remainingContent > 0 || *remainingPadding > 0 || *currentCommand == 0 {
				*withinPaddingBuffers = true
			} else if *currentCommand == 1 {
				*withinPaddingBuffers = false
			} else if *currentCommand == 2 {
				*withinPaddingBuffers = false
				*switchToDirectCopy = true
			} else {
				errors.LogDebug(w.ctx, "XtlsRead unknown command ", *currentCommand, buffer.Len())
			}
		}
		if (!w.isUplink && w.trafficState.NumberOfPacketToFilter > 0) || (w.isUplink && w.trafficState.uplinkPacketsToFilter > 0) {
			xtlsFilterTls(buffer, w.trafficState, w.ctx, !w.isUplink)
		}
		directSwitch := *switchToDirectCopy
		w.trafficState.mu.Unlock()

		if directSwitch {
			// XTLS Vision processes TLS-like conn's input and rawInput
			if w.input != nil {
				if inputBuffer, err := buf.ReadFrom(w.input); err == nil && !inputBuffer.IsEmpty() {
					buffer, _ = buf.MergeMulti(buffer, inputBuffer)
				}
				*w.input = bytes.Reader{} // release memory
				w.input = nil
			}

			if w.rawInput != nil {
				if raw := *w.rawInput; raw != nil {
					if rawInputBuffer, err := buf.ReadFrom(raw); err == nil && !rawInputBuffer.IsEmpty() {
						buffer, _ = buf.MergeMulti(buffer, rawInputBuffer)
					}
					// *raw = bytes.Buffer{} // may not be suitable for Go 1.27.3+
				}
				w.rawInput = nil
			}

			if inbound := session.InboundFromContext(w.ctx); inbound != nil && inbound.Conn != nil {
				// if w.isUplink && session.LoadCanSpliceCopy(&inbound.CanSpliceCopy) == 2 { // TODO: enable uplink splice
				// 	session.StoreCanSpliceCopy(&inbound.CanSpliceCopy, 1)
				// }
				if !w.isUplink && w.ob != nil && session.LoadCanSpliceCopy(&w.ob.CanSpliceCopy) == 2 { // ob need to be passed in due to context can have more than one ob
					session.StoreCanSpliceCopy(&w.ob.CanSpliceCopy, 1)
				}
			}
			SuppressOuterCloseNotify(w.conn)
			readerConn, readCounter, _ := UnwrapRawConn(w.conn)
			w.directReadCounter = readCounter
			w.Reader = buf.NewReader(readerConn)
		}
		return buffer, err
	}
}

// VisionWriter is used to write xtls vision protocol
// Note Vision probably only make sense as the inner most layer of writer, since it need assess traffic state from origin proxy traffic
type VisionWriter struct {
	buf.Writer
	trafficState *TrafficState
	ctx          context.Context
	isUplink     bool
	conn         net.Conn
	ob           *session.Outbound

	// internal
	writerMu           sync.Mutex
	writeOnceUserUUID  []byte
	directWriteCounter stats.Counter
	tlsRec             tlsRecordTracker

	testseed []uint32
}

type tlsRecordTracker struct {
	headerIdx uint8
	curType   byte
	rem       int
	broken    bool
}

func (t *tlsRecordTracker) feedAndFindAppEnd(mb buf.MultiBuffer) (int32, bool) {
	if t.broken {
		return 0, false
	}
	var offset int32
	var lastAppEnd int32
	for _, chunk := range mb {
		if chunk == nil {
			continue
		}
		data := chunk.Bytes()
		i := 0
		for i < len(data) {
			switch t.headerIdx {
			case 0:
				recType := data[i]
				if recType != 0x14 && recType != 0x15 && recType != 0x16 && recType != 0x17 {
					t.broken = true
					return lastAppEnd, lastAppEnd > 0
				}
				t.curType = recType
				t.headerIdx = 1
				i++
			case 1:
				if data[i] != 0x03 {
					t.broken = true
					return lastAppEnd, lastAppEnd > 0
				}
				t.headerIdx = 2
				i++
			case 2:
				if (t.curType == 0x17 && data[i] != 0x03) || data[i] > 0x04 {
					t.broken = true
					return lastAppEnd, lastAppEnd > 0
				}
				t.headerIdx = 3
				i++
			case 3:
				t.rem = int(data[i]) << 8
				t.headerIdx = 4
				i++
			case 4:
				t.rem |= int(data[i])
				i++
				if t.rem == 0 {
					t.broken = true
					return lastAppEnd, lastAppEnd > 0
				}
				t.headerIdx = 5
			case 5:
				avail := len(data) - i
				if avail < t.rem {
					t.rem -= avail
					i = len(data)
				} else {
					i += t.rem
					t.rem = 0
					t.headerIdx = 0
					if t.curType == 0x17 {
						lastAppEnd = offset + int32(i)
					}
				}
			}
		}
		offset += int32(len(data))
	}
	return lastAppEnd, lastAppEnd > 0
}

func splitMultiBufferAt(mb buf.MultiBuffer, offset int32) (prefix, suffix buf.MultiBuffer) {
	rem := offset
	for i, b := range mb {
		mb[i] = nil
		if b == nil {
			continue
		}
		n := b.Len()
		if rem <= 0 {
			suffix = append(suffix, b)
			continue
		}
		if n <= rem {
			prefix = append(prefix, b)
			rem -= n
			continue
		}
		tail := buf.New()
		tail.Write(b.BytesFrom(rem))
		b.Resize(0, rem)
		prefix = append(prefix, b)
		suffix = append(suffix, tail)
		rem = 0
	}
	return prefix, suffix
}

func NewVisionWriter(writer buf.Writer, trafficState *TrafficState, isUplink bool, ctx context.Context, conn net.Conn, ob *session.Outbound, testseed []uint32) *VisionWriter {
	w := make([]byte, len(trafficState.UserUUID))
	copy(w, trafficState.UserUUID)
	if len(testseed) < 4 {
		testseed = []uint32{900, 500, 900, 256}
	}
	return &VisionWriter{
		Writer:            writer,
		trafficState:      trafficState,
		ctx:               ctx,
		writeOnceUserUUID: w,
		isUplink:          isUplink,
		conn:              conn,
		ob:                ob,
		testseed:          testseed,
	}
}

func (w *VisionWriter) Close() error {
	w.writerMu.Lock()
	wr := w.Writer
	w.writerMu.Unlock()
	return common.Close(wr)
}

func (w *VisionWriter) Interrupt() {
	w.writerMu.Lock()
	wr := w.Writer
	w.writerMu.Unlock()
	common.Interrupt(wr)
}

func (w *VisionWriter) switchToRawWriter() *session.Inbound {
	var spliceReadyInbound *session.Inbound
	if inbound := session.InboundFromContext(w.ctx); inbound != nil {
		if !w.isUplink && session.LoadCanSpliceCopy(&inbound.CanSpliceCopy) == 2 {
			spliceReadyInbound = inbound
		}
	}
	SuppressOuterCloseNotify(w.conn)
	rawConn, _, writerCounter := UnwrapRawConn(w.conn)
	newWriter := buf.NewWriter(rawConn)
	w.writerMu.Lock()
	w.Writer = newWriter
	w.writerMu.Unlock()
	w.directWriteCounter = writerCounter
	return spliceReadyInbound
}

func (w *VisionWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	var spliceReadyInbound *session.Inbound

	w.trafficState.mu.Lock()
	var isPadding *bool
	var switchToDirectCopy *bool
	if w.isUplink {
		isPadding = &w.trafficState.Outbound.IsPadding
		switchToDirectCopy = &w.trafficState.Outbound.UplinkWriterDirectCopy
	} else {
		isPadding = &w.trafficState.Inbound.IsPadding
		switchToDirectCopy = &w.trafficState.Inbound.DownlinkWriterDirectCopy
	}
	doSwitch := *switchToDirectCopy
	if doSwitch {
		*switchToDirectCopy = false
	}
	w.trafficState.mu.Unlock()

	if doSwitch {
		spliceReadyInbound = w.switchToRawWriter()
	}
	if !mb.IsEmpty() && w.directWriteCounter != nil {
		w.directWriteCounter.Add(int64(mb.Len()))
	}

	var directSuffix buf.MultiBuffer
	switchAfterPrefix := false

	w.trafficState.mu.Lock()
	if (!w.isUplink && w.trafficState.NumberOfPacketToFilter > 0) || (w.isUplink && w.trafficState.uplinkPacketsToFilter > 0) {
		xtlsFilterTls(mb, w.trafficState, w.ctx, !w.isUplink)
	}

	if *isPadding {
		enableXtls := w.trafficState.EnableXtls
		isTLS := w.trafficState.IsTLS
		isTLS12orAbove := w.trafficState.IsTLS12orAbove
		numToFilter := w.trafficState.NumberOfPacketToFilter
		if w.isUplink {
			numToFilter = min(numToFilter, w.trafficState.uplinkPacketsToFilter)
		}

		if len(mb) == 1 && mb[0] == nil {
			mb[0] = XtlsPadding(nil, CommandPaddingContinue, &w.writeOnceUserUUID, true, w.ctx, w.testseed) // we do a long padding to hide vless header
		} else {
			var splitEnd int32
			hasCompleteApp := false
			if isTLS {
				splitEnd, hasCompleteApp = w.tlsRec.feedAndFindAppEnd(mb)
			}
			totalLen := mb.Len()
			if hasCompleteApp && splitEnd < totalLen {
				mb, directSuffix = splitMultiBufferAt(mb, splitEnd)
				if enableXtls {
					switchAfterPrefix = true
				}
			}
			mb = ReshapeMultiBuffer(w.ctx, mb)
			longPadding := isTLS
			for i, b := range mb {
				if hasCompleteApp {
					if enableXtls && !switchAfterPrefix {
						*switchToDirectCopy = true
					}
					command := CommandPaddingContinue
					if i == len(mb)-1 {
						command = CommandPaddingEnd
						if enableXtls {
							command = CommandPaddingDirect
						}
					}
					mb[i] = XtlsPadding(b, command, &w.writeOnceUserUUID, true, w.ctx, w.testseed)
					*isPadding = false // padding going to end
					longPadding = false
					continue
				} else if !isTLS12orAbove && numToFilter <= 1 { // For compatibility with earlier vision receiver, we finish padding 1 packet early
					*isPadding = false
					mb[i] = XtlsPadding(b, CommandPaddingEnd, &w.writeOnceUserUUID, longPadding, w.ctx, w.testseed)
					break
				}
				command := CommandPaddingContinue
				if i == len(mb)-1 && !*isPadding {
					command = CommandPaddingEnd
					if enableXtls {
						command = CommandPaddingDirect
					}
				}
				mb[i] = XtlsPadding(b, command, &w.writeOnceUserUUID, longPadding, w.ctx, w.testseed)
			}
		}
	}
	w.trafficState.mu.Unlock()

	w.writerMu.Lock()
	wr := w.Writer
	w.writerMu.Unlock()
	if err := wr.WriteMultiBuffer(mb); err != nil {
		buf.ReleaseMulti(directSuffix)
		return err
	}
	if switchAfterPrefix {
		if sr := w.switchToRawWriter(); sr != nil {
			spliceReadyInbound = sr
		}
	}
	if !directSuffix.IsEmpty() {
		if w.directWriteCounter != nil {
			w.directWriteCounter.Add(int64(directSuffix.Len()))
		}
		w.writerMu.Lock()
		wr = w.Writer
		w.writerMu.Unlock()
		if err := wr.WriteMultiBuffer(directSuffix); err != nil {
			return err
		}
	}
	if spliceReadyInbound != nil && session.LoadCanSpliceCopy(&spliceReadyInbound.CanSpliceCopy) == 2 {
		// Enable splice only after this write has completed to avoid racing
		// concurrent direct writes to the same TCP connection.
		session.StoreCanSpliceCopy(&spliceReadyInbound.CanSpliceCopy, 1)
	}
	return nil
}

// IsCompleteRecord Is complete tls data record
func IsCompleteRecord(buffer buf.MultiBuffer) bool {
	headerLen := 5
	recordLen := 0

	for _, chunk := range buffer {
		if chunk == nil {
			continue
		}
		data := chunk.Bytes()
		i := 0
		for i < len(data) {
			// record header: 0x17 0x3 0x3 + 2 bytes length
			if headerLen > 0 {
				b := data[i]
				i++
				switch headerLen {
				case 5:
					if b != 0x17 {
						return false
					}
				case 4:
					if b != 0x03 {
						return false
					}
				case 3:
					if b != 0x03 {
						return false
					}
				case 2:
					recordLen = int(b) << 8
				case 1:
					recordLen |= int(b)
				}
				headerLen--
			} else if recordLen > 0 {
				remaining := len(data) - i
				if remaining < recordLen {
					recordLen -= remaining
					break
				}
				i += recordLen
				recordLen = 0
				headerLen = 5
			} else {
				return false
			}
		}
	}
	return headerLen == 5 && recordLen == 0
}

// ReshapeMultiBuffer prepare multi buffer for padding structure (max 21 bytes)
func ReshapeMultiBuffer(ctx context.Context, buffer buf.MultiBuffer) buf.MultiBuffer {
	needReshape := 0
	for _, b := range buffer {
		if b.Len() >= buf.Size-21 {
			needReshape += 1
		}
	}
	if needReshape == 0 {
		return buffer
	}
	mb2 := make(buf.MultiBuffer, 0, len(buffer)+needReshape)
	for i, buffer1 := range buffer {
		if buffer1.Len() >= buf.Size-21 {
			index := int32(bytes.LastIndex(buffer1.Bytes(), TlsApplicationDataStart))
			if index < 21 || index > buf.Size-21 {
				index = buf.Size / 2
			}
			buffer2 := buf.New()
			buffer2.Write(buffer1.BytesFrom(index))
			buffer1.Resize(0, index)
			mb2 = append(mb2, buffer1, buffer2)
		} else {
			mb2 = append(mb2, buffer1)
		}
		buffer[i] = nil
	}
	buffer = buffer[:0]
	errors.LogDebug(ctx, "ReshapeMultiBuffer: reshaped ", needReshape, " oversized buffer(s)")
	return mb2
}

// XtlsPadding add padding to eliminate length signature during tls handshake
func XtlsPadding(b *buf.Buffer, command byte, userUUID *[]byte, longPadding bool, ctx context.Context, testseed []uint32) *buf.Buffer {
	var contentLen int32 = 0
	var paddingLen int32 = 0
	if b != nil {
		contentLen = b.Len()
	}
	if contentLen < int32(testseed[0]) && longPadding {
		paddingLen = int32(cryptoRandIntn(testseed[1])) + int32(testseed[2]) - contentLen
	} else {
		paddingLen = int32(cryptoRandIntn(testseed[3]))
	}
	if paddingLen > buf.Size-21-contentLen {
		paddingLen = buf.Size - 21 - contentLen
	}
	newbuffer := buf.New()
	if userUUID != nil {
		newbuffer.Write(*userUUID)
		*userUUID = nil
	}
	hdr := [5]byte{command, byte(contentLen >> 8), byte(contentLen), byte(paddingLen >> 8), byte(paddingLen)}
	newbuffer.Write(hdr[:])
	if b != nil {
		newbuffer.Write(b.Bytes())
		b.Release()
		b = nil
	}
	newbuffer.Extend(paddingLen)
	errors.LogDebug(ctx, "XtlsPadding ", contentLen, " ", paddingLen, " ", command)
	return newbuffer
}

func cryptoRandIntn(n uint32) int64 {
	if n == 0 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int64(binary.BigEndian.Uint32(b[:]) % n)
}

// XtlsUnpadding remove padding and parse command
func XtlsUnpadding(b *buf.Buffer, s *TrafficState, isUplink bool, ctx context.Context) *buf.Buffer {
	var remainingCommand *int32
	var remainingContent *int32
	var remainingPadding *int32
	var currentCommand *int
	if isUplink {
		remainingCommand = &s.Inbound.RemainingCommand
		remainingContent = &s.Inbound.RemainingContent
		remainingPadding = &s.Inbound.RemainingPadding
		currentCommand = &s.Inbound.CurrentCommand
	} else {
		remainingCommand = &s.Outbound.RemainingCommand
		remainingContent = &s.Outbound.RemainingContent
		remainingPadding = &s.Outbound.RemainingPadding
		currentCommand = &s.Outbound.CurrentCommand
	}
	if *remainingCommand == -1 && *remainingContent == -1 && *remainingPadding == -1 { // initial state
		if b.Len() >= 21 && bytes.Equal(s.UserUUID, b.BytesTo(16)) {
			b.Advance(16)
			*remainingCommand = 5
		} else {
			return b
		}
	}
	newbuffer := buf.New()
	for b.Len() > 0 {
		if *remainingCommand > 0 {
			data, err := b.ReadByte()
			if err != nil {
				return newbuffer
			}
			switch *remainingCommand {
			case 5:
				*currentCommand = int(data)
			case 4:
				*remainingContent = int32(data) << 8
			case 3:
				*remainingContent = *remainingContent | int32(data)
			case 2:
				*remainingPadding = int32(data) << 8
			case 1:
				*remainingPadding = *remainingPadding | int32(data)
				errors.LogDebug(ctx, "Xtls Unpadding new block, content ", *remainingContent, " padding ", *remainingPadding, " command ", *currentCommand)
			}
			*remainingCommand--
		} else if *remainingContent > 0 {
			len := *remainingContent
			if b.Len() < len {
				len = b.Len()
			}
			data, err := b.ReadBytes(len)
			if err != nil {
				return newbuffer
			}
			newbuffer.Write(data)
			*remainingContent -= len
		} else { // remainingPadding > 0
			len := *remainingPadding
			if b.Len() < len {
				len = b.Len()
			}
			b.Advance(len)
			*remainingPadding -= len
		}
		if *remainingCommand <= 0 && *remainingContent <= 0 && *remainingPadding <= 0 { // this block done
			if *currentCommand == 0 {
				*remainingCommand = 5
			} else {
				*remainingCommand = -1 // set to initial state
				*remainingContent = -1
				*remainingPadding = -1
				if b.Len() > 0 { // shouldn't happen
					newbuffer.Write(b.Bytes())
				}
				break
			}
		}
	}
	b.Release()
	b = nil
	return newbuffer
}

// XtlsFilterTls filter and recognize tls 1.3 and other info
func XtlsFilterTls(buffer buf.MultiBuffer, trafficState *TrafficState, ctx context.Context) {
	xtlsFilterTls(buffer, trafficState, ctx, true)
}

func xtlsFilterTls(buffer buf.MultiBuffer, trafficState *TrafficState, ctx context.Context, allowServerHello bool) {
	packetBudget := &trafficState.NumberOfPacketToFilter
	if !allowServerHello {
		packetBudget = &trafficState.uplinkPacketsToFilter
	}
	for _, b := range buffer {
		if b == nil {
			continue
		}
		*packetBudget--
		if allowServerHello && trafficState.RemainingServerHello <= 0 && b.Len() >= 6 {
			startsBytes := b.BytesTo(6)
			if bytes.Equal(TlsServerHandShakeStart, startsBytes[:3]) && startsBytes[5] == TlsHandshakeTypeServerHello {
				trafficState.serverHelloLen = (int32(startsBytes[3])<<8 | int32(startsBytes[4])) + 5
				trafficState.RemainingServerHello = trafficState.serverHelloLen
				trafficState.IsTLS12orAbove = true
				trafficState.IsTLS = true
				trafficState.serverHelloHdrLen = 0
				trafficState.serverHelloTailLen = 0
				trafficState.serverHelloCipherDone = false
			} else if bytes.Equal(TlsClientHandShakeStart, startsBytes[:2]) && startsBytes[5] == TlsHandshakeTypeClientHello {
				trafficState.IsTLS = true
				errors.LogDebug(ctx, "XtlsFilterTls found tls client hello! ", buffer.Len())
			}
		} else if b.Len() >= 6 {
			startsBytes := b.BytesTo(6)
			if bytes.Equal(TlsClientHandShakeStart, startsBytes[:2]) && startsBytes[5] == TlsHandshakeTypeClientHello {
				trafficState.IsTLS = true
				errors.LogDebug(ctx, "XtlsFilterTls found tls client hello! ", buffer.Len())
			}
		}
		if allowServerHello && trafficState.RemainingServerHello > 0 {
			end := trafficState.RemainingServerHello
			if end > b.Len() {
				end = b.Len()
			}
			chunk := b.BytesTo(end)
			trafficState.RemainingServerHello -= b.Len()
			if !trafficState.serverHelloCipherDone && trafficState.serverHelloLen >= 79 {
				if trafficState.serverHelloHdrLen < len(trafficState.serverHelloHdr) {
					trafficState.serverHelloHdrLen += copy(trafficState.serverHelloHdr[trafficState.serverHelloHdrLen:], chunk)
				}
				if trafficState.serverHelloHdrLen >= 44 {
					sessionIdLen := int(trafficState.serverHelloHdr[43])
					if sessionIdLen > 32 {
						errors.LogDebug(ctx, "XtlsFilterTls invalid sessionIdLen, skipping cipher suite parse")
						trafficState.serverHelloCipherDone = true
					} else if trafficState.serverHelloHdrLen >= 43+sessionIdLen+3 {
						trafficState.Cipher = uint16(trafficState.serverHelloHdr[43+sessionIdLen+1])<<8 | uint16(trafficState.serverHelloHdr[43+sessionIdLen+2])
						trafficState.serverHelloCipherDone = true
					}
				}
			}
			foundTLS13 := bytes.Contains(chunk, Tls13SupportedVersions)
			if !foundTLS13 && trafficState.serverHelloTailLen > 0 {
				var boundary [10]byte
				n := copy(boundary[:], trafficState.serverHelloTail[:trafficState.serverHelloTailLen])
				n += copy(boundary[n:], chunk[:min(len(chunk), len(Tls13SupportedVersions)-1)])
				foundTLS13 = bytes.Contains(boundary[:n], Tls13SupportedVersions)
			}
			if len(chunk) >= len(trafficState.serverHelloTail) {
				copy(trafficState.serverHelloTail[:], chunk[len(chunk)-len(trafficState.serverHelloTail):])
				trafficState.serverHelloTailLen = len(trafficState.serverHelloTail)
			} else if len(chunk) > 0 {
				var combined [10]byte
				n := copy(combined[:], trafficState.serverHelloTail[:trafficState.serverHelloTailLen])
				n += copy(combined[n:], chunk)
				keep := min(n, len(trafficState.serverHelloTail))
				copy(trafficState.serverHelloTail[:], combined[n-keep:n])
				trafficState.serverHelloTailLen = keep
			}
			if foundTLS13 {
				v, ok := Tls13CipherSuiteDic[trafficState.Cipher]
				if !ok {
					v = "Old cipher: " + strconv.FormatUint(uint64(trafficState.Cipher), 16)
				} else if v != "TLS_AES_128_CCM_8_SHA256" {
					trafficState.EnableXtls = true
				}
				errors.LogDebug(ctx, "XtlsFilterTls found tls 1.3! ", b.Len(), " ", v)
				trafficState.NumberOfPacketToFilter = 0
				return
			} else if trafficState.RemainingServerHello <= 0 {
				errors.LogDebug(ctx, "XtlsFilterTls found tls 1.2! ", b.Len())
				trafficState.NumberOfPacketToFilter = 0
				return
			}
			errors.LogDebug(ctx, "XtlsFilterTls inconclusive server hello ", b.Len(), " ", trafficState.RemainingServerHello)
		}
		if *packetBudget <= 0 {
			errors.LogDebug(ctx, "XtlsFilterTls stop filtering", buffer.Len())
		}
	}
}

type CloseNotifySuppressor interface {
	SuppressCloseNotify()
}

// Close our local TLS conn instance might send a incorrect close_notify alert
// if the XTLS direct copy mode is enabled and cause TLS BAD_RECORD_MAC on users' browser
// Close the underlying connection directly to avoid this issue.
func SuppressOuterCloseNotify(conn net.Conn) {
	if suppressor, ok := stat.TryUnwrapStatsConn(conn).(CloseNotifySuppressor); ok {
		suppressor.SuppressCloseNotify()
	}
}

// DisableRealityRecordCap disarms REALITY record-boundary read capping and
// scrubs captured handshake secrets for inbounds that do not promote REALITY
// or TLS connections to kTLS.
func DisableRealityRecordCap(conn net.Conn) {
	if sc, ok := conn.(*stat.CounterConnection); ok {
		if sc == nil {
			return
		}
		conn = sc.Connection
	}
	if rc, ok := conn.(*reality.Conn); ok && rc != nil {
		rc.DisableRecordCap()
	}
	if kc, ok := conn.(interface{ ClearKeyCapture() }); ok {
		if v := reflect.ValueOf(kc); v.Kind() == reflect.Pointer && v.IsNil() {
			return
		}
		kc.ClearKeyCapture()
	}
}

// UnwrapRawConn support unwrap encryption, stats, mask wrappers, tls, utls, reality, proxyproto, uds-wrapper conn and get raw tcp/uds conn from it
func UnwrapRawConn(conn net.Conn) (net.Conn, stats.Counter, stats.Counter) {
	var readCounter, writerCounter stats.Counter
	if conn != nil {
		isEncryption := false
		if commonConn, ok := conn.(*encryption.CommonConn); ok {
			if commonConn == nil {
				return commonConn, nil, nil
			}
			conn = commonConn.Conn
			isEncryption = true
		}
		if xorConn, ok := conn.(*encryption.XorConn); ok {
			return xorConn, nil, nil // full-random xorConn should not be penetrated
		}
		if statConn, ok := conn.(*stat.CounterConnection); ok {
			if statConn == nil {
				return statConn, nil, nil
			}
			conn = statConn.Connection
			readCounter = statConn.ReadCounter
			writerCounter = statConn.WriteCounter
		}

		if !isEncryption { // avoids double penetration
			if xc, ok := conn.(*tls.Conn); ok {
				if xc == nil || xc.Conn == nil || xc.KTLSActive() {
					return xc, readCounter, writerCounter
				}
				conn = xc.NetConn()
			} else if utlsConn, ok := conn.(*tls.UConn); ok {
				if utlsConn == nil || utlsConn.UConn == nil {
					return utlsConn, readCounter, writerCounter
				}
				conn = utlsConn.NetConn()
			} else if realityConn, ok := conn.(*reality.Conn); ok {
				if realityConn == nil || realityConn.Conn == nil || realityConn.KTLSActive() {
					return realityConn, readCounter, writerCounter
				}
				conn = realityConn.NetConn()
			} else if realityUConn, ok := conn.(*reality.UConn); ok {
				if realityUConn == nil || realityUConn.UConn == nil {
					return realityUConn, readCounter, writerCounter
				}
				conn = realityUConn.NetConn()
			}
		}

		conn = reality.UnwrapRecordCapConn(conn)
		conn = finalmask.UnwrapTcpMask(conn)

		if pc, ok := conn.(*proxyproto.Conn); ok && pc != nil {
			conn = pc.Raw()
			// 8192 > 4096, there is no need to process pc's bufReader
		}
		if uc, ok := conn.(*internet.UnixConnWrapper); ok && uc != nil {
			conn = uc.UnixConn
		}
	}
	return conn, readCounter, writerCounter
}

// visionGoTLSLaneSpliceFlows counts Go TLS/REALITY Vision response legs handed
// to splice(2) via CopyRawConnIfExist.
var visionGoTLSLaneSpliceFlows atomic.Uint64

// VisionGoTLSLaneSpliceFlows returns how many Go TLS/REALITY Vision response
// legs have been handed to splice(2) since process start.
func VisionGoTLSLaneSpliceFlows() uint64 {
	return visionGoTLSLaneSpliceFlows.Load()
}

func isVisionGoTLSResponseSplice(writer buf.Writer, conn net.Conn) bool {
	if sw, ok := writer.(*dispatcher.SizeStatWriter); ok && sw != nil {
		writer = sw.Writer
	}
	vw, ok := writer.(*VisionWriter)
	if !ok || vw == nil || vw.isUplink {
		return false
	}
	switch stat.TryUnwrapStatsConn(conn).(type) {
	case *tls.Conn, *reality.Conn:
		return true
	default:
		return false
	}
}

// CopyRawConnIfExist use the most efficient copy method.
// - If caller don't want to turn on splice, do not pass in both reader conn and writer conn
// - writer are from *transport.Link
func CopyRawConnIfExist(ctx context.Context, readerConn net.Conn, writerConn net.Conn, writer buf.Writer, timer *signal.ActivityTimer, inTimer *signal.ActivityTimer) error {
	origWriterConn := writerConn
	readerConn, readCounter, _ := UnwrapRawConn(readerConn)
	writerConn, _, writeCounter := UnwrapRawConn(writerConn)
	reader := buf.NewReader(readerConn)
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return readV(ctx, reader, writer, timer, readCounter)
	}
	tc, ok := writerConn.(*net.TCPConn)
	if !ok || tc == nil || readerConn == nil {
		return readV(ctx, reader, writer, timer, readCounter)
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || session.LoadCanSpliceCopy(&inbound.CanSpliceCopy) == 3 {
		return readV(ctx, reader, writer, timer, readCounter)
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return readV(ctx, reader, writer, timer, readCounter)
	}
	for _, ob := range outbounds {
		if session.LoadCanSpliceCopy(&ob.CanSpliceCopy) == 3 {
			return readV(ctx, reader, writer, timer, readCounter)
		}
	}

	for {
		inbound := session.InboundFromContext(ctx)
		outbounds := session.OutboundsFromContext(ctx)
		splice := session.LoadCanSpliceCopy(&inbound.CanSpliceCopy) == 1
		for _, ob := range outbounds {
			if session.LoadCanSpliceCopy(&ob.CanSpliceCopy) != 1 {
				splice = false
			}
		}
		if splice {
			if isVisionGoTLSResponseSplice(writer, origWriterConn) {
				visionGoTLSLaneSpliceFlows.Add(1)
			}
			errors.LogDebug(ctx, "CopyRawConn splice")
			statWriter, _ := writer.(*dispatcher.SizeStatWriter)
			//runtime.Gosched() // necessary
			if timer != nil {
				timer.SetTimeout(24 * time.Hour) // prevent leak, just in case
			}
			if inTimer != nil {
				inTimer.SetTimeout(24 * time.Hour)
			}
			w, err := tc.ReadFrom(readerConn)
			if readCounter != nil {
				readCounter.Add(w) // outbound stats
			}
			if writeCounter != nil {
				writeCounter.Add(w) // inbound stats
			}
			if statWriter != nil && statWriter.Counter != nil {
				statWriter.Counter.Add(w) // user stats
			}
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
			return nil
		}
		buffer, err := reader.ReadMultiBuffer()
		if !buffer.IsEmpty() {
			if readCounter != nil {
				readCounter.Add(int64(buffer.Len()))
			}
			if timer != nil {
				timer.Update()
			}
			if werr := writer.WriteMultiBuffer(buffer); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Cause(err) == io.EOF {
				return nil
			}
			return err
		}
	}
}

func readV(ctx context.Context, reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer, readCounter stats.Counter) error {
	errors.LogDebug(ctx, "CopyRawConn (maybe) readv")
	if timer == nil {
		if err := buf.Copy(reader, writer, buf.AddToStatCounter(readCounter)); err != nil {
			return errors.New("failed to process response").Base(err)
		}
		return nil
	}
	if err := buf.Copy(reader, writer, buf.UpdateActivity(timer), buf.AddToStatCounter(readCounter)); err != nil {
		return errors.New("failed to process response").Base(err)
	}
	return nil
}

func directRawTCPConn(conn net.Conn, depth int) bool {
	if conn == nil || depth > 8 {
		return false
	}
	switch wrapped := conn.(type) {
	case *gonet.TCPConn:
		return wrapped != nil
	case *stat.CounterConnection:
		return wrapped != nil && directRawTCPConn(wrapped.Connection, depth+1)
	case *proxyproto.Conn:
		return wrapped != nil && directRawTCPConn(wrapped.Raw(), depth+1)
	default:
		return false
	}
}

func IsRAWTransportWithoutSecurity(conn stat.Connection) bool {
	iConn := stat.TryUnwrapStatsConn(conn)
	iConn = finalmask.UnwrapTcpMask(iConn)
	_, ok1 := iConn.(*proxyproto.Conn)
	_, ok2 := iConn.(*net.TCPConn)
	_, ok3 := iConn.(*internet.UnixConnWrapper)
	return ok1 || ok2 || ok3
}
