package proxy

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type singleReadReader struct {
	mb   buf.MultiBuffer
	done bool
}

func (r *singleReadReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.done {
		return nil, io.EOF
	}
	r.done = true
	mb := r.mb
	r.mb = nil
	return mb, nil
}

// --- IsCompleteRecord ---

func TestIsCompleteRecordValid(t *testing.T) {
	payload := make([]byte, 100)
	record := append([]byte{0x17, 0x03, 0x03, 0x00, byte(len(payload))}, payload...)

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected valid TLS record to be complete")
	}
}

func TestIsCompleteRecordMultipleRecords(t *testing.T) {
	payload1 := make([]byte, 50)
	payload2 := make([]byte, 30)
	record := []byte{0x17, 0x03, 0x03, 0x00, byte(len(payload1))}
	record = append(record, payload1...)
	record = append(record, 0x17, 0x03, 0x03, 0x00, byte(len(payload2)))
	record = append(record, payload2...)

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected multiple valid TLS records to be complete")
	}
}

func TestIsCompleteRecordTruncated(t *testing.T) {
	payload := make([]byte, 50)
	record := append([]byte{0x17, 0x03, 0x03, 0x00, 100}, payload...)

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if IsCompleteRecord(mb) {
		t.Fatal("expected truncated record to be incomplete")
	}
}

func TestIsCompleteRecordWrongHeader(t *testing.T) {
	record := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05}

	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if IsCompleteRecord(mb) {
		t.Fatal("expected non-0x17 record to be rejected")
	}
}

func TestIsCompleteRecordEmpty(t *testing.T) {
	b := buf.New()
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if !IsCompleteRecord(mb) {
		t.Fatal("expected empty buffer to be complete (0 records)")
	}
}

func TestIsCompleteRecordHeaderOnly(t *testing.T) {
	// Zero-length record leaves headerLen=0, recordLen=0 and returns false.
	record := []byte{0x17, 0x03, 0x03, 0x00, 0x00}
	b := buf.New()
	b.Write(record)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	if IsCompleteRecord(mb) {
		t.Fatal("expected zero-length record to be rejected")
	}
}

// --- ReshapeMultiBuffer ---

func TestReshapeMultiBufferNoReshapeNeeded(t *testing.T) {
	b := buf.New()
	b.Write(make([]byte, 100))
	mb := buf.MultiBuffer{b}

	result := ReshapeMultiBuffer(context.Background(), mb)
	defer buf.ReleaseMulti(result)

	if len(result) != 1 {
		t.Fatalf("expected 1 buffer after reshape, got %d", len(result))
	}
}

func TestReshapeMultiBufferSplitsLarge(t *testing.T) {
	b := buf.New()
	data := make([]byte, buf.Size-10)
	b.Write(data)
	mb := buf.MultiBuffer{b}

	result := ReshapeMultiBuffer(context.Background(), mb)
	defer buf.ReleaseMulti(result)

	if len(result) != 2 {
		t.Fatalf("expected 2 buffers after reshape, got %d", len(result))
	}
	if got := result.Len(); got != int32(len(data)) {
		t.Fatalf("total length after reshape = %d, want %d", got, len(data))
	}
}

func TestReshapeMultiBufferSplitsAtTLSApplicationData(t *testing.T) {
	const splitAt = 128
	data := make([]byte, buf.Size-10)
	copy(data[splitAt:], TlsApplicationDataStart)

	b := buf.New()
	b.Write(data)
	result := ReshapeMultiBuffer(context.Background(), buf.MultiBuffer{b})
	defer buf.ReleaseMulti(result)

	if len(result) != 2 {
		t.Fatalf("expected 2 buffers after reshape, got %d", len(result))
	}
	if result[0].Len() != splitAt {
		t.Fatalf("first buffer len = %d, want %d", result[0].Len(), splitAt)
	}
	if !bytes.HasPrefix(result[1].Bytes(), TlsApplicationDataStart) {
		t.Fatalf("second buffer should start with TLS application data header")
	}
}

// --- XtlsFilterTls ---

func TestXtlsFilterTlsClientHello(t *testing.T) {
	header := []byte{
		0x16, 0x03, 0x01, 0x00, 0x05,
		0x01,
		0x00, 0x00, 0x01,
		0x00,
	}
	b := buf.New()
	b.Write(header)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	ts := NewTrafficState(nil)
	XtlsFilterTls(mb, ts, context.Background())

	if !ts.IsTLS {
		t.Fatal("expected IsTLS=true after ClientHello")
	}
}

func TestXtlsFilterTlsServerHello(t *testing.T) {
	data := make([]byte, 80)
	data[0] = 0x16
	data[1] = 0x03
	data[2] = 0x03
	data[3] = 0x00
	data[4] = byte(len(data) - 5)
	data[5] = 0x02
	data[43] = 0
	data[44] = 0x13
	data[45] = 0x01 // TLS_AES_128_GCM_SHA256

	b := buf.New()
	b.Write(data)
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	ts := NewTrafficState(nil)
	XtlsFilterTls(mb, ts, context.Background())

	if !ts.IsTLS12orAbove {
		t.Fatal("expected IsTLS12orAbove=true after ServerHello")
	}
	if !ts.IsTLS {
		t.Fatal("expected IsTLS=true after ServerHello")
	}
	if ts.Cipher != 0x1301 {
		t.Fatalf("Cipher = 0x%04x, want 0x1301", ts.Cipher)
	}
	if ts.EnableXtls {
		t.Fatal("expected EnableXtls=false without TLS 1.3 supported_versions extension")
	}
}

func TestXtlsFilterTlsServerHelloTLS13(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cipherLo   byte
		wantEnable bool
	}{
		{name: "TLS_AES_128_GCM_SHA256", cipherLo: 0x01, wantEnable: true},
		{name: "TLS_AES_128_CCM_8_SHA256", cipherLo: 0x05, wantEnable: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 86)
			data[0] = 0x16
			data[1] = 0x03
			data[2] = 0x03
			data[3] = 0x00
			data[4] = byte(len(data) - 5)
			data[5] = 0x02
			data[43] = 0
			data[44] = 0x13
			data[45] = tc.cipherLo
			copy(data[70:], Tls13SupportedVersions)

			b := buf.New()
			b.Write(data)
			mb := buf.MultiBuffer{b}
			defer buf.ReleaseMulti(mb)

			ts := NewTrafficState(nil)
			XtlsFilterTls(mb, ts, context.Background())

			if ts.EnableXtls != tc.wantEnable {
				t.Fatalf("EnableXtls = %v, want %v", ts.EnableXtls, tc.wantEnable)
			}
			if ts.NumberOfPacketToFilter != 0 {
				t.Fatalf("NumberOfPacketToFilter = %d, want 0 after TLS 1.3 ServerHello", ts.NumberOfPacketToFilter)
			}
		})
	}
}

func TestXtlsFilterTlsNonTLS(t *testing.T) {
	b := buf.New()
	b.Write([]byte("HTTP/1"))
	mb := buf.MultiBuffer{b}
	defer buf.ReleaseMulti(mb)

	ts := NewTrafficState(nil)
	XtlsFilterTls(mb, ts, context.Background())

	if ts.IsTLS {
		t.Fatal("expected IsTLS=false for non-TLS traffic")
	}
}

func TestXtlsFilterTlsNilBuffer(t *testing.T) {
	ts := NewTrafficState(nil)
	XtlsFilterTls(buf.MultiBuffer{nil}, ts, context.Background())
}

// --- UnwrapRawConn ---

func TestUnwrapRawConnNil(t *testing.T) {
	conn, readCounter, writeCounter := UnwrapRawConn(nil)
	if conn != nil {
		t.Fatal("expected nil conn for nil input")
	}
	if readCounter != nil {
		t.Fatal("expected nil readCounter for nil input")
	}
	if writeCounter != nil {
		t.Fatal("expected nil writeCounter for nil input")
	}
}

// --- VisionWriter / VisionReader CanSpliceCopy transitions ---

func TestVisionWriterCanSpliceCopyTransitions(t *testing.T) {
	t.Run("downlink_promotes_inbound_after_write", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		ts := NewTrafficState(nil)
		ts.Inbound.IsPadding = false
		ts.Inbound.DownlinkWriterDirectCopy = true

		inbound := &session.Inbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)
		w := NewVisionWriter(buf.Discard, ts, false, ctx, left, nil, nil)

		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("commit"))}); err != nil {
			t.Fatalf("WriteMultiBuffer() error = %v", err)
		}
		if inbound.CanSpliceCopy != 1 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 1", inbound.CanSpliceCopy)
		}
		if ts.Inbound.DownlinkWriterDirectCopy {
			t.Fatal("DownlinkWriterDirectCopy should be cleared after switching to raw writer")
		}
	})

	t.Run("downlink_failed_write_keeps_pending_state", func(t *testing.T) {
		left, right := mustTCPPair(t)
		_ = right.Close()
		_ = left.Close()

		ts := NewTrafficState(nil)
		ts.Inbound.IsPadding = false
		ts.Inbound.DownlinkWriterDirectCopy = true

		inbound := &session.Inbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)
		w := NewVisionWriter(buf.Discard, ts, false, ctx, left, nil, nil)

		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("must fail"))}); err == nil {
			t.Fatal("WriteMultiBuffer() error = nil, want closed-socket failure")
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2 after failed write", inbound.CanSpliceCopy)
		}
	})

	t.Run("uplink_does_not_promote_outbound", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		ts := NewTrafficState(nil)
		ts.Outbound.IsPadding = false
		ts.Outbound.UplinkWriterDirectCopy = true

		inbound := &session.Inbound{CanSpliceCopy: 2}
		ob := &session.Outbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)
		w := NewVisionWriter(buf.Discard, ts, true, ctx, left, ob, nil)

		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("uplink"))}); err != nil {
			t.Fatalf("WriteMultiBuffer() error = %v", err)
		}
		if ob.CanSpliceCopy != 2 {
			t.Fatalf("ob.CanSpliceCopy = %d, want 2 (uplink splice disabled)", ob.CanSpliceCopy)
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2", inbound.CanSpliceCopy)
		}
	})
}

func TestVisionReaderCanSpliceCopyTransitions(t *testing.T) {
	seed := []uint32{900, 500, 900, 256}
	userID := []byte("0123456789ABCDEF")

	t.Run("downlink_command_direct_promotes_outbound_and_drains_buffers", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		uuidCopy := append([]byte(nil), userID...)
		payload := buf.New()
		payload.Write([]byte("body-"))
		padded := XtlsPadding(payload, CommandPaddingDirect, &uuidCopy, false, context.Background(), seed)

		ts := NewTrafficState(append([]byte(nil), userID...))
		inbound := &session.Inbound{CanSpliceCopy: 2, Conn: left}
		ob := &session.Outbound{CanSpliceCopy: 2}
		ctx := session.ContextWithInbound(context.Background(), inbound)

		input := bytes.NewReader([]byte("input-"))
		rawBuf := bytes.NewBufferString("raw")
		rawInput := &rawBuf

		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{padded}}, ts, false, ctx, left, input, rawInput, ob)
		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer() error = %v", err)
		}
		defer buf.ReleaseMulti(mb)

		if !ts.Outbound.DownlinkReaderDirectCopy {
			t.Fatal("DownlinkReaderDirectCopy should be true after CommandPaddingDirect")
		}
		if ob.CanSpliceCopy != 1 {
			t.Fatalf("ob.CanSpliceCopy = %d, want 1", ob.CanSpliceCopy)
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2", inbound.CanSpliceCopy)
		}
		got := make([]byte, mb.Len())
		mb.Copy(got)
		if string(got) != "body-input-raw" {
			t.Fatalf("merged output = %q, want %q", string(got), "body-input-raw")
		}
	})

	t.Run("uplink_command_direct_keeps_inbound_pending", func(t *testing.T) {
		left, right := mustTCPPair(t)
		defer left.Close()
		defer right.Close()

		uuidCopy := append([]byte(nil), userID...)
		payload := buf.New()
		payload.Write([]byte("up"))
		padded := XtlsPadding(payload, CommandPaddingDirect, &uuidCopy, false, context.Background(), seed)

		ts := NewTrafficState(append([]byte(nil), userID...))
		inbound := &session.Inbound{CanSpliceCopy: 2, Conn: left}
		ctx := session.ContextWithInbound(context.Background(), inbound)

		input := bytes.NewReader(nil)
		var rawBuf *bytes.Buffer
		vr := NewVisionReader(&singleReadReader{mb: buf.MultiBuffer{padded}}, ts, true, ctx, left, input, &rawBuf, nil)
		mb, err := vr.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer() error = %v", err)
		}
		defer buf.ReleaseMulti(mb)

		if !ts.Inbound.UplinkReaderDirectCopy {
			t.Fatal("UplinkReaderDirectCopy should be true after CommandPaddingDirect")
		}
		if inbound.CanSpliceCopy != 2 {
			t.Fatalf("inbound.CanSpliceCopy = %d, want 2 (uplink splice disabled)", inbound.CanSpliceCopy)
		}
	})
}

func TestIsVisionGoTLSResponseSplice(t *testing.T) {
	downlink := &VisionWriter{isUplink: false}
	uplink := &VisionWriter{isUplink: true}
	statWrapped := &dispatcher.SizeStatWriter{Writer: downlink}
	tlsConn := &tls.Conn{}
	realityConn := &reality.Conn{}
	statTLSConn := &stat.CounterConnection{Connection: tlsConn}

	if !isVisionGoTLSResponseSplice(downlink, tlsConn) {
		t.Fatal("expected downlink VisionWriter + *tls.Conn to match")
	}
	if !isVisionGoTLSResponseSplice(statWrapped, statTLSConn) {
		t.Fatal("expected SizeStatWriter(VisionWriter) + CounterConnection(*tls.Conn) to match")
	}
	if !isVisionGoTLSResponseSplice(downlink, realityConn) {
		t.Fatal("expected downlink VisionWriter + *reality.Conn to match")
	}
	if isVisionGoTLSResponseSplice(uplink, tlsConn) {
		t.Fatal("expected uplink VisionWriter not to match")
	}
	if isVisionGoTLSResponseSplice(downlink, testEOFConn{}) {
		t.Fatal("expected non-TLS/REALITY conn not to match")
	}
	if isVisionGoTLSResponseSplice(buf.Discard, tlsConn) {
		t.Fatal("expected non-VisionWriter not to match")
	}
}
