package proxy

import (
	"context"
	gonet "net"
	"os"
	"strings"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
)

var (
	copyRawConnIfExistFn         = CopyRawConnIfExist
	fallbackRawHandoffEligibleFn = fallbackRawHandoffEligible
	fallbackKTLSSpliceFlows      atomic.Uint64
)

// FallbackKTLSSpliceFlows returns how many fallback response legs have entered
// the bounded kTLS TX splice(2) path since process start.
func FallbackKTLSSpliceFlows() uint64 {
	return fallbackKTLSSpliceFlows.Load()
}

func fallbackSpliceDisabled() bool {
	v := strings.TrimSpace(os.Getenv("XRAY_FALLBACK_SPLICE"))
	return v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "off")
}

func fallbackRawHandoffEligible(conn gonet.Conn) bool {
	return directRawTCPConn(conn, 0)
}

func fallbackRawCopyContext(ctx context.Context, clientConn, backendConn gonet.Conn) (context.Context, bool) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.CanSpliceCopy == 3 {
		return ctx, false
	}
	if clientConn == nil || backendConn == nil {
		return ctx, false
	}
	if !fallbackRawHandoffEligibleFn(clientConn) || !fallbackRawHandoffEligibleFn(backendConn) {
		return ctx, false
	}

	clonedInbound := *inbound
	clonedInbound.Conn = clientConn
	clonedInbound.CanSpliceCopy = 1

	outbound := &session.Outbound{CanSpliceCopy: 1}

	copyCtx := session.ContextWithInbound(ctx, &clonedInbound)
	copyCtx = session.ContextWithOutbounds(copyCtx, []*session.Outbound{outbound})
	return copyCtx, true
}

func copyFallbackUserspace(reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer) error {
	if timer == nil {
		return buf.Copy(reader, writer)
	}
	return buf.Copy(reader, writer, buf.UpdateActivity(timer))
}

func flushFallbackBufferedPrelude(reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer) error {
	buffered, ok := reader.(*buf.BufferedReader)
	if !ok || buffered == nil || buffered.BufferedBytes() == 0 {
		return nil
	}
	mb, err := buffered.ReadMultiBuffer()
	if !mb.IsEmpty() {
		if timer != nil {
			timer.Update()
		}
		if werr := writer.WriteMultiBuffer(mb); werr != nil {
			return werr
		}
	}
	return err
}

// CopyFallbackRequest flushes any buffered classification prelude, then upgrades
// the steady-state leg to the raw-copy pipeline when both sides are eligible.
func CopyFallbackRequest(ctx context.Context, clientConn, backendConn gonet.Conn, reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer) error {
	if writer == nil {
		if backendConn == nil {
			return errors.New("nil fallback request writer")
		}
		writer = buf.NewWriter(backendConn)
	}
	copyCtx, rawEligible := fallbackRawCopyContext(ctx, clientConn, backendConn)
	if !rawEligible {
		if reader == nil {
			if clientConn == nil {
				return errors.New("nil fallback request reader")
			}
			reader = buf.NewReader(clientConn)
		}
		return copyFallbackUserspace(reader, writer, timer)
	}
	if reader != nil {
		if err := flushFallbackBufferedPrelude(reader, writer, timer); err != nil {
			return err
		}
	}
	return copyRawConnIfExistFn(copyCtx, clientConn, backendConn, writer, timer, nil)
}

// CopyFallbackResponse hands the steady-state fallback response leg to either
// bounded kTLS TX splice(2) (for kTLS-promoted TLS/REALITY clients) or the
// shared raw-copy pipeline when eligible, falling back to userspace otherwise.
func CopyFallbackResponse(ctx context.Context, backendConn, clientConn gonet.Conn, reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer) error {
	if writer == nil {
		if clientConn == nil {
			return errors.New("nil fallback response writer")
		}
		writer = buf.NewWriter(clientConn)
	}
	if handled, err := tryCopyFallbackResponseKTLSSplice(ctx, backendConn, clientConn, reader, writer, timer); handled {
		return err
	}
	copyCtx, rawEligible := fallbackRawCopyContext(ctx, clientConn, backendConn)
	if !rawEligible {
		if reader == nil {
			if backendConn == nil {
				return errors.New("nil fallback response reader")
			}
			reader = buf.NewReader(backendConn)
		}
		return copyFallbackUserspace(reader, writer, timer)
	}
	if reader != nil {
		if err := flushFallbackBufferedPrelude(reader, writer, timer); err != nil {
			return err
		}
	}
	return copyRawConnIfExistFn(copyCtx, backendConn, clientConn, writer, timer, nil)
}
