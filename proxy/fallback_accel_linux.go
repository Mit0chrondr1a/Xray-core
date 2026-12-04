//go:build linux

package proxy

import (
	"context"
	goerrors "errors"
	"io"
	gonet "net"
	"syscall"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/sys/unix"
)

// fallbackSpliceChunkMax caps each TX-locked splice chunk to 4 x 16 KiB TLS
// records so slow-client TCP backpressure does not starve the 1s DownlinkOnly
// ActivityTimer or stall peer KeyUpdate(update_requested=1) responses on txMu.
const fallbackSpliceChunkMax int64 = 64 * 1024

type ktlsTXLocker interface {
	WithTXLock(fn func(tcpConn *gonet.TCPConn) (int64, error)) (int64, error)
}

type ktlsStateProvider interface {
	KTLSState() *tls.KTLSState
}

var (
	extractKTLSTXStateFn = extractKTLSTXState
	fionreadFn           = func(fd int) (int, error) {
		return unix.IoctlGetInt(fd, unix.TIOCINQ)
	}
)

// extractKTLSTXState returns the kTLS TX locker for clientConn only when clientConn
// (after unwrapping *stat.CounterConnection) has all-or-nothing bidirectional
// kTLS enabled. It intentionally never unwraps VLESS encryption layers.
func extractKTLSTXState(clientConn gonet.Conn) (ktlsTXLocker, stats.Counter) {
	var writeCounter stats.Counter
	conn := clientConn
	if sc, ok := conn.(*stat.CounterConnection); ok && sc != nil {
		writeCounter = sc.WriteCounter
		conn = sc.Connection
	}
	provider, ok := conn.(ktlsStateProvider)
	if !ok || provider == nil {
		return nil, nil
	}
	st := provider.KTLSState()
	if st == nil || !st.Enabled || !st.TxReady || !st.RxReady || st.TCPConn() == nil {
		return nil, nil
	}
	return st, writeCounter
}

func isStreamUnixConn(uc *gonet.UnixConn) bool {
	if uc == nil {
		return false
	}
	if ra := uc.RemoteAddr(); ra != nil {
		return ra.Network() == "unix"
	}
	if la := uc.LocalAddr(); la != nil {
		return la.Network() == "unix"
	}
	return false
}

func unwrapFallbackSpliceSource(backendConn gonet.Conn) (gonet.Conn, syscall.RawConn, stats.Counter, bool) {
	var readCounter stats.Counter
	conn := backendConn
	if sc, ok := conn.(*stat.CounterConnection); ok && sc != nil {
		readCounter = sc.ReadCounter
		conn = sc.Connection
	}
	if uc, ok := conn.(*internet.UnixConnWrapper); ok && uc != nil {
		conn = uc.UnixConn
	}
	switch v := conn.(type) {
	case *gonet.UnixConn:
		if !isStreamUnixConn(v) {
			return nil, nil, nil, false
		}
		raw, err := v.SyscallConn()
		if err != nil {
			return nil, nil, nil, false
		}
		return v, raw, readCounter, true
	case *gonet.TCPConn:
		if v == nil {
			return nil, nil, nil, false
		}
		raw, err := v.SyscallConn()
		if err != nil {
			return nil, nil, nil, false
		}
		return v, raw, readCounter, true
	default:
		return nil, nil, nil, false
	}
}

func isFIONREADUnsupported(err error) bool {
	return goerrors.Is(err, unix.EINVAL) ||
		goerrors.Is(err, unix.ENOTTY) ||
		goerrors.Is(err, unix.EOPNOTSUPP) ||
		goerrors.Is(err, unix.ENOSYS) ||
		goerrors.Is(err, unix.EPERM) ||
		goerrors.Is(err, unix.EACCES)
}

// waitBackendReadable parks via netpoller until backend socket has readable bytes
// or EOF without holding kTLS txMu, and returns the exact readable queue depth so
// subsequent poll.Splice never blocks inside spliceDrain while holding txMu.
func waitBackendReadable(raw syscall.RawConn) (avail int, eof bool, unsupported bool, err error) {
	var opErr error
	rawErr := raw.Read(func(fd uintptr) bool {
		n, ioErr := fionreadFn(int(fd))
		if ioErr != nil {
			if isFIONREADUnsupported(ioErr) {
				unsupported = true
			} else {
				opErr = ioErr
			}
			return true
		}
		if n > 0 {
			avail = n
			return true
		}
		var peek [1]byte
		for {
			pn, _, perr := unix.Recvfrom(int(fd), peek[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			if goerrors.Is(perr, unix.EINTR) {
				continue
			}
			if goerrors.Is(perr, unix.EAGAIN) || goerrors.Is(perr, unix.EWOULDBLOCK) {
				return false
			}
			if perr != nil {
				opErr = perr
				return true
			}
			if pn == 0 {
				eof = true
				return true
			}
			n2, ioErr2 := fionreadFn(int(fd))
			if ioErr2 == nil && n2 > 0 {
				avail = n2
			} else {
				avail = pn
			}
			return true
		}
	})
	if opErr != nil {
		return 0, false, unsupported, opErr
	}
	if rawErr != nil && !eof && !unsupported {
		return 0, false, false, rawErr
	}
	return avail, eof, unsupported, nil
}

func tryCopyFallbackResponseKTLSSplice(ctx context.Context, backendConn, clientConn gonet.Conn, reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer) (bool, error) {
	if fallbackSpliceDisabled() {
		return false, nil
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.CanSpliceCopy == 3 {
		return false, nil
	}
	if backendConn == nil || clientConn == nil || writer == nil {
		return false, nil
	}
	locker, writeCounter := extractKTLSTXStateFn(clientConn)
	if locker == nil {
		return false, nil
	}
	src, srcRaw, readCounter, ok := unwrapFallbackSpliceSource(backendConn)
	if !ok {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if reader != nil {
		if err := flushFallbackBufferedPrelude(reader, writer, timer); err != nil {
			return true, err
		}
	}

	statWriter, _ := writer.(*dispatcher.SizeStatWriter)
	countedFlow := false
	var totalWritten int64

	for {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		avail, eof, unsupported, rerr := waitBackendReadable(srcRaw)
		if unsupported {
			if totalWritten == 0 {
				return false, nil
			}
			if reader == nil {
				reader = buf.NewReader(backendConn)
			}
			return true, copyFallbackUserspace(reader, writer, timer)
		}
		if rerr != nil {
			if goerrors.Is(rerr, io.EOF) {
				return true, nil
			}
			return true, rerr
		}
		if eof {
			return true, nil
		}
		if !countedFlow {
			countedFlow = true
			fallbackKTLSSpliceFlows.Add(1)
			errors.LogDebug(ctx, "CopyFallbackResponse kTLS splice")
		}

		budget := min(int64(avail), fallbackSpliceChunkMax)
		if err := ctx.Err(); err != nil {
			return true, err
		}
		n, werr := locker.WithTXLock(func(tc *gonet.TCPConn) (int64, error) {
			return tc.ReadFrom(&io.LimitedReader{R: src, N: budget})
		})
		if n > 0 {
			totalWritten += n
			if timer != nil {
				timer.Update()
			}
			if readCounter != nil {
				readCounter.Add(n)
			}
			if writeCounter != nil {
				writeCounter.Add(n)
			}
			if statWriter != nil && statWriter.Counter != nil {
				statWriter.Counter.Add(n)
			}
		}
		if werr != nil {
			if goerrors.Is(werr, io.EOF) {
				return true, nil
			}
			return true, werr
		}
		if n == 0 {
			return true, nil
		}
	}
}
