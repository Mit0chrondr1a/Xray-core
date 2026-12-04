//go:build !linux

package proxy

import (
	"context"
	gonet "net"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/signal"
)

func tryCopyFallbackResponseKTLSSplice(context.Context, gonet.Conn, gonet.Conn, buf.Reader, buf.Writer, *signal.ActivityTimer) (bool, error) {
	return false, nil
}
