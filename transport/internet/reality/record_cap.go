package reality

import (
	gonet "net"

	"github.com/xtls/xray-core/transport/internet/tls"
)

const (
	tlsRecordHeaderLen     = 5
	maxTLSRecordCiphertext = 16384 + 256
	maxCappedRecords       = 16
)

const (
	capStateIdle int32 = iota
	capStateActive
	capStateDisabled
)

type recordCapConn = tls.RecordCapConn

func newRecordCapConn(c gonet.Conn) *recordCapConn {
	return tls.NewRecordCapConn(c)
}

// UnwrapRecordCapConn peels any *RecordCapConn wrapper added by REALITY Server.
func UnwrapRecordCapConn(conn gonet.Conn) gonet.Conn {
	return tls.UnwrapRecordCapConn(conn)
}
