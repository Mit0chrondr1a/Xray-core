package kcp_test

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	. "github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type NoOpCloser int

func (NoOpCloser) Close() error {
	return nil
}

func TestConnectionReadTimeout(t *testing.T) {
	conn := NewConnection(ConnMetadata{Conversation: 1}, buf.DiscardBytes, NoOpCloser(0), &Config{
		Mtu:              1350,
		Tti:              50,
		UplinkCapacity:   5,
		DownlinkCapacity: 20,
		CwndMultiplier:   20,
		MaxSendingWindow: 2 * 1024 * 1024,
	})
	conn.SetReadDeadline(time.Now().Add(time.Second))

	b := make([]byte, 1024)
	nBytes, err := conn.Read(b)
	if nBytes != 0 || err == nil {
		t.Error("unexpected read: ", nBytes, err)
	}

	conn.Terminate()
}

func TestConnectionInterface(t *testing.T) {
	_ = io.Writer(new(Connection))
	_ = io.Reader(new(Connection))
	_ = buf.Reader(new(Connection))
	_ = buf.Writer(new(Connection))
}

func TestReceivingWorker_OutOfWindowReleaseAndListenerClose(t *testing.T) {
	conn := NewConnection(ConnMetadata{Conversation: 7}, buf.DiscardBytes, NoOpCloser(0), &Config{
		Mtu:              1350,
		Tti:              50,
		UplinkCapacity:   5,
		DownlinkCapacity: 20,
		CwndMultiplier:   20,
		MaxSendingWindow: 2 * 1024 * 1024,
	})
	defer conn.Terminate()

	rw := NewReceivingWorker(conn)
	outOfWindow := NewDataSegment()
	outOfWindow.Conv = 7
	outOfWindow.Number = 99999
	rw.ProcessSegment(outOfWindow)

	inWindow := NewDataSegment()
	inWindow.Conv = 7
	inWindow.Number = 5
	rw.ProcessSegment(inWindow)
	rw.Release()

	if got := rw.Read(make([]byte, 16)); got != 0 {
		t.Fatalf("expected 0 bytes after Release, got %d", got)
	}

	ln, err := ListenKCP(context.Background(), net.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolName: "mkcp",
		ProtocolSettings: &Config{
			Mtu:              1350,
			Tti:              50,
			UplinkCapacity:   5,
			DownlinkCapacity: 20,
			CwndMultiplier:   20,
			MaxSendingWindow: 2 * 1024 * 1024,
		},
	}, func(c stat.Connection) {})
	if err != nil {
		t.Fatalf("ListenKCP error = %v", err)
	}

	udpConn, err := stdnet.Dial("udp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	defer udpConn.Close()

	kcpConn := NewConnection(ConnMetadata{Conversation: 9, RemoteAddr: udpConn.RemoteAddr()}, udpConn, udpConn, &Config{
		Mtu:              1350,
		Tti:              50,
		UplinkCapacity:   5,
		DownlinkCapacity: 20,
		CwndMultiplier:   20,
		MaxSendingWindow: 2 * 1024 * 1024,
	})
	kcpConn.Ping(kcpConn.Elapsed(), CommandPing)
	kcpConn.Terminate()

	if err := ln.Close(); err != nil {
		t.Fatalf("Listener.Close error = %v", err)
	}
}
