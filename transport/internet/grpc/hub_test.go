package grpc

import (
	"context"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestListenBindsSynchronouslyAndCloseReleasesPort(t *testing.T) {
	occupied, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	occPort := net.Port(occupied.Addr().(*gonet.TCPAddr).Port)

	settings := &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: &Config{},
	}
	if ln, err := Listen(context.Background(), net.ParseAddress("127.0.0.1"), occPort, settings, func(stat.Connection) {}); err == nil {
		_ = ln.Close()
		t.Fatal("expected Listen on occupied port to return an error synchronously")
	}

	probe, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := net.Port(probe.Addr().(*gonet.TCPAddr).Port)
	_ = probe.Close()

	ln1, err := Listen(context.Background(), net.ParseAddress("127.0.0.1"), freePort, settings, func(stat.Connection) {})
	if err != nil {
		t.Fatalf("first Listen failed: %v", err)
	}
	if err := ln1.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	ln2, err := Listen(context.Background(), net.ParseAddress("127.0.0.1"), freePort, settings, func(stat.Connection) {})
	if err != nil {
		t.Fatalf("immediate re-Listen after Close failed: %v", err)
	}
	_ = ln2.Close()
}
