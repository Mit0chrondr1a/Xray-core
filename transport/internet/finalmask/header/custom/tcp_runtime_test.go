package custom

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func TestDSLTCPHandshakeReusesCapturedValue(t *testing.T) {
	cfg := &TCPConfig{
		Clients: []*TCPSequence{
			{
				Sequence: []*TCPItem{
					{
						Rand:    2,
						RandMin: 0x2A,
						RandMax: 0x2A,
						Save:    "txid",
					},
				},
			},
		},
		Servers: []*TCPSequence{
			{
				Sequence: []*TCPItem{
					{
						Var: "txid",
					},
				},
			},
		},
	}

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	client, err := cfg.WrapConnClient(clientRaw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := cfg.WrapConnServer(serverRaw)
	if err != nil {
		t.Fatal(err)
	}

	_ = client.SetDeadline(time.Now().Add(time.Second))
	_ = server.SetDeadline(time.Now().Add(time.Second))

	writeErr := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte("payload"))
		writeErr <- err
	}()

	buf := make([]byte, len("payload"))
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "payload" {
		t.Fatalf("unexpected payload: %q", buf)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
}

func TestDSLTCPClientRejectsMismatchedResponseSequence(t *testing.T) {
	clientCfg := &TCPConfig{
		Clients: []*TCPSequence{
			{
				Sequence: []*TCPItem{
					{
						Rand:    2,
						RandMin: 0x2A,
						RandMax: 0x2A,
						Save:    "txid",
					},
				},
			},
		},
		Servers: []*TCPSequence{
			{
				Sequence: []*TCPItem{
					{
						Var: "txid",
					},
				},
			},
		},
	}
	serverCfg := &TCPConfig{
		Clients: []*TCPSequence{
			{
				Sequence: []*TCPItem{
					{
						Rand: 2,
						Save: "txid",
					},
				},
			},
		},
		Servers: []*TCPSequence{
			{
				Sequence: []*TCPItem{
					{
						Packet: []byte{0x01, 0x02},
					},
				},
			},
		},
	}

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	client, err := clientCfg.WrapConnClient(clientRaw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := serverCfg.WrapConnServer(serverRaw)
	if err != nil {
		t.Fatal(err)
	}

	_ = client.SetDeadline(time.Now().Add(time.Second))
	_ = server.SetDeadline(time.Now().Add(time.Second))

	writeErr := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte("payload"))
		writeErr <- err
	}()

	buf := make([]byte, len("payload"))
	_, readErr := server.Read(buf)

	if err := <-writeErr; err == nil || !strings.Contains(err.Error(), "header auth failed") {
		t.Fatalf("expected client auth failure, got %v", err)
	}
	if readErr == nil {
		t.Fatal("expected server read to fail")
	}
	if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected server timeout after client auth failure, got %v", readErr)
	}
}

func TestDSLTCPCloseUnblocksOppositeDirectionWaiters(t *testing.T) {
	cfg := &TCPConfig{
		Clients: []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte{0x01}}}}},
		Servers: []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte{0x02}}}}},
	}

	t.Run("client Close unblocks Read before Write", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer serverRaw.Close()
		client, err := cfg.WrapConnClient(clientRaw, nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		readErr := make(chan error, 1)
		go func() {
			var buf [16]byte
			_, err := client.Read(buf[:])
			readErr <- err
		}()

		time.Sleep(15 * time.Millisecond)
		_ = client.Close()

		select {
		case err := <-readErr:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("client Read err = %v, want net.ErrClosed", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("client Read hung after Close before Write")
		}
	})

	t.Run("server Close unblocks Write before Read", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		server, err := cfg.WrapConnServer(serverRaw)
		if err != nil {
			t.Fatal(err)
		}

		writeErr := make(chan error, 1)
		go func() {
			_, err := server.Write([]byte("early"))
			writeErr <- err
		}()

		time.Sleep(15 * time.Millisecond)
		_ = server.Close()

		select {
		case err := <-writeErr:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("server Write err = %v, want net.ErrClosed", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("server Write hung after Close before Read")
		}
	})
}

func TestDSLTCPSpliceGatedOnAuth(t *testing.T) {
	cfg := &TCPConfig{
		Clients: []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte{0x01}}}}},
		Servers: []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte{0x02}}}}},
	}

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	client, err := cfg.WrapConnClient(clientRaw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := cfg.WrapConnServer(serverRaw)
	if err != nil {
		t.Fatal(err)
	}

	if client.(finalmask.TcpMaskConn).Splice() || finalmask.UnwrapTcpMask(client) != client {
		t.Fatal("client allowed Splice/unwrap before auth succeeded")
	}
	if server.(finalmask.TcpMaskConn).Splice() || finalmask.UnwrapTcpMask(server) != server {
		t.Fatal("server allowed Splice/unwrap before auth succeeded")
	}

	_ = client.SetDeadline(time.Now().Add(time.Second))
	_ = server.SetDeadline(time.Now().Add(time.Second))

	writeErr := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte("ok"))
		writeErr <- err
	}()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}

	if !client.(finalmask.TcpMaskConn).Splice() || finalmask.UnwrapTcpMask(client) != clientRaw {
		t.Fatal("client did not allow Splice/unwrap after auth succeeded")
	}
	if !server.(finalmask.TcpMaskConn).Splice() || finalmask.UnwrapTcpMask(server) != serverRaw {
		t.Fatal("server did not allow Splice/unwrap after auth succeeded")
	}
}
