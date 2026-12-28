package custom

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDSLUDPServerMatchCapturesSavedValues(t *testing.T) {
	conn, err := NewConnServerUDP(&UDPConfig{
		Client: []*UDPItem{
			{
				Rand: 2,
				Save: "txid",
			},
			{
				Var: "txid",
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	server := conn.(*udpCustomServerConn)
	if !server.header.Match([]byte{0x01, 0x02, 0x01, 0x02}, nil) {
		t.Fatal("expected packet to match")
	}

	if got := string(server.header.vars["txid"]); got != string([]byte{0x01, 0x02}) {
		t.Fatalf("unexpected saved txid: %x", server.header.vars["txid"])
	}
}

func TestDSLUDPServerRejectsMalformedVarReference(t *testing.T) {
	conn, err := NewConnServerUDP(&UDPConfig{
		Client: []*UDPItem{
			{
				Rand: 2,
				Save: "txid",
			},
			{
				Var: "txid",
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	server := conn.(*udpCustomServerConn)
	if server.header.Match([]byte{0x01, 0x02, 0x03, 0x04}, nil) {
		t.Fatal("expected packet mismatch")
	}
}

type countingPacketConn struct {
	net.PacketConn
	handshakeLen int
	handshakes   atomic.Int32
}

func (c *countingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == c.handshakeLen {
		c.handshakes.Add(1)
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestUDPStandaloneClientCoalescesConcurrentHandshakes(t *testing.T) {
	cfg := &UDPStandaloneConfig{
		Client: []*UDPItem{{Rand: 2, Save: "txid"}, {Packet: []byte{0xAA, 0xBB}}},
		Server: []*UDPItem{{Var: "txid"}, {Packet: []byte{0xCC, 0xDD}}},
	}

	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		cliRaw.Close()
		t.Fatal(err)
	}
	countingCli := &countingPacketConn{PacketConn: cliRaw, handshakeLen: 4}
	cli, err := NewConnClientUDPStandalone(cfg, countingCli)
	if err != nil {
		cliRaw.Close()
		srvRaw.Close()
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := NewConnServerUDPStandalone(cfg, srvRaw)
	if err != nil {
		srvRaw.Close()
		t.Fatal(err)
	}
	defer srv.Close()

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))

	const n = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			payload := fmt.Appendf(nil, "app-msg-%d", idx)
			if _, err := cli.WriteTo(payload, srvRaw.LocalAddr()); err != nil {
				t.Errorf("WriteTo[%d] error = %v", idx, err)
			}
		}(i)
	}
	close(start)

	seen := make(map[string]bool, n)
	var buf [64]byte
	var lastAddr net.Addr
	for range n {
		rn, addr, err := srv.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("srv.ReadFrom error = %v", err)
		}
		lastAddr = addr
		seen[string(buf[:rn])] = true
	}
	wg.Wait()

	if got := countingCli.handshakes.Load(); got != 1 {
		t.Fatalf("concurrent WriteTo sent %d handshake packets, want 1", got)
	}
	if len(seen) != n {
		t.Fatalf("server received %d unique app payloads, want %d (%v)", len(seen), n, seen)
	}

	reply := []byte("clean-reply")
	if _, err := srv.WriteTo(reply, lastAddr); err != nil {
		t.Fatalf("srv.WriteTo error = %v", err)
	}
	rn, _, err := cli.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("cli.ReadFrom error = %v", err)
	}
	if !bytes.Equal(buf[:rn], reply) {
		t.Fatalf("cli.ReadFrom got %q, want %q", buf[:rn], reply)
	}
}
