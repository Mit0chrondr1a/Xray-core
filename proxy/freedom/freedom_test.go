package freedom

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestUnconditionalBlockFastPath(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			const reply = "blocked"
			h := new(Handler)
			if err := h.Init(&Config{Firewall: []*FirewallConfig{{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  &Reply{Type: "custom", CustomResponseData: []byte(reply)},
			}}}, nil); err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.Destination{Network: network, Address: net.DomainAddress("blocked.invalid"), Port: 443},
			}})
			var output bytes.Buffer
			link := &transport.Link{
				Reader: buf.NewReader(bytes.NewReader(nil)),
				Writer: &buf.BufferToBytesWriter{Writer: &output},
			}
			// An unconditional block must finish without touching the dialer or resolving the domain.
			if err := h.Process(ctx, link, nil); err != nil {
				t.Fatal(err)
			}
			if output.String() != reply {
				t.Fatalf("reply = %q, want %q", output.String(), reply)
			}
		})
	}
}

func TestFirewallReply(t *testing.T) {
	custom := bytes.Repeat([]byte("custom response"), buf.Size)
	for _, test := range []struct {
		name  string
		reply *Reply
		want  []byte
	}{
		{name: "default"},
		{name: "none", reply: &Reply{Type: "none"}},
		{name: "http", reply: &Reply{Type: "http"}},
		{name: "custom", reply: &Reply{Type: "custom", CustomResponseData: custom}, want: custom},
	} {
		t.Run(test.name, func(t *testing.T) {
			rule, err := buildRule(&FirewallConfig{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  test.reply,
			})
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			dest := net.TCPDestination(net.LocalHostIP, 80)
			if err := new(Handler).blackhole(context.Background(), buf.NewReader(bytes.NewReader(nil)), &buf.BufferToBytesWriter{Writer: &output}, rule, &dest); err != nil {
				t.Fatal(err)
			}
			if test.name == "http" {
				response, err := http.ReadResponse(bufio.NewReader(&output), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusForbidden {
					t.Fatalf("HTTP status = %d, want 403", response.StatusCode)
				}
			} else if !bytes.Equal(output.Bytes(), test.want) {
				t.Fatalf("reply has %d bytes, want %d", output.Len(), len(test.want))
			}
		})
	}
}

func TestBlackholeRespectsContextCancellation(t *testing.T) {
	rule, err := buildRule(&FirewallConfig{
		Action: RuleAction_Block,
		Delay:  &Range{Min: 30, Max: 60},
	})
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := pipe.New()
	defer inW.Close()
	defer inR.Interrupt()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	dest := net.TCPDestination(net.LocalHostIP, 80)
	start := time.Now()
	if err := new(Handler).blackhole(ctx, inR, buf.Discard, rule, &dest); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("blackhole blocked %v after ctx cancellation", elapsed)
	}
}

func TestResolvedUDPCacheBounded(t *testing.T) {
	var c resolvedUDPCache
	for i := range maxResolvedUDPAddr + 100 {
		addr := net.IPAddress([]byte{10, 0, byte(i >> 8), byte(i)})
		c.putOrLoad(fmt.Sprintf("d%d.example", i), addr)
	}
	if len(c.items) != maxResolvedUDPAddr || len(c.order) != maxResolvedUDPAddr {
		t.Fatalf("cache len = (%d, %d), want %d", len(c.items), len(c.order), maxResolvedUDPAddr)
	}
}

type failOnSecondWriter struct {
	calls int
	err   error
}

func (w *failOnSecondWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 2 {
		return 0, w.err
	}
	return len(p), nil
}

func TestFragmentWriterNoTrailingSleepAndErrorCount(t *testing.T) {
	// Packet-range mode: 200ms interval, 1 chunk -> must not sleep after final fragment.
	fw := &FragmentWriter{
		fragment: &Fragment{
			PacketsFrom: 1,
			PacketsTo:   1,
			LengthMin:   10,
			LengthMax:   10,
			IntervalMin: 200,
			IntervalMax: 200,
		},
		writer: &bytes.Buffer{},
	}
	start := time.Now()
	if n, err := fw.Write([]byte("12345")); err != nil || n != 5 {
		t.Fatalf("Write = (%d, %v), want (5, nil)", n, err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("unexpected trailing sleep: %v", elapsed)
	}

	// tlshello mode: error on 2nd fragment must not sleep and must return written bytes > 0.
	wantErr := errors.New("write failed")
	// TLS record header: type 22 (handshake), version 3.1, length 10.
	tlsPkt := append([]byte{22, 3, 1, 0, 10}, bytes.Repeat([]byte{'a'}, 10)...)
	fwTLS := &FragmentWriter{
		fragment: &Fragment{
			PacketsFrom: 0,
			PacketsTo:   1,
			LengthMin:   5,
			LengthMax:   5,
			IntervalMin: 200,
			IntervalMax: 200,
		},
		writer: &failOnSecondWriter{err: wantErr},
	}
	start = time.Now()
	n, err := fwTLS.Write(tlsPkt)
	if !errors.Is(err, wantErr) || n != 10 {
		t.Fatalf("tlshello Write = (%d, %v), want (10, %v)", n, err, wantErr)
	}
	// Only 1 sleep allowed between fragment 1 and fragment 2 (200ms), NOT a 2nd sleep after error.
	if elapsed := time.Since(start); elapsed > 350*time.Millisecond {
		t.Fatalf("slept after write error: %v", elapsed)
	}
}

