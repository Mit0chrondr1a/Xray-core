package xdns

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	mrand "math/rand"
	gonet "net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

func TestXxx(t *testing.T) {
	m1 := dnsmessage.Message{
		Questions: []dnsmessage.Question{
			{
				Name: dnsmessage.MustNewName("a.example.com."),
			},
		},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:   dnsmessage.MustNewName("a.example.com."),
					Type:   dnsmessage.TypeA,
					Class:  dnsmessage.ClassINET,
					TTL:    60,
					Length: 16,
				},
				Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			},
		},
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:   dnsmessage.MustNewName("."),
					Type:   dnsmessage.TypeOPT,
					Class:  255,
					TTL:    0,
					Length: 16,
				},
				Body: &dnsmessage.OPTResource{},
			},
		},
	}
	p1, e1 := m1.Pack()
	if e1 != nil {
		t.Fatal(e1)
	}
	if !bytes.Equal(p1, []byte{
		0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1,
		1, 97, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0,
		0, 0,
		0, 0,
		192, 12,
		0, 1,
		0, 1,
		0, 0, 0, 60,
		0, 4,
		127, 0, 0, 1,
		0,
		0, 41,
		0, 255,
		0, 0, 0, 0,
		0, 0,
	}) {
		t.Fatal("!bytes.Equal")
	}

	domain, _ := NewDomain("a.example.com", 200, 1, []uint16{1}, 0, "")
	fmt.Println(domain.cap, domain.lenMax)
	lenMax := domain.lenMax
	data := make([]byte, domain.cap)
	msg := dnsmessage.Message{}
	msg.Unpack(p1)
	for range 3 {
		msg.Answers = nil
		msg.Authorities = nil
		msg.Additionals = nil
		n := mrand.Intn(255)
		for range n {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("a.example.com."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			})
		}
		if len(common.Must2(msg.Pack())) != 12+15+2+2+n*(2+2+2+4+2+4) {
			t.Fatal("fatal a")
		}
	}
	for range 3 {
		msg.Answers = nil
		msg.Authorities = nil
		msg.Additionals = nil
		n := mrand.Intn(255)
		for range n {
			common.Must2(rand.Read(data))
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("a.example.com."),
					Type:  dnsmessage.TypeCNAME,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.CNAMEResource{
					CNAME: domain.Encode(data),
				},
			})
		}
		if len(common.Must2(msg.Pack())) > 12+15+2+2+n*(2+2+2+4+2+lenMax) {
			t.Fatal("fatal cname")
		}
	}
	for range 3 {
		msg.Answers = nil
		msg.Authorities = nil
		msg.Additionals = nil
		n := (mrand.Intn(2048) + 1024) % 2048
		a := n / 255
		b := n % 255
		c := 0
		var d [255]byte
		var s []string
		for range a {
			s = append(s, string(d[:]))
		}
		if b > 0 {
			c = 1
			s = append(s, string(d[:b]))
		}
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("a.example.com."),
				Type:  dnsmessage.TypeTXT,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.TXTResource{TXT: s},
		})
		if len(common.Must2(msg.Pack())) != 12+15+2+2+(2+2+2+4+2+n+n/255+c) {
			t.Fatal("fatal txt")
		}
	}
	for range 3 {
		msg.Answers = nil
		msg.Authorities = nil
		msg.Additionals = nil
		n := mrand.Intn(255)
		for range n {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("a.example.com."),
					Type:  dnsmessage.TypeAAAA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AAAAResource{AAAA: [16]byte{}},
			})
		}
		if len(common.Must2(msg.Pack())) != 12+15+2+2+n*(2+2+2+4+2+16) {
			t.Fatal("fatal aaaa")
		}
	}
}

func TestTXT(t *testing.T) {
	txt := [][]byte{{}, {}}
	for i := range 255 {
		txt[0] = append(txt[0], byte(i))
	}
	txt[1] = []byte{255}
	str := []string{}
	for i := range txt {
		str = append(str, string(txt[i]))
	}
	m1 := dnsmessage.Message{
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("."),
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.TXTResource{
					TXT: str,
				},
			},
		},
	}
	p1 := common.Must2(m1.Pack())

	m2 := dnsmessage.Message{}
	common.Must(m2.Unpack(p1))
	if len(m2.Answers[0].Body.(*dnsmessage.TXTResource).TXT) != len(txt) {
		t.Fatal("fatal txt")
	}
	for i := range txt {
		if !bytes.Equal(txt[i], []byte(m2.Answers[0].Body.(*dnsmessage.TXTResource).TXT[i])) {
			t.Fatal("fatal txt")
		}
	}
}

func TestAlphabet(t *testing.T) {
	data := make([]byte, 17)
	common.Must2(rand.Read(data))

	domain := common.Must2(NewDomain("example.com", 255, 63, []uint16{16}, 0, ""))
	if domain.Encode(data).String() != strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data))+".example.com." {
		t.Fatal("default")
	}

	for _, alphabet := range []string{"", "0123456789ABCDEFGHIJKLMNOPQRSTUV", "v9u8t0s1rqponmlkjihgfedcba765432"} {
		domain := common.Must2(NewDomain("example.com", 255, 63, []uint16{16}, 0, alphabet))
		name := domain.Encode(data)
		for i := 0; i < int(name.Length); i += 2 {
			if c := name.Data[i]; c >= 'a' && c <= 'z' {
				name.Data[i] = c - 'a' + 'A'
			}
		}
		var decoded [255]byte
		n := domain.Decode(&decoded, name)
		if n != len(data) || !bytes.Equal(decoded[:n], data) {
			t.Fatal(alphabet)
		}
	}

	for _, alphabet := range []string{
		"abcdefghijklmnopqrstuvwxyz23456",
		"abcdefghijklmnopqrstuvwxyz2345678",
		"abcdefghijklmnopqrstuvwxyz23456A",
		"abcdefghijklmnopqrstuvwxyz23456-",
		"abcdefghijklmnopqrstuvwxyz23456=",
	} {
		if _, err := NewDomain("example.com", 255, 63, []uint16{16}, 0, alphabet); err == nil {
			t.Fatal(alphabet)
		}
	}
}

func TestNewTCPResolverRejectsInvalidWorker(t *testing.T) {
	for _, w := range []int32{0, -1} {
		if _, err := NewTCPResolver(&ResolverProto{Addr: "127.0.0.1:53", Worker: w}, nil); err == nil {
			t.Fatalf("expected error for Worker=%d", w)
		}
	}
}

func TestUDPResolverAddrConcurrentNoRace(t *testing.T) {
	r := &UDPResolver{
		readCh:  make(chan []byte),
		closeCh: make(chan struct{}),
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := range 4 {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if port%2 == 0 {
					r.udpAddr.Store(&net.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 53 + j})
				} else {
					_ = r.Addr()
				}
			}
		}(i)
	}
	close(stop)
	wg.Wait()
}

type stubResolver struct {
	addr        *net.UDPAddr
	readFn      func([]byte) (int, error)
	sendFn      func([]byte)
	closeOnce   sync.Once
	closeCh     chan struct{}
	sendEntered chan struct{}
	sendOnce    sync.Once
}

func newStubResolver(readFn func([]byte) (int, error), sendFn func([]byte)) *stubResolver {
	return &stubResolver{
		addr:        &net.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 53},
		readFn:      readFn,
		sendFn:      sendFn,
		closeCh:     make(chan struct{}),
		sendEntered: make(chan struct{}),
	}
}

func (r *stubResolver) Addr() *net.UDPAddr { return r.addr }
func (r *stubResolver) Read(p []byte) (int, error) {
	if r.readFn != nil {
		return r.readFn(p)
	}
	<-r.closeCh
	return 0, io.EOF
}
func (r *stubResolver) Send(p []byte) {
	r.sendOnce.Do(func() { close(r.sendEntered) })
	if r.sendFn != nil {
		r.sendFn(p)
		return
	}
	<-r.closeCh
}
func (r *stubResolver) Close() {
	r.closeOnce.Do(func() { close(r.closeCh) })
}

func newTestXDNSClient(resolvers []Resolver) *xdnsClient {
	domain := common.Must2(NewDomain("example.com", 255, 63, []uint16{16}, 0, ""))
	c := &xdnsClient{
		clientID:      NewClientID(),
		domains:       []*Domain{domain},
		resolvers:     resolvers,
		resolverSends: make([]atomic.Uint32, len(resolvers)),
		readCh:        make(chan packet),
		poolCh:        make(chan struct{}, pollLimit),
		closeCh:       make(chan struct{}),
	}
	go c.run()
	return c
}

func TestXDNSClientWriteToBlockedSendDoesNotDeadlockClose(t *testing.T) {
	r := newStubResolver(nil, nil)
	c := newTestXDNSClient([]Resolver{r})

	writeDone := make(chan error, 1)
	go func() {
		_, err := c.WriteTo([]byte("hello"), nil)
		writeDone <- err
	}()

	select {
	case <-r.sendEntered:
	case <-time.After(time.Second):
		t.Fatal("WriteTo did not enter resolver.Send")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- c.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked while WriteTo was blocked in resolver.Send")
	}

	select {
	case <-writeDone:
	case <-time.After(time.Second):
		t.Fatal("WriteTo did not return after Close")
	}
}

func TestXDNSClientAllResolversExitClosesReadFromAndPoll(t *testing.T) {
	r1 := newStubResolver(func([]byte) (int, error) { return 0, io.EOF }, func([]byte) {})
	r2 := newStubResolver(func([]byte) (int, error) { return 0, io.EOF }, func([]byte) {})
	c := newTestXDNSClient([]Resolver{r1, r2})
	defer c.Close()

	readErr := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, _, err := c.ReadFrom(buf[:])
		readErr <- err
	}()

	select {
	case err := <-readErr:
		if err != io.ErrClosedPipe {
			t.Fatalf("ReadFrom err = %v, want io.ErrClosedPipe", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ReadFrom hung after all resolvers exited")
	}
}

func TestSendManagerPopBatchPreservesOverflowWithoutStash(t *testing.T) {
	sm := NewSendManager()
	defer sm.Close()

	id := NewClientID()
	p1 := bytes.Repeat([]byte{1}, 10)
	p2 := bytes.Repeat([]byte{2}, 10)
	p3 := bytes.Repeat([]byte{3}, 10)
	sm.Push(id, p1)
	sm.Push(id, p2)
	sm.Push(id, p3)

	// (2+10)*2 = 24 <= 25; third packet overflows and must stay queued.
	batch1, notify := sm.PopBatch(id, 25)
	if len(batch1) != 2 || !bytes.Equal(batch1[0], p1) || !bytes.Equal(batch1[1], p2) {
		t.Fatalf("batch1 = %v, want [p1, p2]", batch1)
	}
	select {
	case <-notify:
	default:
		t.Fatal("expected notify to remain signaled for overflow packet")
	}

	batch2, _ := sm.PopBatch(id, 25)
	if len(batch2) != 1 || !bytes.Equal(batch2[0], p3) {
		t.Fatalf("batch2 = %v, want [p3]", batch2)
	}

	// Single oversize packet must be dropped cleanly instead of wedging the queue.
	sm.Push(id, bytes.Repeat([]byte{4}, 10))
	batch3, _ := sm.PopBatch(id, 5)
	if len(batch3) != 0 {
		t.Fatalf("batch3 = %v, want empty after dropping oversize packet", batch3)
	}

	sm.Close()
	_, closedNotify := sm.PopBatch(id, 25)
	select {
	case <-closedNotify:
	default:
		t.Fatal("expected closed notify channel after SendManager.Close")
	}
}

type failingPacketConn struct {
	net.PacketConn
	err error
}

func (c failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, c.err }
func (c failingPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}
func (c failingPacketConn) Close() error { return nil }

func TestXDNSServerFatalRecvClosesReadFromAndFastClose(t *testing.T) {
	cfg := &Config{
		Domains: []*DomainProto{{Name: "example.com", LenLimit: 255, LabelLimit: 63, Types: []int32{16}}},
	}

	t.Run("fatal recv closes ReadFrom", func(t *testing.T) {
		srv, err := NewServer(cfg, failingPacketConn{err: io.ErrUnexpectedEOF})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		done := make(chan error, 1)
		go func() {
			var buf [64]byte
			_, _, err := srv.ReadFrom(buf[:])
			done <- err
		}()
		select {
		case err := <-done:
			if err != io.ErrClosedPipe {
				t.Fatalf("ReadFrom err = %v, want io.ErrClosedPipe", err)
			}
		case <-time.After(time.Second):
			t.Fatal("ReadFrom hung after fatal server recv error")
		}
	})

	t.Run("Close wakes send waiting on maxResponseDelay", func(t *testing.T) {
		raw, err := gonet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(cfg, raw)
		if err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}

		// Send a valid DNS poll query (kind=8) so send() enters maxResponseDelay wait.
		domain := common.Must2(NewDomain("example.com", 255, 63, []uint16{16}, 0, ""))
		var payload [17]byte
		id := NewClientID()
		copy(payload[:], id[:])
		payload[0] |= TypeMap[16]
		payload[8] = 8
		common.Must2(rand.Read(payload[9:17]))
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 1, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: domain.Encode(payload[:]), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		}
		rawQuery := common.Must2(msg.Pack())
		cli, err := gonet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			_ = srv.Close()
			t.Fatal(err)
		}
		defer cli.Close()
		if _, err := cli.WriteTo(rawQuery, raw.LocalAddr()); err != nil {
			_ = srv.Close()
			t.Fatal(err)
		}

		time.Sleep(30 * time.Millisecond)
		start := time.Now()
		_ = srv.Close()

		var buf [64]byte
		if _, _, err := srv.ReadFrom(buf[:]); err != io.ErrClosedPipe {
			t.Fatalf("ReadFrom err = %v, want io.ErrClosedPipe", err)
		}
		if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
			t.Fatalf("Close + ReadFrom took %v, expected < 400ms (send stalled on timer)", elapsed)
		}
	})
}

