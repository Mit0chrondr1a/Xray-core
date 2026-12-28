package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"sync"
	"text/template"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

type Client struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	header        []*Header

	cachedH2Mutex sync.Mutex
	cachedH2Conns map[net.Destination]*h2PoolConn
	h2Conns       map[*h2PoolConn]struct{}
	dialingH2     map[net.Destination]*h2DialFlight
	nonH2Dests    map[net.Destination]struct{}
	closed        bool
}

type h2PoolConn struct {
	rawConn net.Conn
	h2Conn  *http2.ClientConn
	dest    net.Destination
	active  int
	retired bool
	closed  bool
}

type h2DialFlight struct {
	done           chan struct{}
	err            error
	callerCanceled bool
}

func (c *Client) Close() error {
	c.cachedH2Mutex.Lock()
	c.closed = true
	conns := c.h2Conns
	c.h2Conns = nil
	c.cachedH2Conns = nil
	c.dialingH2 = nil
	for pc := range conns {
		pc.retired = true
		pc.closed = true
	}
	c.cachedH2Mutex.Unlock()
	for pc := range conns {
		_ = pc.h2Conn.Close()
		_ = pc.rawConn.Close()
	}
	return nil
}

func (c *Client) releaseH2Conn(pc *h2PoolConn, failed bool) {
	var toClose *h2PoolConn
	c.cachedH2Mutex.Lock()
	if pc.active > 0 {
		pc.active--
	}
	if failed && !pc.h2Conn.CanTakeNewRequest() {
		if c.cachedH2Conns[pc.dest] == pc {
			delete(c.cachedH2Conns, pc.dest)
		}
		pc.retired = true
	}
	if pc.retired && pc.active == 0 && !pc.closed {
		pc.closed = true
		delete(c.h2Conns, pc)
		toClose = pc
	}
	c.cachedH2Mutex.Unlock()
	if toClose != nil {
		_ = toClose.h2Conn.Close()
		_ = toClose.rawConn.Close()
	}
}

// NewClient create a new http client based on the given config.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	v := core.MustFromContext(ctx)
	return &Client{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		header:        config.Header,
	}, nil
}

// Process implements proxy.Outbound.Process. We first create a socket tunnel via HTTP CONNECT method, then redirect all inbound traffic to that tunnel.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "http"
	session.StoreCanSpliceCopy(&ob.CanSpliceCopy, 2)
	target := ob.Target
	targetAddr := target.NetAddr()

	if target.Network == net.Network_UDP {
		return errors.New("UDP is not supported by HTTP outbound")
	}

	server := c.server
	dest := server.Destination
	user := server.User
	var conn stat.Connection

	var mbuf buf.MultiBuffer
	if reader, ok := link.Reader.(buf.TimeoutReader); ok {
		// Don't wait forever: server-first protocols (SMTP, FTP, MySQL...) send nothing until the server greets.
		mbuf, _ = reader.ReadMultiBufferTimeout(time.Millisecond * 500)
	} else {
		mbuf, _ = link.Reader.ReadMultiBuffer()
	}
	len := mbuf.Len()
	firstPayload := bytespool.Alloc(len)
	mbuf, _ = buf.SplitBytes(mbuf, firstPayload)
	firstPayload = firstPayload[:len]

	buf.ReleaseMulti(mbuf)
	defer bytespool.Free(firstPayload)

	header, err := fillRequestHeader(ctx, c.header)
	if err != nil {
		return errors.New("failed to fill out header").Base(err)
	}

	p := c.policyManager.ForLevel(0)
	if user != nil {
		p = c.policyManager.ForLevel(user.Level)
	}

	if err := retry.ExponentialBackoff(5, 100).On(func() error {
		netConn, err := c.setUpHTTPTunnel(ctx, dest, targetAddr, user, dialer, header, firstPayload, p.Timeouts.Handshake)
		if netConn != nil {
			if _, ok := netConn.(*http2Conn); !ok {
				if _, err := netConn.Write(firstPayload); err != nil {
					netConn.Close()
					return err
				}
			}
			conn = stat.Connection(netConn)
		}
		return err
	}); err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}

	defer func() {
		if err := conn.Close(); err != nil {
			errors.LogInfoInner(ctx, err, "failed to closed connection")
		}
	}()

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
		defer newCancel()
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, p.Timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		session.StoreCanSpliceCopy(&ob.CanSpliceCopy, 1)
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
	}

	if newCtx != nil {
		ctx = newCtx
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// fillRequestHeader will fill out the template of the headers
func fillRequestHeader(ctx context.Context, header []*Header) ([]*Header, error) {
	if len(header) == 0 {
		return header, nil
	}

	inbound := session.InboundFromContext(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return nil, errors.New("outbound metadata missing")
	}
	ob := outbounds[len(outbounds)-1]

	var src net.Destination
	if inbound != nil {
		src = inbound.Source
	} else {
		src = net.TCPDestination(net.AnyIP, 0)
	}

	data := struct {
		Source net.Destination
		Target net.Destination
	}{
		Source: src,
		Target: ob.Target,
	}

	filled := make([]*Header, len(header))
	for i, h := range header {
		tmpl, err := template.New(h.Key).Parse(h.Value)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer

		if err = tmpl.Execute(&buf, data); err != nil {
			return nil, err
		}
		filled[i] = &Header{Key: h.Key, Value: buf.String()}
	}

	return filled, nil
}

// setUpHTTPTunnel will create a socket tunnel via HTTP CONNECT method
func (c *Client) setUpHTTPTunnel(ctx context.Context, dest net.Destination, target string, user *protocol.MemoryUser, dialer internet.Dialer, header []*Header, firstPayload []byte, handshakeTimeout time.Duration) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Header: make(http.Header),
		Host:   target,
	}

	if user != nil && user.Account != nil {
		account := user.Account.(*Account)
		auth := account.GetUsername() + ":" + account.GetPassword()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}

	for _, h := range header {
		req.Header.Set(h.Key, h.Value)
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")

	connectHTTP1 := func(rawConn net.Conn) (net.Conn, error) {
		req.Header.Set("Proxy-Connection", "Keep-Alive")
		if handshakeTimeout > 0 {
			_ = rawConn.SetDeadline(time.Now().Add(handshakeTimeout))
		}

		err := req.WithContext(ctx).Write(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		reader := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			rawConn.Close()
			return nil, errors.New("Proxy responded with non 200 code: " + resp.Status)
		}
		if handshakeTimeout > 0 {
			_ = rawConn.SetDeadline(time.Time{})
		}
		// Tunneled bytes (e.g. a server-first greeting) may arrive in the same read as the 200 response.
		if n := reader.Buffered(); n > 0 {
			early, _ := reader.Peek(n)
			return &earlyDataConn{Conn: rawConn, early: early}, nil
		}
		return rawConn, nil
	}

	connectHTTP2 := func(pc *h2PoolConn) (net.Conn, error) {
		streamCtx, streamCancel := context.WithCancel(ctx)
		pr, pw := io.Pipe()
		h2Req := req.WithContext(streamCtx)
		h2Req.Body = pr

		var hsTimer *time.Timer
		if handshakeTimeout > 0 {
			hsTimer = time.AfterFunc(handshakeTimeout, streamCancel)
		}

		var pErr error
		var wg sync.WaitGroup
		wg.Add(1)

		go func() {
			defer wg.Done()
			_, pErr = pw.Write(firstPayload)
		}()

		resp, err := pc.h2Conn.RoundTrip(h2Req)
		if err != nil {
			if hsTimer != nil {
				hsTimer.Stop()
			}
			_ = pr.Close()
			_ = pw.Close()
			streamCancel()
			wg.Wait()
			c.releaseH2Conn(pc, true)
			return nil, err
		}

		if resp.StatusCode != http.StatusOK {
			if hsTimer != nil {
				hsTimer.Stop()
			}
			_ = pr.Close()
			_ = pw.Close()
			_ = resp.Body.Close()
			streamCancel()
			wg.Wait()
			c.releaseH2Conn(pc, true)
			return nil, errors.New("Proxy responded with non 200 code: " + resp.Status)
		}

		wg.Wait()
		if pErr != nil {
			if hsTimer != nil {
				hsTimer.Stop()
			}
			_ = pw.Close()
			_ = resp.Body.Close()
			streamCancel()
			c.releaseH2Conn(pc, true)
			return nil, pErr
		}
		if hsTimer != nil && !hsTimer.Stop() {
			_ = pw.Close()
			_ = resp.Body.Close()
			streamCancel()
			c.releaseH2Conn(pc, true)
			return nil, context.DeadlineExceeded
		}

		return newHTTP2Conn(pc.rawConn, pw, resp.Body, streamCancel, func() { c.releaseH2Conn(pc, false) }), nil
	}

	var flight *h2DialFlight
	for {
		c.cachedH2Mutex.Lock()
		if c.closed {
			c.cachedH2Mutex.Unlock()
			return nil, io.ErrClosedPipe
		}
		if pc := c.cachedH2Conns[dest]; pc != nil {
			if pc.h2Conn.ReserveNewRequest() {
				pc.active++
				c.cachedH2Mutex.Unlock()
				return connectHTTP2(pc)
			}
			delete(c.cachedH2Conns, dest)
			pc.retired = true
			var toClose *h2PoolConn
			if pc.active == 0 && !pc.closed {
				pc.closed = true
				delete(c.h2Conns, pc)
				toClose = pc
			}
			c.cachedH2Mutex.Unlock()
			if toClose != nil {
				_ = toClose.h2Conn.Close()
				_ = toClose.rawConn.Close()
			}
			continue
		}
		if _, isNonH2 := c.nonH2Dests[dest]; !isNonH2 {
			if f := c.dialingH2[dest]; f != nil {
				c.cachedH2Mutex.Unlock()
				select {
				case <-f.done:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if f.err != nil && !f.callerCanceled {
					return nil, f.err
				}
				continue
			}
			if c.dialingH2 == nil {
				c.dialingH2 = make(map[net.Destination]*h2DialFlight)
			}
			flight = &h2DialFlight{done: make(chan struct{})}
			c.dialingH2[dest] = flight
		}
		c.cachedH2Mutex.Unlock()
		break
	}

	finishFlight := func(err error, callerCanceled bool) {
		if flight == nil {
			return
		}
		f := flight
		flight = nil
		c.cachedH2Mutex.Lock()
		f.err = err
		f.callerCanceled = callerCanceled
		if c.dialingH2[dest] == f {
			delete(c.dialingH2, dest)
		}
		close(f.done)
		c.cachedH2Mutex.Unlock()
	}
	defer func() {
		finishFlight(nil, ctx.Err() != nil)
	}()

	dialCtx := ctx
	if handshakeTimeout > 0 {
		var dialCancel context.CancelFunc
		dialCtx, dialCancel = context.WithTimeout(ctx, handshakeTimeout)
		defer dialCancel()
	}

	rawConn, err := dialer.Dial(dialCtx, dest)
	if err != nil {
		finishFlight(err, ctx.Err() != nil)
		return nil, err
	}

	iConn := stat.TryUnwrapStatsConn(rawConn)

	nextProto := ""
	if tlsConn, ok := iConn.(*tls.Conn); ok {
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			rawConn.Close()
			finishFlight(err, ctx.Err() != nil)
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	} else if tlsConn, ok := iConn.(*tls.UConn); ok {
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			rawConn.Close()
			finishFlight(err, ctx.Err() != nil)
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	}

	switch nextProto {
	case "", "http/1.1":
		c.cachedH2Mutex.Lock()
		if c.nonH2Dests == nil {
			c.nonH2Dests = make(map[net.Destination]struct{})
		}
		c.nonH2Dests[dest] = struct{}{}
		c.cachedH2Mutex.Unlock()
		finishFlight(nil, false)
		return connectHTTP1(rawConn)
	case "h2":
		t := http2.Transport{}
		h2clientConn, err := t.NewClientConn(rawConn)
		if err != nil {
			rawConn.Close()
			finishFlight(err, ctx.Err() != nil)
			return nil, err
		}
		if !h2clientConn.ReserveNewRequest() {
			_ = h2clientConn.Close()
			_ = rawConn.Close()
			err := errors.New("new HTTP/2 client connection cannot accept requests")
			finishFlight(err, false)
			return nil, err
		}

		var oldToClose *h2PoolConn
		c.cachedH2Mutex.Lock()
		if c.closed {
			c.cachedH2Mutex.Unlock()
			_ = h2clientConn.Close()
			_ = rawConn.Close()
			finishFlight(io.ErrClosedPipe, false)
			return nil, io.ErrClosedPipe
		}
		if c.cachedH2Conns == nil {
			c.cachedH2Conns = make(map[net.Destination]*h2PoolConn)
		}
		if c.h2Conns == nil {
			c.h2Conns = make(map[*h2PoolConn]struct{})
		}
		pc := &h2PoolConn{
			rawConn: rawConn,
			h2Conn:  h2clientConn,
			dest:    dest,
			active:  1,
		}
		if old := c.cachedH2Conns[dest]; old != nil {
			old.retired = true
			if old.active == 0 && !old.closed {
				old.closed = true
				delete(c.h2Conns, old)
				oldToClose = old
			}
		}
		c.cachedH2Conns[dest] = pc
		c.h2Conns[pc] = struct{}{}
		if f := flight; f != nil {
			flight = nil
			if c.dialingH2[dest] == f {
				delete(c.dialingH2, dest)
			}
			close(f.done)
		}
		c.cachedH2Mutex.Unlock()

		if oldToClose != nil {
			_ = oldToClose.h2Conn.Close()
			_ = oldToClose.rawConn.Close()
		}

		return connectHTTP2(pc)
	default:
		_ = rawConn.Close()
		err := errors.New("negotiated unsupported application layer protocol: " + nextProto)
		finishFlight(err, false)
		return nil, err
	}
}

func newHTTP2Conn(c net.Conn, pipedReqBody *io.PipeWriter, respBody io.ReadCloser, cancel context.CancelFunc, onClose func()) net.Conn {
	return &http2Conn{
		localAddr:  c.LocalAddr(),
		remoteAddr: c.RemoteAddr(),
		in:         pipedReqBody,
		out:        respBody,
		cancel:     cancel,
		onClose:    onClose,
	}
}

type http2Conn struct {
	localAddr  net.Addr
	remoteAddr net.Addr
	in         *io.PipeWriter
	out        io.ReadCloser
	cancel     context.CancelFunc
	onClose    func()
	closeOnce  sync.Once
	closeErr   error
}

func (h *http2Conn) Read(p []byte) (n int, err error) {
	return h.out.Read(p)
}

func (h *http2Conn) Write(p []byte) (n int, err error) {
	return h.in.Write(p)
}

func (h *http2Conn) Close() error {
	h.closeOnce.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		_ = h.in.Close()
		h.closeErr = h.out.Close()
		if h.onClose != nil {
			h.onClose()
		}
	})
	return h.closeErr
}

func (h *http2Conn) LocalAddr() net.Addr                { return h.localAddr }
func (h *http2Conn) RemoteAddr() net.Addr               { return h.remoteAddr }
func (h *http2Conn) SetDeadline(t time.Time) error      { return nil }
func (h *http2Conn) SetReadDeadline(t time.Time) error  { return nil }
func (h *http2Conn) SetWriteDeadline(t time.Time) error { return nil }

// earlyDataConn returns the bytes read ahead together with the CONNECT response before reading from Conn.
type earlyDataConn struct {
	net.Conn
	early []byte
}

func (c *earlyDataConn) Read(p []byte) (int, error) {
	if len(c.early) > 0 {
		n := copy(p, c.early)
		c.early = c.early[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
