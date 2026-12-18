package websocket

import (
	"context"
	_ "embed"
	"encoding/base64"
	"io"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Dial dials a WebSocket connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)
	var conn net.Conn
	if streamSettings.ProtocolSettings.(*Config).Ed > 0 {
		ctx, cancel := context.WithCancel(ctx)
		conn = &delayDialConn{
			dialed:         make(chan struct{}),
			deadlineCh:     make(chan struct{}),
			cancel:         cancel,
			ctx:            ctx,
			dest:           dest,
			streamSettings: streamSettings,
		}
	} else {
		var err error
		if conn, err = dialWebSocket(ctx, dest, streamSettings, nil); err != nil {
			return nil, errors.New("failed to dial WebSocket").Base(err)
		}
	}
	return stat.Connection(conn), nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}

func dialWebSocket(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
	wsSettings := streamSettings.ProtocolSettings.(*Config)

	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			var conn net.Conn
			var err error
			if streamSettings.FinalMask != nil {
				conn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
			} else {
				conn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
			}
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			return conn, err
		},
		ReadBufferSize:   4 * 1024,
		WriteBufferSize:  4 * 1024,
		HandshakeTimeout: time.Second * 8,
	}

	protocol := "ws"

	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tConfig != nil {
		protocol = "wss"
		tlsConfig := tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))
		dialer.TLSClientConfig = tlsConfig
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			dialer.NetDialTLSContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				// Like the NetDial in the dialer
				var pconn net.Conn
				var err error
				if streamSettings.FinalMask != nil {
					pconn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
				} else {
					pconn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
				}
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}

				// TLS and apply the handshake
				cn := tls.UClient(pconn, tlsConfig, fingerprint).(*tls.UConn)
				if err := cn.WebsocketHandshakeContext(ctx); err != nil {
					_ = pconn.Close()
					errors.LogErrorInner(ctx, err, "failed to dial to "+addr)
					return nil, err
				}
				if !tlsConfig.InsecureSkipVerify {
					if err := cn.VerifyHostname(tlsConfig.ServerName); err != nil {
						_ = pconn.Close()
						errors.LogErrorInner(ctx, err, "failed to dial to "+addr)
						return nil, err
					}
				}
				return cn, nil
			}
		}
	}

	if browser_dialer.HasBrowserDialer() {
		// For Browser Dialer's optimized IP and non-standard port
		host := wsSettings.Host
		if host == "" && tConfig != nil && tConfig.ServerName != "" {
			host = tConfig.ServerName
		}
		if host == "" {
			host = dest.Address.String()
		}
		if !(protocol == "ws" && dest.Port == 80) && !(protocol == "wss" && dest.Port == 443) {
			host += ":" + dest.Port.String()
		}
		uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

		conn, err := browser_dialer.DialWS(uri, ed)
		if err != nil {
			return nil, err
		}

		return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
	}

	host := dest.Address.String()
	if !(protocol == "ws" && dest.Port == 80) && !(protocol == "wss" && dest.Port == 443) {
		host += ":" + dest.Port.String()
	}
	uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

	header := wsSettings.GetRequestHeader()
	// See dialer.DialContext()
	header.Set("Host", wsSettings.Host)
	if header.Get("Host") == "" && tConfig != nil {
		header.Set("Host", tConfig.ServerName)
	}
	if header.Get("Host") == "" {
		header.Set("Host", dest.Address.String())
	}
	if ed != nil {
		// RawURLEncoding is support by both V2Ray/V2Fly and XRay.
		header.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(ed))
	}

	conn, resp, err := dialer.DialContext(ctx, uri, header)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		var reason string
		if resp != nil {
			reason = resp.Status
		}
		return nil, errors.New("failed to dial to (", uri, "): ", reason).Base(err)
	}

	return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
}

type delayDialConn struct {
	mu             sync.Mutex
	dialMu         sync.Mutex
	conn           net.Conn
	closed         bool
	readDeadline   time.Time
	writeDeadline  time.Time
	deadlineCh     chan struct{}
	dialed         chan struct{}
	dialedOnce     sync.Once
	cancel         context.CancelFunc
	ctx            context.Context
	dest           net.Destination
	streamSettings *internet.MemoryStreamConfig
}

func (d *delayDialConn) bumpReadDeadlineLocked(t time.Time) {
	d.readDeadline = t
	if d.conn == nil {
		if d.deadlineCh != nil {
			close(d.deadlineCh)
		}
		d.deadlineCh = make(chan struct{})
	}
}

func (d *delayDialConn) LocalAddr() net.Addr {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.LocalAddr()
}

func (d *delayDialConn) RemoteAddr() net.Addr {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.RemoteAddr()
}

func (d *delayDialConn) SetDeadline(t time.Time) error {
	d.mu.Lock()
	d.bumpReadDeadlineLocked(t)
	d.writeDeadline = t
	conn := d.conn
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return io.ErrClosedPipe
	}
	if conn != nil {
		return conn.SetDeadline(t)
	}
	return nil
}

func (d *delayDialConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.bumpReadDeadlineLocked(t)
	conn := d.conn
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return io.ErrClosedPipe
	}
	if conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (d *delayDialConn) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	d.writeDeadline = t
	conn := d.conn
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return io.ErrClosedPipe
	}
	if conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	conn := d.conn
	d.mu.Unlock()

	if conn == nil {
		d.dialMu.Lock()
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			d.dialMu.Unlock()
			return 0, io.ErrClosedPipe
		}
		conn = d.conn
		d.mu.Unlock()

		if conn == nil {
			ed := b
			if len(ed) > int(d.streamSettings.ProtocolSettings.(*Config).Ed) {
				ed = nil
			}
			dialedConn, err := dialWebSocket(d.ctx, d.dest, d.streamSettings, ed)
			if err != nil {
				_ = d.Close()
				d.dialMu.Unlock()
				return 0, errors.New("failed to dial WebSocket").Base(err)
			}

			d.mu.Lock()
			if d.closed {
				d.mu.Unlock()
				d.dialMu.Unlock()
				_ = dialedConn.Close()
				return 0, io.ErrClosedPipe
			}
			if !d.readDeadline.IsZero() {
				_ = dialedConn.SetReadDeadline(d.readDeadline)
			}
			if !d.writeDeadline.IsZero() {
				_ = dialedConn.SetWriteDeadline(d.writeDeadline)
			}
			d.conn = dialedConn
			conn = dialedConn
			d.mu.Unlock()
			d.dialedOnce.Do(func() { close(d.dialed) })
			d.dialMu.Unlock()

			if ed != nil {
				return len(ed), nil
			}
		} else {
			d.dialMu.Unlock()
		}
	}
	return conn.Write(b)
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		conn := d.conn
		rd := d.readDeadline
		if d.deadlineCh == nil && conn == nil {
			d.deadlineCh = make(chan struct{})
		}
		dCh := d.deadlineCh
		d.mu.Unlock()

		if conn != nil {
			return conn.Read(b)
		}

		if !rd.IsZero() && !time.Now().Before(rd) {
			return 0, os.ErrDeadlineExceeded
		}

		var timer *time.Timer
		var timerC <-chan time.Time
		if !rd.IsZero() {
			timer = time.NewTimer(time.Until(rd))
			timerC = timer.C
		}

		select {
		case <-d.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, io.ErrUnexpectedEOF
		case <-d.dialed:
			if timer != nil {
				timer.Stop()
			}
		case <-dCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (d *delayDialConn) Close() error {
	d.mu.Lock()
	d.closed = true
	conn := d.conn
	d.mu.Unlock()

	d.cancel()
	d.dialedOnce.Do(func() { close(d.dialed) })
	if conn == nil {
		return nil
	}
	return conn.Close()
}
