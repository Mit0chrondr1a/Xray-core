package tcp

import (
	"context"
	gotls "crypto/tls"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// maxConcurrentHandshakes caps in-flight synchronous listener handshakes
// (REALITY, including mirrored probes) and queued worker admission per TCP
// listener; the slot is held across addConn until a worker admits or rejects
// the connection. Note: tls.Server uses lazy handshaking, so its handshake runs
// inside the worker goroutine rather than under this semaphore.
const maxConcurrentHandshakes = 32768

// Listener is an internet.Listener that listens for TCP connections.
type Listener struct {
	listener      net.Listener
	tlsConfig     *gotls.Config
	realityConfig *goreality.Config
	authConfig    internet.ConnectionAuthenticator
	config        *Config
	addConn       internet.ConnHandler
	connSemaphore chan struct{}
}

// ListenTCP creates a new Listener based on configurations.
func ListenTCP(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	l := &Listener{
		addConn:       handler,
		connSemaphore: make(chan struct{}, maxConcurrentHandshakes),
	}
	tcpSettings := streamSettings.ProtocolSettings.(*Config)
	l.config = tcpSettings
	if l.config != nil {
		if streamSettings.SocketSettings == nil {
			streamSettings.SocketSettings = &internet.SocketConfig{}
		}
		streamSettings.SocketSettings.AcceptProxyProtocol = l.config.AcceptProxyProtocol || streamSettings.SocketSettings.AcceptProxyProtocol
	}
	var listener net.Listener
	var err error
	var addr net.Addr
	if port == net.Port(0) { // unix
		addr = &net.UnixAddr{Name: address.Domain(), Net: "unix"}
	} else { // tcp
		addr = &net.TCPAddr{IP: address.IP(), Port: int(port)}
	}
	if streamSettings.FinalMask != nil {
		listener, err = streamSettings.FinalMask.Listen(ctx, addr)
	} else {
		listener, err = internet.ListenSystem(ctx, addr, streamSettings.SocketSettings)
	}
	if err != nil {
		return nil, errors.New("failed to listen ", addr.Network(), " on ", address, ":", port).Base(err)
	}
	errors.LogInfo(ctx, "listening ", addr.Network(), " on ", address, ":", port)

	if streamSettings.SocketSettings != nil && streamSettings.SocketSettings.AcceptProxyProtocol {
		errors.LogWarning(ctx, "accepting PROXY protocol")
	}

	l.listener = listener

	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		l.tlsConfig = config.GetTLSConfig()
	}
	if config := reality.ConfigFromStreamSettings(streamSettings); config != nil {
		l.realityConfig = config.GetREALITYConfig()
		go goreality.DetectPostHandshakeRecordsLens(l.realityConfig)
	}

	if tcpSettings.HeaderSettings != nil {
		headerConfig, err := tcpSettings.HeaderSettings.GetInstance()
		if err != nil {
			return nil, errors.New("invalid header settings").Base(err)
		}
		auth, err := internet.CreateConnectionAuthenticator(headerConfig)
		if err != nil {
			return nil, errors.New("invalid header settings.").Base(err)
		}
		l.authConfig = auth
	}

	go l.keepAccepting()
	return l, nil
}

func (v *Listener) keepAccepting() {
	for {
		conn, err := v.listener.Accept()
		if err != nil {
			errStr := err.Error()
			if strings.Contains(errStr, "closed") {
				break
			}
			errors.LogWarningInner(context.Background(), err, "failed to accepted raw connections")
			if strings.Contains(errStr, "too many") {
				time.Sleep(time.Millisecond * 500)
			}
			continue
		}

		if v.connSemaphore != nil {
			select {
			case v.connSemaphore <- struct{}{}:
			default:
				var remoteAddr net.Addr
				if pc, ok := conn.(*proxyproto.Conn); ok && pc != nil {
					if raw := pc.Raw(); raw != nil {
						remoteAddr = raw.RemoteAddr()
					}
				} else {
					remoteAddr = conn.RemoteAddr()
				}
				errors.LogWarning(context.Background(), "TCP connection limit reached (", maxConcurrentHandshakes, "), rejecting connection from ", remoteAddr)
				_ = conn.Close()
				continue
			}
		}

		go func(rawConn net.Conn) {
			conn := rawConn
			var handshakeReleased atomic.Bool
			releaseHandshake := func() {
				if handshakeReleased.CompareAndSwap(false, true) && v.connSemaphore != nil {
					<-v.connSemaphore
				}
			}
			defer releaseHandshake()
			defer func() {
				if r := recover(); r != nil {
					errors.LogError(context.Background(), "panic in TCP listener handler: ", r)
					_ = conn.Close()
				}
			}()
			if v.tlsConfig != nil {
				conn = tls.Server(conn, v.tlsConfig)
			} else if v.realityConfig != nil {
				if conn, err = reality.Server(conn, v.realityConfig); err != nil {
					errors.LogInfo(context.Background(), err.Error())
					return
				}
			}
			if v.authConfig != nil {
				if wrapped := v.authConfig.Server(conn); wrapped != conn {
					disarmWrappedConn(conn)
					conn = wrapped
				}
			}
			v.addConn(stat.Connection(conn))
		}(conn)
	}
}

func disarmWrappedConn(conn net.Conn) {
	if rc, ok := conn.(*reality.Conn); ok && rc != nil {
		rc.DisableRecordCap()
	}
	if tc, ok := conn.(*tls.Conn); ok && tc == nil {
		return
	}
	if kc, ok := conn.(interface{ ClearKeyCapture() }); ok {
		kc.ClearKeyCapture()
	}
}

// Addr implements internet.Listener.Addr.
func (v *Listener) Addr() net.Addr {
	return v.listener.Addr()
}

// Close implements internet.Listener.Close.
func (v *Listener) Close() error {
	return v.listener.Close()
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, ListenTCP))
}
