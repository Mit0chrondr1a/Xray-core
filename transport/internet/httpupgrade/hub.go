package httpupgrade

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	v2tls "github.com/xtls/xray-core/transport/internet/tls"
)

const maxHandshakeConcurrency = 256

type server struct {
	config         *Config
	addConn        internet.ConnHandler
	innnerListener net.Listener
	socketSettings *internet.SocketConfig
	sem            chan struct{}
	closed         chan struct{}
	closeOnce      sync.Once
}

func (s *server) Close() error {
	s.closeOnce.Do(func() {
		if s.closed != nil {
			close(s.closed)
		}
	})
	return s.innnerListener.Close()
}

func (s *server) Addr() net.Addr {
	if s.innnerListener != nil {
		return s.innnerListener.Addr()
	}
	return nil
}

func (s *server) Handle(conn net.Conn) {
	released := false
	releaseSem := func() {
		if !released && s.sem != nil {
			released = true
			<-s.sem
		}
	}
	defer func() {
		releaseSem()
		if r := recover(); r != nil {
			errors.LogError(context.Background(), "panic in httpupgrade handler: ", r)
			_ = conn.Close()
		}
	}()
	upgradedConn, err := s.upgrade(conn)
	releaseSem()
	if err != nil {
		common.CloseIfExists(conn)
		errors.LogInfoInner(context.Background(), err, "failed to handle request")
		return
	}
	s.addConn(upgradedConn)
}

// upgrade execute a fake websocket upgrade process and return the available connection
func (s *server) upgrade(conn net.Conn) (stat.Connection, error) {
	// timeout and header limit are the same as websocket
	conn.SetDeadline(time.Now().Add(time.Second * 4))
	defer conn.SetDeadline(time.Time{})
	connReader := bufio.NewReader(io.LimitReader(conn, 12288))

	req, err := http.ReadRequest(connReader)
	if err != nil {
		return nil, err
	}

	if s.config != nil {
		host := req.Host
		if len(s.config.Host) > 0 && !internet.IsValidHTTPHost(host, s.config.Host) {
			return nil, errors.New("bad host: ", host)
		}
		path := s.config.GetNormalizedPath()
		if req.URL.Path != path {
			return nil, errors.New("bad path: ", req.URL.Path)
		}
	}

	connection := strings.ToLower(req.Header.Get("Connection"))
	upgrade := strings.ToLower(req.Header.Get("Upgrade"))
	if connection != "upgrade" || upgrade != "websocket" {
		return nil, errors.New("unrecognized request")
	}
	resp := &http.Response{
		Status:     "101 Switching Protocols",
		StatusCode: 101,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
	}
	resp.Header.Set("Connection", "Upgrade")
	resp.Header.Set("Upgrade", "websocket")
	// respond a valid Sec-WebSocket-Accept header if received a Sec-WebSocket-Key
	if wsKey := req.Header.Get("Sec-WebSocket-Key"); wsKey != "" {
		acceptKey := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // magic number in RFC 6455
		resp.Header.Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(acceptKey[:]))
	}
	err = resp.Write(conn)
	if err != nil {
		return nil, err
	}

	remoteAddr := conn.RemoteAddr()
	var trustedXFF []string
	if s.socketSettings != nil {
		trustedXFF = s.socketSettings.TrustedXForwardedFor
	}
	remoteAddr = http_proto.ApplyTrustedXForwardedFor(req.Header, trustedXFF, remoteAddr)

	var leftover []byte
	if buffered := connReader.Buffered(); buffered > 0 {
		leftover = make([]byte, buffered)
		if _, err := io.ReadFull(connReader, leftover); err != nil {
			return nil, err
		}
	}

	return stat.Connection(newConnection(conn, remoteAddr, leftover)), nil
}

func (s *server) keepAccepting() {
	for {
		conn, err := s.innnerListener.Accept()
		if err != nil {
			errStr := err.Error()
			if strings.Contains(errStr, "closed") {
				break
			}
			errors.LogWarningInner(context.Background(), err, "failed to accept raw connections")
			if strings.Contains(errStr, "too many") {
				time.Sleep(time.Millisecond * 500)
			}
			continue
		}
		if s.sem != nil {
			select {
			case s.sem <- struct{}{}:
			case <-s.closed:
				_ = conn.Close()
				return
			}
		}
		go s.Handle(conn)
	}
}

func ListenHTTPUpgrade(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (internet.Listener, error) {
	transportConfiguration := streamSettings.ProtocolSettings.(*Config)
	if transportConfiguration != nil {
		if streamSettings.SocketSettings == nil {
			streamSettings.SocketSettings = &internet.SocketConfig{}
		}
		streamSettings.SocketSettings.AcceptProxyProtocol = transportConfiguration.AcceptProxyProtocol || streamSettings.SocketSettings.AcceptProxyProtocol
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
		return nil, errors.New("failed to listen ", addr.Network(), "(for HttpUpgrade) on ", address, ":", port).Base(err)
	}
	errors.LogInfo(ctx, "listening ", addr.Network(), "(for HttpUpgrade) on ", address, ":", port)

	if streamSettings.SocketSettings != nil && streamSettings.SocketSettings.AcceptProxyProtocol {
		errors.LogWarning(ctx, "accepting PROXY protocol")
	}

	if config := v2tls.ConfigFromStreamSettings(streamSettings); config != nil {
		if tlsConfig := config.GetTLSConfig(); tlsConfig != nil {
			listener = tls.NewListener(listener, tlsConfig)
		}
	}

	serverInstance := &server{
		config:         transportConfiguration,
		addConn:        addConn,
		innnerListener: listener,
		socketSettings: streamSettings.SocketSettings,
		sem:            make(chan struct{}, maxHandshakeConcurrency),
		closed:         make(chan struct{}),
	}
	go serverInstance.keepAccepting()
	return serverInstance, nil
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, ListenHTTPUpgrade))
}
