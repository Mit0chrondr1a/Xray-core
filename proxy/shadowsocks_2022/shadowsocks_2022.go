package shadowsocks_2022

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func (s *ServerUDPSession) UpdateConn(conn stat.Connection) {
	s.currentConn.Store(conn)
	if timer := s.timer.Load(); timer != nil {
		timer.Update()
	}
}

func (s *ServerUDPSession) WriteToClient(b []byte) error {
	connVal := s.currentConn.Load()
	if connVal == nil {
		return errors.New("client connection closed")
	}
	conn, ok := connVal.(stat.Connection)
	if !ok || conn == nil {
		return errors.New("client connection closed")
	}
	_, err := conn.Write(b)
	return err
}

func (s *ServerUDPSession) Close() {
	s.Lock()
	s.closed = true
	timer := s.timer.Load()
	link := s.link.Load()
	s.Unlock()

	if timer != nil {
		timer.SetTimeout(0)
	}
	if link != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	}
}

func (s *ServerUDPSession) EnsureLink(
	ctx context.Context,
	conn stat.Connection,
	dest net.Destination,
	dispatcher routing.Dispatcher,
	policyManager policy.Manager,
	responseEncoder func(dest net.Destination, payload []byte) ([]byte, error),
) (*transport.Link, error) {
	var initDone chan struct{}
	var user *protocol.MemoryUser
	for {
		s.Lock()
		if s.closed {
			s.Unlock()
			return nil, errors.New("UDP session closed")
		}
		if link := s.link.Load(); link != nil {
			s.currentConn.Store(conn)
			timer := s.timer.Load()
			s.Unlock()
			if timer != nil {
				timer.Update()
			}
			return link, nil
		}
		if s.initDone != nil {
			wait := s.initDone
			s.Unlock()
			<-wait
			continue
		}
		initDone = make(chan struct{})
		s.initDone = initDone
		s.currentConn.Store(conn)
		user = s.User
		s.Unlock()
		break
	}

	// UDP Session might travel across multiple connections
	// don't bind its lifetime to a parent context
	sessCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	inbound := session.InboundFromContext(sessCtx)
	if inbound != nil {
		newInbound := *inbound
		if user != nil {
			newInbound.User = user
		}
		sessCtx = session.ContextWithInbound(sessCtx, &newInbound)
	}
	var email string
	var level uint32
	if user != nil {
		email = user.Email
		level = user.Level
	}
	sessCtx = log.ContextWithAccessMessage(sessCtx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     dest,
		Status: log.AccessAccepted,
		Email:  email,
	})

	link, err := dispatcher.Dispatch(sessCtx, dest)
	if err != nil {
		cancel()
		s.Lock()
		s.initDone = nil
		s.Unlock()
		close(initDone)
		return nil, err
	}

	idleTimeout := policyManager.ForLevel(level).Timeouts.ConnectionIdle
	s.Lock()
	if s.closed || idleTimeout <= 0 {
		s.closed = true
		s.initDone = nil
		s.Unlock()
		close(initDone)
		if idleTimeout <= 0 && s.manager != nil {
			s.manager.Delete(s.SessionID)
		}
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		cancel()
		return nil, errors.New("UDP session closed")
	}

	timer := signal.CancelAfterInactivity(sessCtx, func() {
		if s.manager != nil {
			s.manager.Delete(s.SessionID)
		}
		s.Close()
		cancel()
	}, idleTimeout)
	s.timer.Store(timer)
	s.link.Store(link)
	s.initDone = nil
	s.Unlock()
	close(initDone)

	go handleUDPResponse(s, link, timer, dest, responseEncoder)
	return link, nil
}

// ResetTCPConn sets SO_LINGER to 0 per SIP022 §3.1.4 to consistently send RST on close
// when handshake or header validation fails.
func ResetTCPConn(conn net.Conn) {
	rawConn, _, _ := proxy.UnwrapRawConn(conn)
	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetLinger(0)
	}
}

func handleUDPResponse(s *ServerUDPSession, link *transport.Link, timer *signal.ActivityTimer, fallbackDest net.Destination, encode func(dest net.Destination, payload []byte) ([]byte, error)) {
	defer timer.SetTimeout(0)
	for {
		resMb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			return
		}
		timer.Update()
		for i, rb := range resMb {
			b := rb.Bytes()
			if encode != nil {
				replyDest := fallbackDest
				if rb.UDP != nil {
					replyDest = *rb.UDP
				}
				encPacket, err := encode(replyDest, b)
				rb.Release()
				if err != nil {
					continue
				}
				if err := s.WriteToClient(encPacket); err != nil {
					buf.ReleaseMulti(resMb[i+1:])
					return
				}
			} else {
				err := s.WriteToClient(b)
				rb.Release()
				if err != nil {
					buf.ReleaseMulti(resMb[i+1:])
					return
				}
			}
		}
	}
}

const (
	HeaderTypeClient              = 0
	HeaderTypeServer              = 1
	MaxPaddingLength              = 900
	PacketNonceSize               = 24
	MaxPacketSize                 = 65535
	RequestHeaderFixedChunkLength = 1 + 8 + 2 // Type (1B) + Timestamp (8B) + VarHeaderLen (2B)
	PacketMinimalHeaderSize       = 30
	StreamNonceSize               = 12
	AESBlockSize                  = 16
	AEADTagSize                   = 16
)

var zeroPadding [MaxPaddingLength]byte

const (
	MethodAES128GCM        = "2022-blake3-aes-128-gcm"
	MethodAES256GCM        = "2022-blake3-aes-256-gcm"
	MethodChaCha20Poly1305 = "2022-blake3-chacha20-poly1305"
)

var (
	ErrBadKey            = errors.New("bad key")
	ErrBadHeaderType     = errors.New("bad header type")
	ErrBadTimestamp      = errors.New("bad timestamp")
	ErrSaltNotUnique     = errors.New("salt not unique")
	ErrPacketIdNotUnique = errors.New("packet id not unique")
	ErrPacketTooShort    = errors.New("packet too short")
	ErrPacketTooLarge    = errors.New("packet too large")
	ErrNoPadding         = errors.New("bad request: missing payload or padding")
	ErrInvalidRequest    = errors.New("invalid request")
)
