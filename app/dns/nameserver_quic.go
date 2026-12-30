package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/url"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	dns_feature "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// NextProtoDQ - During connection establishment, DNS/QUIC support is indicated
// by selecting the ALPN token "dq" in the crypto handshake.
const NextProtoDQ = "doq"

const handshakeTimeout = time.Second * 8

type quicDialFlight struct {
	done chan struct{}
	err  error
}

// QUICNameServer implemented DNS over QUIC
type QUICNameServer struct {
	sync.RWMutex
	cacheController *CacheController
	destination     *net.Destination
	connection      *quic.Conn
	clientIP        net.IP
	closed          bool
	flight          *quicDialFlight
	closeCtx        context.Context
	closeCancel     context.CancelFunc
	openConn        func(context.Context) (*quic.Conn, error)
}

// NewQUICNameServer creates DNS-over-QUIC client object for local resolving
func NewQUICNameServer(url *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*QUICNameServer, error) {
	var err error
	port := net.Port(853)
	if url.Port() != "" {
		port, err = net.PortFromString(url.Port())
		if err != nil {
			return nil, err
		}
	}
	dest := net.UDPDestination(net.ParseAddress(url.Hostname()), port)
	closeCtx, closeCancel := context.WithCancel(context.Background())

	s := &QUICNameServer{
		cacheController: NewCacheController(url.String(), disableCache, serveStale, serveExpiredTTL),
		destination:     &dest,
		clientIP:        clientIP,
		closeCtx:        closeCtx,
		closeCancel:     closeCancel,
	}

	errors.LogInfo(context.Background(), "DNS: created Local DNS-over-QUIC client for ", url.String())
	return s, nil
}

// Name implements Server.
func (s *QUICNameServer) Name() string {
	return s.cacheController.name
}

// IsDisableCache implements Server.
func (s *QUICNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

func (s *QUICNameServer) newReqID() uint16 {
	return 0
}

// getCacheController implements CachedNameServer.
func (s *QUICNameServer) getCacheController() *CacheController { return s.cacheController }

// sendQuery implements CachedNameServer.
func (s *QUICNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- queryErr, fqdn string, option dns_feature.IPOption) {
	errors.LogInfo(ctx, s.Name(), " querying: ", fqdn)

	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, 0))
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to build dns query for ", fqdn)
		sendQueryOptionErr(noResponseErrCh, option, err)
		return
	}

	var deadline time.Time
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	} else {
		deadline = time.Now().Add(time.Second * 5)
	}

	for _, req := range reqs {
		go func(r *dnsRequest) {
			// generate new context for each req, using same context
			// may cause reqs all aborted if any one encounter an error
			dnsCtx := ctx

			// reserve internal dns server requested Inbound
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				dnsCtx = session.ContextWithInbound(dnsCtx, inbound)
			}

			dnsCtx = session.ContextWithContent(dnsCtx, &session.Content{
				Protocol:       "quic",
				SkipDNSResolve: true,
			})

			var cancel context.CancelFunc
			dnsCtx, cancel = context.WithDeadline(dnsCtx, deadline)
			defer cancel()

			b, err := dns.PackMessage(r.msg)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to pack dns query")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}

			dnsReqBuf := buf.New()
			defer dnsReqBuf.Release()
			err = binary.Write(dnsReqBuf, binary.BigEndian, uint16(b.Len()))
			if err != nil {
				b.Release()
				errors.LogErrorInner(ctx, err, "binary write failed")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}
			_, err = dnsReqBuf.Write(b.Bytes())
			b.Release()
			if err != nil {
				errors.LogErrorInner(ctx, err, "buffer write failed")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}

			conn, err := s.openStream(dnsCtx)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to open quic connection")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}
			_ = conn.SetDeadline(deadline)

			_, err = conn.Write(dnsReqBuf.Bytes())
			if err != nil {
				_ = conn.Close()
				errors.LogErrorInner(ctx, err, "failed to send query")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}

			_ = conn.Close()

			respBuf := buf.New()
			defer func() { respBuf.Release() }()
			if _, err := respBuf.ReadFullFrom(conn, 2); err != nil {
				errors.LogErrorInner(ctx, err, "failed to read response length")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}
			var length uint16
			err = binary.Read(bytes.NewReader(respBuf.Bytes()), binary.BigEndian, &length)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to parse response length")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}
			if int32(length) > respBuf.Cap() {
				respBuf.Release()
				respBuf = buf.NewWithSize(int32(length))
			} else {
				respBuf.Clear()
			}
			if _, err := respBuf.ReadFullFrom(conn, int32(length)); err != nil {
				errors.LogErrorInner(ctx, err, "failed to read response payload")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}

			rec, err := parseResponse(respBuf.Bytes())
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to handle response")
				sendQueryErr(noResponseErrCh, r.reqType, err)
				return
			}
			s.cacheController.updateRecord(r, rec)
		}(req)
	}
}

// QueryIP implements Server.
func (s *QUICNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}

func isActive(s *quic.Conn) bool {
	select {
	case <-s.Context().Done():
		return false
	default:
		return true
	}
}

func (s *QUICNameServer) getConnection(ctx context.Context) (*quic.Conn, error) {
	for {
		s.RLock()
		if s.closed {
			s.RUnlock()
			return nil, errors.New("QUIC nameserver closed")
		}
		if conn := s.connection; conn != nil && isActive(conn) {
			s.RUnlock()
			return conn, nil
		}
		s.RUnlock()

		s.Lock()
		if s.closed {
			s.Unlock()
			return nil, errors.New("QUIC nameserver closed")
		}
		if conn := s.connection; conn != nil && isActive(conn) {
			s.Unlock()
			return conn, nil
		}
		var stale *quic.Conn
		if s.connection != nil {
			stale = s.connection
			s.connection = nil
		}
		if f := s.flight; f != nil {
			s.Unlock()
			if stale != nil {
				_ = stale.CloseWithError(0, "")
			}
			select {
			case <-f.done:
				if f.err != nil {
					return nil, f.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		f := &quicDialFlight{done: make(chan struct{})}
		s.flight = f
		baseCtx := s.closeCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		open := s.openConnection
		if s.openConn != nil {
			open = s.openConn
		}
		s.Unlock()

		if stale != nil {
			_ = stale.CloseWithError(0, "")
		}

		go func() {
			dialCtx, cancel := context.WithTimeout(baseCtx, handshakeTimeout)
			defer cancel()

			var (
				conn      *quic.Conn
				dialErr   error
				completed bool
			)
			defer func() {
				var toClose *quic.Conn
				s.Lock()
				if s.flight == f {
					s.flight = nil
				}
				switch {
				case !completed:
					f.err = errors.New("QUIC nameserver dial aborted")
					toClose = conn
				case dialErr != nil:
					f.err = dialErr
					toClose = conn
				case s.closed:
					f.err = errors.New("QUIC nameserver closed")
					toClose = conn
				default:
					s.connection = conn
				}
				s.Unlock()
				close(f.done)
				if toClose != nil {
					_ = toClose.CloseWithError(0, "")
				}
			}()

			conn, dialErr = open(dialCtx)
			if dialErr != nil && dialCtx.Err() == nil {
				conn, dialErr = open(dialCtx)
			}
			completed = true
		}()

		select {
		case <-f.done:
			if f.err != nil {
				return nil, f.err
			}
			continue
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *QUICNameServer) openConnection(ctx context.Context) (*quic.Conn, error) {
	tlsConfig := tls.Config{}
	quicConfig := &quic.Config{
		HandshakeIdleTimeout: handshakeTimeout,
	}
	tlsConfig.ServerName = s.destination.Address.String()
	conn, err := quic.DialAddr(ctx, s.destination.NetAddr(), tlsConfig.GetTLSConfig(tls.WithNextProto("http/1.1", http2.NextProtoTLS, NextProtoDQ)), quicConfig)
	log.Record(&log.AccessMessage{
		From:   "DNS",
		To:     s.destination,
		Status: log.AccessAccepted,
		Detour: "local",
	})
	if err != nil {
		return nil, err
	}

	return conn, nil
}

// openStream opens a new stream on the active QUIC connection.
func (s *QUICNameServer) openStream(ctx context.Context) (*quic.Stream, error) {
	conn, err := s.getConnection(ctx)
	if err != nil {
		return nil, err
	}

	// open a new stream
	return conn.OpenStreamSync(ctx)
}

// Close implements common.Closable.
func (s *QUICNameServer) Close() error {
	var errs []error
	s.Lock()
	s.closed = true
	conn := s.connection
	s.connection = nil
	closeCancel := s.closeCancel
	s.Unlock()
	if closeCancel != nil {
		closeCancel()
	}
	if conn != nil {
		if err := conn.CloseWithError(0, ""); err != nil {
			errs = append(errs, err)
		}
	}
	if s.cacheController != nil {
		if err := s.cacheController.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Combine(errs...)
}
