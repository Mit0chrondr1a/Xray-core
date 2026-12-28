package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"hash/crc64"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/xudp"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is an outbound connection handler for VMess protocol.
type Handler struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	multiplex     *multiplex.Client
	stopMultiplex context.CancelFunc
}

// New creates a new VMess outbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	if config.Receiver == nil {
		return nil, errors.New(`no vnext found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Receiver)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	muxConfig, err := multiplex.NormalizeConfig(config.Multiplex)
	if err != nil {
		return nil, err
	}
	v := core.MustFromContext(ctx)
	handler := &Handler{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}
	if muxConfig != nil {
		dialer, ok := session.FullHandlerFromContext(ctx).(internet.Dialer)
		if !ok {
			return nil, errors.New("VMess multiplex requires an outbound dialer")
		}
		poolCtx, stop := context.WithCancel(context.Background())
		handler.stopMultiplex = stop
		handler.multiplex = multiplex.NewClient(poolCtx, muxConfig, "", func(ctx context.Context) (context.Context, *transport.Link, error) {
			return handler.openMuxLink(ctx, dialer)
		})
	}

	return handler, nil
}

func (h *Handler) Close() error {
	if h.stopMultiplex != nil {
		h.stopMultiplex()
	}
	return nil
}

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	if handled, err := h.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	return h.processDirect(ctx, link, dialer)
}

type vmessDialedSession struct {
	conn          stat.Connection
	request       *protocol.RequestHeader
	account       *vmess.MemoryAccount
	writer        *buf.BufferedWriter
	bodyWriter    buf.Writer
	openResponse  func() (buf.Reader, error)
	sessionPolicy policy.Session
}

func (h *Handler) dialSession(ctx context.Context, dialer internet.Dialer, target net.Destination, command protocol.RequestCommand) (*vmessDialedSession, error) {
	rec := h.server
	var conn stat.Connection

	err := retry.ExponentialBackoff(5, 200).On(func() error {
		rawConn, err := dialer.Dial(ctx, rec.Destination)
		if err != nil {
			return err
		}
		conn = rawConn

		return nil
	})
	if err != nil {
		return nil, errors.New("failed to find an available destination").Base(err)
	}

	errors.LogInfo(ctx, "tunneling request to ", target, " via ", rec.Destination.NetAddr())

	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    rec.User,
		Command: command,
		Address: target.Address,
		Port:    target.Port,
		Option:  protocol.RequestOptionChunkStream,
	}

	account := request.User.Account.(*vmess.MemoryAccount)
	request.Security = account.Security

	if request.Security == protocol.SecurityType_AES128_GCM || request.Security == protocol.SecurityType_CHACHA20_POLY1305 {
		request.Option.Set(protocol.RequestOptionChunkMasking)
	}
	if shouldEnablePadding(request.Security) && request.Option.Has(protocol.RequestOptionChunkMasking) {
		request.Option.Set(protocol.RequestOptionGlobalPadding)
	}

	if account.AuthenticatedLengthExperiment {
		request.Option.Set(protocol.RequestOptionAuthenticatedLength)
	}

	hashkdf := hmac.New(sha256.New, []byte("VMessBF"))
	hashkdf.Write(account.ID.Bytes())

	behaviorSeed := crc64.Checksum(hashkdf.Sum(nil), crc64.MakeTable(crc64.ISO))

	clientSession := encoding.NewClientSession(ctx, int64(behaviorSeed))
	sessionPolicy := h.policyManager.ForLevel(request.User.Level)

	writer := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := clientSession.EncodeRequestHeader(request, writer); err != nil {
		_ = conn.Close()
		return nil, errors.New("failed to encode request").Base(err)
	}

	bodyWriter, err := clientSession.EncodeRequestBody(request, writer)
	if err != nil {
		_ = conn.Close()
		return nil, errors.New("failed to start encoding").Base(err)
	}
	openResponse := func() (buf.Reader, error) {
		reader := &buf.BufferedReader{Reader: buf.NewReader(conn)}
		if _, err := clientSession.DecodeResponseHeader(reader); err != nil {
			return nil, errors.New("failed to read header").Base(err)
		}
		return clientSession.DecodeResponseBody(request, reader)
	}

	return &vmessDialedSession{
		conn:          conn,
		request:       request,
		account:       account,
		writer:        writer,
		bodyWriter:    bodyWriter,
		openResponse:  openResponse,
		sessionPolicy: sessionPolicy,
	}, nil
}

func (h *Handler) openMuxLink(ctx context.Context, dialer internet.Dialer) (context.Context, *transport.Link, error) {
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: h.server.Destination}})
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return nil, nil, errors.New("target not specified")
	}
	ob.Name = "vmess"
	ob.CanSpliceCopy = 3

	ds, err := h.dialSession(ctx, dialer, ob.Target, protocol.RequestCommandMux)
	if err != nil {
		return nil, nil, err
	}

	if session.TimeoutOnlyFromContext(ctx) {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, ds.sessionPolicy.Timeouts.ConnectionIdle)
	stopInterrupt := context.AfterFunc(ctx, func() { common.Interrupt(stat.TryUnwrapStatsConn(ds.conn)) })
	transferred := false
	defer func() {
		if !transferred {
			stopInterrupt()
			timer.SetTimeout(0)
			cancel()
			_ = ds.conn.Close()
		}
	}()

	if err := ds.writer.SetBuffered(false); err != nil {
		return nil, nil, err
	}
	physical, err := multiplex.OpenLink(ctx, cancel, ds.bodyWriter, timer, ds.openResponse)
	if err != nil {
		return nil, nil, err
	}
	transferred = true
	return ctx, physical, nil
}

func (h *Handler) processDirect(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "vmess"
	ob.CanSpliceCopy = 3

	target := ob.Target
	singleXUDP := target.Network == net.Network_UDP && target.Port != 53 && target.Port != 443
	command := protocol.RequestCommandTCP
	switch {
	case singleXUDP:
		command = protocol.RequestCommandMux
	case target.Network == net.Network_UDP:
		command = protocol.RequestCommandUDP
	}

	ds, err := h.dialSession(ctx, dialer, target, command)
	if err != nil {
		return err
	}
	defer ds.conn.Close()

	if session.TimeoutOnlyFromContext(ctx) {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, ds.sessionPolicy.Timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)

	requestDone := func() error {
		defer timer.SetTimeout(ds.sessionPolicy.Timeouts.DownlinkOnly)

		stream := ds.bodyWriter
		if singleXUDP {
			stream = xudp.NewPacketWriter(ds.bodyWriter, target, xudp.GetGlobalID(ctx))
		}
		if err := buf.CopyOnceTimeout(link.Reader, stream, time.Millisecond*100); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
			return errors.New("failed to write first payload").Base(err)
		}

		if err := ds.writer.SetBuffered(false); err != nil {
			return err
		}

		err := buf.Copy(link.Reader, stream, buf.UpdateActivity(timer))
		if err != nil || ds.account.NoTerminationSignal {
			return err
		}
		return ds.bodyWriter.WriteMultiBuffer(buf.MultiBuffer{})
	}

	responseDone := func() error {
		defer timer.SetTimeout(ds.sessionPolicy.Timeouts.UplinkOnly)

		bodyReader, err := ds.openResponse()
		if err != nil {
			return err
		}
		if singleXUDP {
			bodyReader = xudp.NewPacketReader(&buf.BufferedReader{Reader: bodyReader})
		}

		return buf.Copy(bodyReader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseDone, task.Close(link.Writer))
	if err := task.Run(ctx, requestDone, responseDonePost); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

var enablePadding atomic.Bool

func shouldEnablePadding(s protocol.SecurityType) bool {
	return enablePadding.Load() || s == protocol.SecurityType_AES128_GCM || s == protocol.SecurityType_CHACHA20_POLY1305 || s == protocol.SecurityType_AUTO
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	paddingValue := platform.NewEnvFlag(platform.UseVmessPadding).GetValue(func() string { return defaultFlagValue })
	enablePadding.Store(paddingValue != defaultFlagValue)
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))

	platform.RegisterEnvReload(reloadEnvSettings)
}
