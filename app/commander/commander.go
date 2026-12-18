package commander

import (
	"context"
	goerrors "errors"
	"net"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal/done"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
)

// Commander is a Xray feature that provides gRPC methods to external clients.
type Commander struct {
	sync.Mutex
	server    *grpc.Server
	listeners []net.Listener
	services  []Service
	ohm       outbound.Manager
	tag       string
	listen    string
}

// NewCommander creates a new Commander based on the given config.
func NewCommander(ctx context.Context, config *Config) (*Commander, error) {
	c := &Commander{
		tag:    config.Tag,
		listen: config.Listen,
	}

	common.Must(core.RequireFeatures(ctx, func(om outbound.Manager) {
		c.ohm = om
	}))

	for _, rawConfig := range config.Service {
		config, err := rawConfig.GetInstance()
		if err != nil {
			return nil, err
		}
		rawService, err := common.CreateObject(ctx, config)
		if err != nil {
			return nil, err
		}
		service, ok := rawService.(Service)
		if !ok {
			return nil, errors.New("not a Service.")
		}
		c.services = append(c.services, service)
	}

	return c, nil
}

// Type implements common.HasType.
func (c *Commander) Type() interface{} {
	return (*Commander)(nil)
}

// Start implements common.Runnable.
func (c *Commander) Start() error {
	c.Lock()
	srv := grpc.NewServer()
	c.server = srv
	for _, service := range c.services {
		service.Register(srv)
	}
	c.Unlock()

	listen := func(listener net.Listener, s *grpc.Server) {
		if err := s.Serve(listener); err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to start grpc server")
		}
	}

	if len(c.listen) > 0 {
		var addr net.Addr

		if strings.HasPrefix(c.listen, "/") || strings.HasPrefix(c.listen, "@") {
			addr = &net.UnixAddr{Name: c.listen, Net: "unix"}
		} else {
			tcpAddr, err := net.ResolveTCPAddr("tcp", c.listen)
			if err != nil {
				errors.LogErrorInner(context.Background(), err, "API server failed to parse listen address ", c.listen)
				return err
			}
			addr = tcpAddr
		}
		l, err := internet.ListenSystem(context.Background(), addr, nil)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "API server failed to listen on ", c.listen)
			return err
		}
		c.Lock()
		c.listeners = append(c.listeners, l)
		c.Unlock()
		errors.LogInfo(context.Background(), "API server listening on ", l.Addr())
		go listen(l, srv)
		return nil
	}

	listener := &OutboundListener{
		buffer: make(chan net.Conn, 4),
		done:   done.New(),
	}
	c.Lock()
	c.listeners = append(c.listeners, listener)
	c.Unlock()

	go listen(listener, srv)

	if err := c.ohm.RemoveHandler(context.Background(), c.tag); err != nil {
		errors.LogInfoInner(context.Background(), err, "failed to remove existing handler")
	}

	if err := c.ohm.AddHandler(context.Background(), &Outbound{
		tag:      c.tag,
		listener: listener,
	}); err != nil {
		c.Lock()
		for i, item := range c.listeners {
			if item == listener {
				c.listeners = append(c.listeners[:i], c.listeners[i+1:]...)
				break
			}
		}
		c.Unlock()
		_ = listener.Close()
		return err
	}
	return nil
}

// Close implements common.Closable.
func (c *Commander) Close() error {
	c.Lock()
	srv := c.server
	c.server = nil
	listeners := c.listeners
	c.listeners = nil
	c.Unlock()

	var errs []error
	if srv != nil {
		srv.Stop()
	}
	for _, l := range listeners {
		if err := l.Close(); err != nil && !goerrors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}

	return errors.Combine(errs...)
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		return NewCommander(ctx, cfg.(*Config))
	}))
}
