package dokodemo

import (
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		d := new(DokodemoDoor)
		err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
			return d.Init(config.(*Config), pm, session.SockoptFromContext(ctx))
		})
		return d, err
	}))
}

type DokodemoDoor struct {
	policyManager  policy.Manager
	config         *Config
	rewriteAddress net.Address
	rewritePort    net.Port
	portMap        map[string]string
	sockopt        *session.Sockopt
}

// Init initializes the DokodemoDoor instance with necessary parameters.
func (d *DokodemoDoor) Init(config *Config, pm policy.Manager, sockopt *session.Sockopt) error {
	if len(config.AllowedNetworks) == 0 {
		return errors.New("no network specified")
	}
	d.config = config
	d.rewriteAddress = config.GetPredefinedAddress()
	d.rewritePort = net.Port(config.RewritePort)
	d.portMap = config.PortMap
	d.policyManager = pm
	d.sockopt = sockopt

	return nil
}

// Network implements proxy.Inbound.
func (d *DokodemoDoor) Network() []net.Network {
	if slices.Contains(d.config.AllowedNetworks, net.Network_TCP) {
		return append(d.config.AllowedNetworks, net.Network_UNIX)
	}
	return d.config.AllowedNetworks
}

func (d *DokodemoDoor) policy() policy.Session {
	config := d.config
	p := d.policyManager.ForLevel(config.UserLevel)
	return p
}

// Process implements proxy.Inbound.
func (d *DokodemoDoor) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	proxy.DisableRealityRecordCap(conn)
	errors.LogDebug(ctx, "processing connection from: ", conn.RemoteAddr())
	// forward to TCP if from UNIX
	if network == net.Network_UNIX {
		network = net.Network_TCP
	}
	dest := net.Destination{
		Network: network,
		Address: d.rewriteAddress,
		Port:    d.rewritePort,
	}

	if !d.config.FollowRedirect {
		host, port, err := net.SplitHostPort(conn.LocalAddr().String())
		if dest.Address == nil {
			if err != nil {
				dest.Address = net.DomainAddress("localhost")
			} else {
				if strings.Contains(host, ".") {
					dest.Address = net.LocalHostIP
				} else {
					dest.Address = net.LocalHostIPv6
				}
			}
		}
		if dest.Port == 0 && port != "" {
			dest.Port = net.Port(common.Must2(strconv.Atoi(port)))
		}
		if d.portMap != nil && d.portMap[port] != "" {
			h, p, _ := net.SplitHostPort(d.portMap[port])
			if len(h) > 0 {
				dest.Address = net.ParseAddress(h)
			}
			if len(p) > 0 {
				dest.Port = net.Port(common.Must2(strconv.Atoi(p)))
			}
		}
	}

	destinationOverridden := false
	if d.config.FollowRedirect {
		outbounds := session.OutboundsFromContext(ctx)
		if len(outbounds) > 0 {
			ob := outbounds[len(outbounds)-1]
			if ob.Target.IsValid() {
				dest = ob.Target
				destinationOverridden = true
			}
		}
		iConn := stat.TryUnwrapStatsConn(conn)
		if tlsConn, ok := iConn.(tls.Interface); ok && !destinationOverridden {
			if serverName := tlsConn.HandshakeContextServerName(ctx); serverName != "" {
				dest.Address = net.DomainAddress(serverName)
				destinationOverridden = true
				ctx = session.ContextWithMitmServerName(ctx, serverName)
			}
			if tlsConn.NegotiatedProtocol() != "h2" {
				ctx = session.ContextWithMitmAlpn11(ctx, true)
			}
		}
	}
	if !dest.IsValid() || dest.Address == nil {
		return errors.New("unable to get destination")
	}

	inbound := session.InboundFromContext(ctx)
	inbound.Name = "dokodemo-door"
	inbound.CanSpliceCopy = 1
	inbound.User = &protocol.MemoryUser{
		Level: d.config.UserLevel,
	}

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
	})
	errors.LogInfo(ctx, "received request for ", conn.RemoteAddr())

	var reader buf.Reader
	if dest.Network == net.Network_TCP {
		reader = buf.NewReader(conn)
	} else {
		reader = buf.NewPacketReader(conn)
	}

	var writer buf.Writer
	if network == net.Network_TCP {
		writer = buf.NewWriter(conn)
	} else {
		// if we are in TPROXY mode, use linux's udp forging functionality
		if !destinationOverridden {
			writer = &buf.SequentialWriter{Writer: conn}
		} else {
			back := conn.RemoteAddr().(*net.UDPAddr)
			if !dest.Address.Family().IsIP() {
				if len(back.IP) == 4 {
					dest.Address = net.AnyIP
				} else {
					dest.Address = net.AnyIPv6
				}
			}
			addr := &net.UDPAddr{
				IP:   dest.Address.IP(),
				Port: int(dest.Port),
			}
			var mark int
			if d.sockopt != nil {
				mark = int(d.sockopt.Mark)
			}
			pConn, err := FakeUDP(addr, mark)
			if err != nil {
				return err
			}
			writer = NewPacketWriter(pConn, &dest, mark, back)
			defer writer.(*PacketWriter).Close() // close fake UDP conns
		}
	}

	if err := dispatcher.DispatchLink(
		ctx, dest, &transport.Link{
			Reader: reader,
			Writer: writer,
		},
	); err != nil {
		return errors.New("failed to dispatch request").Base(err)
	}
	return nil // Unlike Dispatch(), DispatchLink() will not return until the outbound finishes Process()
}

const maxDokodemoUDPConns = 256

func NewPacketWriter(conn net.PacketConn, d *net.Destination, mark int, back *net.UDPAddr) buf.Writer {
	writer := &PacketWriter{
		conn:     conn,
		conns:    make(map[net.Destination]net.PacketConn),
		order:    []net.Destination{*d},
		openConn: FakeUDP,
		mark:     mark,
		back:     back,
	}
	writer.conns[*d] = conn
	return writer
}

type PacketWriter struct {
	conn     net.PacketConn
	mu       sync.Mutex
	closed   bool
	conns    map[net.Destination]net.PacketConn
	order    []net.Destination
	openConn func(addr *net.UDPAddr, mark int) (net.PacketConn, error)
	mark     int
	back     *net.UDPAddr
}

func (w *PacketWriter) getOrCreateConn(dest net.Destination) (net.PacketConn, error) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	if conn := w.conns[dest]; conn != nil {
		w.mu.Unlock()
		return conn, nil
	}
	open := w.openConn
	if open == nil {
		open = FakeUDP
	}
	mark := w.mark
	w.mu.Unlock()

	newConn, err := open(&net.UDPAddr{
		IP:   dest.Address.IP(),
		Port: int(dest.Port),
	}, mark)
	if err != nil {
		return nil, err
	}

	var evicted net.PacketConn
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		_ = newConn.Close()
		return nil, io.ErrClosedPipe
	}
	if existing := w.conns[dest]; existing != nil {
		w.mu.Unlock()
		_ = newConn.Close()
		return existing, nil
	}
	for len(w.conns) >= maxDokodemoUDPConns {
		evictedKey := false
		for i, oldest := range w.order {
			c, ok := w.conns[oldest]
			if !ok {
				continue
			}
			if c == w.conn {
				continue
			}
			delete(w.conns, oldest)
			w.order = append(w.order[:i], w.order[i+1:]...)
			if c != nil {
				evicted = c
			}
			evictedKey = true
			break
		}
		if !evictedKey {
			break
		}
	}
	w.conns[dest] = newConn
	w.order = append(w.order, dest)
	w.mu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}
	return newConn, nil
}

func (w *PacketWriter) dropConn(dest net.Destination, target net.PacketConn) {
	if target == nil || target == w.conn {
		return
	}
	w.mu.Lock()
	if w.conns[dest] == target {
		delete(w.conns, dest)
		for i, k := range w.order {
			if k == dest {
				w.order = append(w.order[:i], w.order[i+1:]...)
				break
			}
		}
	}
	w.mu.Unlock()
	if target != nil {
		_ = target.Close()
	}
}

func (w *PacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for {
		mb2, b := buf.SplitFirst(mb)
		mb = mb2
		if b == nil {
			break
		}
		var err error
		if b.UDP != nil && b.UDP.Address.Family().IsIP() {
			conn, err := w.getOrCreateConn(*b.UDP)
			if err != nil {
				errors.LogInfo(context.Background(), err.Error())
				b.Release()
				if err == io.ErrClosedPipe {
					buf.ReleaseMulti(mb)
					return err
				}
				continue
			}
			_, err = conn.WriteTo(b.Bytes(), w.back)
			if err != nil {
				errors.LogInfo(context.Background(), err.Error())
				w.dropConn(*b.UDP, conn)
			}
			b.Release()
		} else {
			_, err = w.conn.WriteTo(b.Bytes(), w.back)
			b.Release()
			if err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
		}
	}
	return nil
}

func (w *PacketWriter) Close() error {
	w.mu.Lock()
	w.closed = true
	conns := make([]net.PacketConn, 0, len(w.conns)+1)
	seenPrimary := false
	for _, conn := range w.conns {
		if conn != nil {
			if conn == w.conn {
				seenPrimary = true
			}
			conns = append(conns, conn)
		}
	}
	if w.conn != nil && !seenPrimary {
		conns = append(conns, w.conn)
	}
	clear(w.conns)
	w.order = nil
	w.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	return nil
}
