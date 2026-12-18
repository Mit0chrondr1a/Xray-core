package internet

import (
	"context"
	go_errors "errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
)

var (
	Controllers           []func(network, address string, c syscall.RawConn) error
	ControllersLock       sync.Mutex
	controllerEntries     []controllerEntry
	nextControllerID      atomic.Uint64
	effectiveSystemDialer SystemDialer = &DefaultSystemDialer{}
)

type controllerEntry struct {
	id uint64
	fn func(network, address string, c syscall.RawConn) error
}

func SnapshotControllers() []func(network, address string, c syscall.RawConn) error {
	ControllersLock.Lock()
	ctls := slices.Clone(Controllers)
	ControllersLock.Unlock()
	return ctls
}

type SystemDialer interface {
	Dial(ctx context.Context, source net.Address, destination net.Destination, sockopt *SocketConfig) (net.Conn, error)
	DestIpAddress() net.IP
}

type DefaultSystemDialer struct {
	dns dns.Client
	obm outbound.Manager
}

func resolveSrcAddr(network net.Network, src net.Address) net.Addr {
	if src == nil || src == net.AnyIP {
		return nil
	}

	if network == net.Network_TCP {
		return &net.TCPAddr{
			IP:   src.IP(),
			Port: 0,
		}
	}

	return &net.UDPAddr{
		IP:   src.IP(),
		Port: 0,
	}
}

func outboundSocketSummary(sockopt *SocketConfig) string {
	if sockopt == nil {
		return "sockopt=nil"
	}
	return fmt.Sprintf(
		"mark=%d interface=%q tproxy=%v tcpUserTimeout=%d dialerProxy=%q",
		sockopt.Mark,
		sockopt.Interface,
		sockopt.Tproxy,
		sockopt.TcpUserTimeout,
		sockopt.DialerProxy,
	)
}

func hasMixedSignKeepAliveValues(idle, interval int32) bool {
	return (idle < 0 && interval > 0) || (idle > 0 && interval < 0)
}

func buildTCPKeepAliveConfig(sockopt *SocketConfig) (time.Duration, net.KeepAliveConfig, error) {
	// Keep idle/interval aligned with browser-like behavior while leaving probe
	// count to the OS default for cross-platform compatibility.
	keepAliveConfig := net.KeepAliveConfig{
		Enable:   true,
		Idle:     45 * time.Second,
		Interval: 45 * time.Second,
		Count:    -1,
	}
	keepAlive := time.Duration(0)
	if sockopt != nil {
		if hasMixedSignKeepAliveValues(sockopt.TcpKeepAliveIdle, sockopt.TcpKeepAliveInterval) {
			return 0, net.KeepAliveConfig{}, errors.New("invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: ", sockopt.TcpKeepAliveIdle, " ", sockopt.TcpKeepAliveInterval)
		}
		if sockopt.TcpKeepAliveIdle < 0 || sockopt.TcpKeepAliveInterval < 0 {
			keepAlive = -1
			keepAliveConfig.Enable = false
		}
		if sockopt.TcpKeepAliveIdle > 0 {
			keepAliveConfig.Idle = time.Duration(sockopt.TcpKeepAliveIdle) * time.Second
		}
		if sockopt.TcpKeepAliveInterval > 0 {
			keepAliveConfig.Interval = time.Duration(sockopt.TcpKeepAliveInterval) * time.Second
		}
	}
	return keepAlive, keepAliveConfig, nil
}

func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	errors.LogDebug(ctx, "dialing to "+dest.String())

	if dest.Network == net.Network_UDP {
		destAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
		if err != nil {
			return nil, err
		}
		srcAddr := resolveSrcAddr(net.Network_UDP, src)
		if srcAddr == nil {
			// some OS don't support mapped IPv4 dual stack
			// and need to select 0.0.0.0 or [::] manually based on the destination
			wildcard := net.AnyIP.IP()
			if destAddr.IP.To4() == nil {
				wildcard = net.AnyIPv6.IP()
			}
			srcAddr = &net.UDPAddr{
				IP:   wildcard,
				Port: 0,
			}
		}
		ctls := SnapshotControllers()
		var lc net.ListenConfig
		if sockopt != nil || len(ctls) > 0 {
			lc.Control = func(network, _ string, c syscall.RawConn) error {
				// ListenPacket supplies a local address; dialer controllers need the destination.
				for _, ctl := range ctls {
					if err := ctl(network, destAddr.String(), c); err != nil {
						return errors.New("failed to apply external controller").Base(err)
					}
				}
				if sockopt != nil {
					var sockErr, controlErr error
					controlErr = c.Control(func(fd uintptr) {
						if sockErr = applyOutboundSocketOptions(network, destAddr.String(), fd, sockopt); sockErr != nil {
							errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
						}
					})
					if _, ok := sockErr.(*BindError); ok {
						return sockErr
					}
					return controlErr
				}
				return nil
			}
		}
		packetConn, err := lc.ListenPacket(ctx, srcAddr.Network(), srcAddr.String())
		var bindErr *BindError
		if err != nil && runtime.GOOS == "windows" && go_errors.As(err, &bindErr) {
			// Keep dual-stack UDP when possible. If the interface cannot bind both
			// families, retry a socket that cannot send on the unbound family.
			network := "udp6"
			if destAddr.IP.To4() != nil {
				network = "udp4"
			}
			packetConn, err = lc.ListenPacket(ctx, network, srcAddr.String())
		}
		if err != nil {
			return nil, err
		}
		return &net.PacketConnWrapper{
			PacketConn: packetConn,
			Dest:       destAddr,
		}, nil
	}
	keepAlive, keepAliveConfig, err := buildTCPKeepAliveConfig(sockopt)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{
		Timeout:         time.Second * 16,
		LocalAddr:       resolveSrcAddr(dest.Network, src),
		KeepAlive:       keepAlive,
		KeepAliveConfig: keepAliveConfig,
	}

	ctls := SnapshotControllers()
	if sockopt != nil || len(ctls) > 0 {
		if sockopt != nil && sockopt.TcpMptcp {
			dialer.SetMultipathTCP(true)
		}
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			for _, ctl := range ctls {
				if err := ctl(network, address, c); err != nil {
					return errors.New("failed to apply external controller").Base(err)
				}
			}
			if sockopt != nil {
				var sockErr, controlErr error
				controlErr = c.Control(func(fd uintptr) {
					if sockErr = applyOutboundSocketOptions(network, address, fd, sockopt); sockErr != nil {
						errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
					}
				})
				if _, ok := sockErr.(*BindError); ok {
					return sockErr
				}
				return controlErr
			}
			return nil
		}
	}

	conn, err := dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
	if err != nil {
		errors.LogInfoInner(ctx, err, "system dial failed to ", dest, ", source ", src, ", ", outboundSocketSummary(sockopt))
		return nil, err
	}
	return conn, nil
}

func (d *DefaultSystemDialer) DestIpAddress() net.IP {
	return nil
}

type SystemDialerAdapter interface {
	Dial(network string, address string) (net.Conn, error)
}

type SimpleSystemDialer struct {
	adapter SystemDialerAdapter
}

func WithAdapter(dialer SystemDialerAdapter) SystemDialer {
	return &SimpleSystemDialer{
		adapter: dialer,
	}
}

func (v *SimpleSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	return v.adapter.Dial(dest.Network.SystemString(), dest.NetAddr())
}

func (d *SimpleSystemDialer) DestIpAddress() net.IP {
	return nil
}

// UseAlternativeSystemDialer replaces the current system dialer with a given one.
// Caller must ensure there is no race condition.
//
// xray:api:stable
func UseAlternativeSystemDialer(dialer SystemDialer) {
	if dialer == nil {
		dialer = &DefaultSystemDialer{}
	}
	effectiveSystemDialer = dialer
}

// RegisterDialerController adds a controller to the effective system dialer.
// The controller can be used to operate on file descriptors before they are put into use.
// It receives the network and resolved remote address, as in net.Dialer.Control.
// It only works when effective dialer is the default dialer.
//
// xray:api:beta
func RegisterDialerController(ctl func(network, address string, c syscall.RawConn) error) error {
	_, err := RegisterDialerControllerWithCleanup(ctl)
	return err
}

// RegisterDialerControllerWithCleanup registers a dialer controller and returns
// a function that unregisters only this controller.
func RegisterDialerControllerWithCleanup(ctl func(network, address string, c syscall.RawConn) error) (func(), error) {
	if ctl == nil {
		return nil, errors.New("nil listener controller")
	}

	id := nextControllerID.Add(1)
	ControllersLock.Lock()
	controllerEntries = append(controllerEntries, controllerEntry{id: id, fn: ctl})
	Controllers = append(Controllers, ctl)
	ControllersLock.Unlock()

	cleanup := func() {
		ControllersLock.Lock()
		defer ControllersLock.Unlock()
		idx := -1
		for i, entry := range controllerEntries {
			if entry.id == id {
				idx = i
				break
			}
		}
		if idx >= 0 {
			controllerEntries = append(controllerEntries[:idx], controllerEntries[idx+1:]...)
			Controllers = make([]func(network, address string, c syscall.RawConn) error, len(controllerEntries))
			for i, entry := range controllerEntries {
				Controllers[i] = entry.fn
			}
		}
	}

	_, ok := effectiveSystemDialer.(*DefaultSystemDialer)
	if !ok {
		cleanup()
		return nil, errors.New("RegisterListenerController not supported in custom dialer")
	}

	return cleanup, nil
}

type FakePacketConn struct {
	net.Conn
}

func (c *FakePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = c.Read(p)
	return n, &net.UDPAddr{IP: c.Conn.RemoteAddr().(*net.TCPAddr).IP, Port: c.Conn.RemoteAddr().(*net.TCPAddr).Port}, err
}

func (c *FakePacketConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	return c.Write(p)
}

func (c *FakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}
