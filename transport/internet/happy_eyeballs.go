package internet

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

type result struct {
	err   error
	conn  net.Conn
	index int
}

func TcpRaceDial(ctx context.Context, src net.Address, ips []net.IP, port net.Port, sockopt *SocketConfig, domain string) (net.Conn, error) {
	if len(ips) < 2 {
		return nil, errors.New("at least 2 ips is required to race dial")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	prioritizeIPv6 := sockopt.HappyEyeballs.PrioritizeIpv6
	interleave := sockopt.HappyEyeballs.Interleave
	tryDelayMs := time.Duration(sockopt.HappyEyeballs.TryDelayMs) * time.Millisecond
	maxConcurrentTry := sockopt.HappyEyeballs.MaxConcurrentTry

	ips = sortIPs(ips, prioritizeIPv6, interleave)
	newCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resultCh := make(chan *result)
	nextTryIndex := 0
	activeNum := uint32(0)
	timer := time.NewTimer(0)
	defer timer.Stop()
	var lastErr error
	errors.LogDebug(ctx, "happy eyeballs racing dial for ", domain, " with IPs ", ips)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()

		case r := <-resultCh:
			activeNum--
			if r.conn != nil {
				if ctx.Err() != nil {
					_ = r.conn.Close()
					return nil, ctx.Err()
				}
				errors.LogDebug(ctx, "happy eyeballs established connection for ", domain, " with IP ", ips[r.index])
				return r.conn, nil
			}
			lastErr = r.err
			if nextTryIndex < len(ips) && (maxConcurrentTry == 0 || activeNum < maxConcurrentTry) {
				timer.Reset(0)
				continue
			}
			if activeNum == 0 {
				errors.LogDebugInner(ctx, lastErr, "happy eyeballs no connection established for ", domain)
				return nil, lastErr
			}

		case <-timer.C:
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if nextTryIndex == len(ips) || (maxConcurrentTry > 0 && activeNum >= maxConcurrentTry) {
				continue
			}
			go tcpTryDial(newCtx, src, sockopt, ips[nextTryIndex], port, nextTryIndex, resultCh)
			activeNum++
			nextTryIndex++
			if nextTryIndex < len(ips) && (maxConcurrentTry == 0 || activeNum < maxConcurrentTry) {
				timer.Reset(tryDelayMs)
			} else {
				timer.Stop()
			}
		}
	}
}

// sortIPs sort IPs according to rfc 8305.
func sortIPs(ips []net.IP, prioritizeIPv6 bool, interleave uint32) []net.IP {
	if len(ips) == 0 {
		return ips
	}
	ip4 := make([]net.IP, 0, len(ips))
	ip6 := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		parsedIp := net.IPAddress(ip).IP()
		if len(parsedIp) == net.IPv4len {
			ip4 = append(ip4, parsedIp)
		} else {
			ip6 = append(ip6, parsedIp)
		}
	}

	if len(ip4) == 0 || len(ip6) == 0 {
		return ips
	}

	newIPs := make([]net.IP, 0, len(ips))
	consumeIP4 := 0
	consumeIP6 := 0
	consumeTurn := uint32(0)
	ip4turn := true
	if prioritizeIPv6 {
		ip4turn = false
	}
	for {
		if ip4turn {
			newIPs = append(newIPs, ip4[consumeIP4])
			consumeIP4++
			if consumeIP4 == len(ip4) {
				newIPs = append(newIPs, ip6[consumeIP6:]...)
				break
			}
			consumeTurn++
			if consumeTurn == interleave {
				ip4turn = false
				consumeTurn = uint32(0)
			}
		} else {
			newIPs = append(newIPs, ip6[consumeIP6])
			consumeIP6++
			if consumeIP6 == len(ip6) {
				newIPs = append(newIPs, ip4[consumeIP4:]...)
				break
			}
			consumeTurn++
			if consumeTurn == interleave {
				ip4turn = true
				consumeTurn = uint32(0)
			}
		}
	}

	return newIPs
}

func tcpTryDial(ctx context.Context, src net.Address, sockopt *SocketConfig, ip net.IP, port net.Port, index int, resultCh chan<- *result) {
	conn, err := effectiveSystemDialer.Dial(ctx, src, net.Destination{Address: net.IPAddress(ip), Network: net.Network_TCP, Port: port}, sockopt)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		select {
		case resultCh <- &result{err: err, index: index}:
		case <-ctx.Done():
		}
		return
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return
	}
	select {
	case resultCh <- &result{conn: conn, index: index}:
	case <-ctx.Done():
		_ = conn.Close()
	}
}
