package burst

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

type pingClient struct {
	destination string
	httpClient  *http.Client
}

func newPingClient(ctx context.Context, dispatcher routing.Dispatcher, destination string, timeout time.Duration, handler string) *pingClient {
	return &pingClient{
		destination: destination,
		httpClient:  newHTTPClient(ctx, dispatcher, handler, timeout),
	}
}

func newDirectPingClient(destination string, timeout time.Duration) *pingClient {
	return &pingClient{
		destination: destination,
		httpClient:  &http.Client{Timeout: timeout},
	}
}

type cancelOnCloseConn struct {
	net.Conn
	once   sync.Once
	cancel func()
}

func (c *cancelOnCloseConn) Close() error {
	c.once.Do(c.cancel)
	return c.Conn.Close()
}

func newHTTPClient(ctxv context.Context, dispatcher routing.Dispatcher, handler string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := net.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			dialCtx, cancelDial := context.WithCancel(ctxv)
			stop := context.AfterFunc(ctx, cancelDial)
			conn, err := tagged.Dialer(dialCtx, dispatcher, dest, handler)
			if err != nil {
				stop()
				cancelDial()
				return nil, err
			}
			return &cancelOnCloseConn{
				Conn: conn,
				cancel: func() {
					stop()
					cancelDial()
				},
			}, nil
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		// don't follow redirect
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// MeasureDelay returns the delay time of the request to dest
func (s *pingClient) MeasureDelay(ctx context.Context, httpMethod string) (time.Duration, error) {
	if s.httpClient == nil {
		return rttFailed, errors.New("pingClient not initialized")
	}

	req, err := http.NewRequestWithContext(ctx, httpMethod, s.destination, nil)
	if err != nil {
		return rttFailed, err
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")

	start := time.Now()
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return rttFailed, err
	}
	defer resp.Body.Close()
	if httpMethod == http.MethodGet {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return rttFailed, err
		}
	}

	return time.Since(start), nil
}
