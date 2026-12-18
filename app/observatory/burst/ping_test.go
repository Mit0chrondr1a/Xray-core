package burst

import (
	"context"
	stdnet "net"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

func TestBurstHTTPClientDialContextLivesUntilConnClose(t *testing.T) {
	dialCtxCh := make(chan context.Context, 1)
	prevDialer := tagged.Dialer
	tagged.Dialer = func(ctx context.Context, _ routing.Dispatcher, _ net.Destination, _ string) (net.Conn, error) {
		dialCtxCh <- ctx
		c1, c2 := stdnet.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	t.Cleanup(func() { tagged.Dialer = prevDialer })

	client := newHTTPClient(context.Background(), nil, "tag", time.Second)
	tr := client.Transport.(*http.Transport)

	conn, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatalf("DialContext error = %v", err)
	}
	dialCtx := <-dialCtxCh
	if dialCtx.Err() != nil {
		t.Fatalf("dialCtx canceled prematurely on DialContext return: %v", dialCtx.Err())
	}
	_ = conn.Close()
	if dialCtx.Err() == nil {
		t.Fatal("expected dialCtx to be canceled when returned conn is closed")
	}
}
