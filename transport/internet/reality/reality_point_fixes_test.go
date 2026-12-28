package reality

import (
	"context"
	gonet "net"
	"testing"
)

func TestSpiderDialTLSContextSingleUseAndHostCheck(t *testing.T) {
	c1, c2 := gonet.Pipe()
	defer c1.Close()
	defer c2.Close()

	dial := newSpiderDialTLSContext(c1, "example.com", false, "127.0.0.1:0")

	if _, err := dial(context.Background(), "tcp", "evil.example:443", nil); err == nil {
		t.Fatal("expected cross-host dial to be rejected")
	}

	got, err := dial(context.Background(), "tcp", "example.com:443", nil)
	if err != nil {
		t.Fatalf("first matching dial failed: %v", err)
	}
	if got != c1 {
		t.Fatal("expected claimed connection to match uConn")
	}

	if _, err := dial(context.Background(), "tcp", "example.com:443", nil); err == nil {
		t.Fatal("expected second dial on same host to be rejected")
	}
}
