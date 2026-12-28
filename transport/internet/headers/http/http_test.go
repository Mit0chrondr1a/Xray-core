package http_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	stdnet "net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/transport/internet/headers/http"
)

func TestReaderWriter(t *testing.T) {
	cache := buf.New()
	b := buf.New()
	common.Must2(b.WriteString("abcd" + ENDING))
	writer := NewHeaderWriter(b)
	err := writer.Write(cache)
	common.Must(err)
	if v := cache.Len(); v != 8 {
		t.Error("cache len: ", v)
	}
	_, err = cache.Write([]byte{'e', 'f', 'g'})
	common.Must(err)

	reader := &HeaderReader{}
	_, err = reader.Read(cache)
	if err != nil && !strings.HasPrefix(err.Error(), "malformed HTTP request") {
		t.Error("unknown error ", err)
	}
}

func TestRequestHeader(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Uri: []string{"/"},
			Header: []*Header{
				{
					Name:  "Test",
					Value: []string{"Value"},
				},
			},
		},
	})
	common.Must(err)

	cache := buf.New()
	err = auth.GetClientWriter().Write(cache)
	common.Must(err)

	if cache.String() != "GET / HTTP/1.1\r\nTest: Value\r\n\r\n" {
		t.Error("cache: ", cache.String())
	}
}

func TestRequestHeaderSkipsStrictMarker(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Uri: []string{"/"},
			Header: []*Header{
				{Name: StrictMatchMarkerHeaderName, Value: []string{StrictMatchMarkerHeaderValue}},
			},
		},
	})
	common.Must(err)

	cache := buf.New()
	err = auth.GetClientWriter().Write(cache)
	common.Must(err)

	if strings.Contains(cache.String(), StrictMatchMarkerHeaderName) {
		t.Fatalf("strict marker must not be sent to remote peer: %q", cache.String())
	}
}

func TestLongRequestHeader(t *testing.T) {
	payload := make([]byte, buf.Size+2)
	common.Must2(rand.Read(payload[:buf.Size-2]))
	copy(payload[buf.Size-2:], ENDING)
	payload = append(payload, []byte("abcd")...)

	reader := HeaderReader{}
	_, err := reader.Read(bytes.NewReader(payload))

	if err != nil && !(strings.HasPrefix(err.Error(), "invalid") || strings.HasPrefix(err.Error(), "malformed")) {
		t.Error("unknown error ", err)
	}
}

func TestConnection(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Method: &Method{Value: "Post"},
			Uri:    []string{"/testpath"},
			Header: []*Header{
				{
					Name:  "Host",
					Value: []string{"www.example.com", "www.google.com"},
				},
				{
					Name:  "User-Agent",
					Value: []string{"Test-Agent"},
				},
			},
		},
		Response: &ResponseConfig{
			Version: &Version{
				Value: "1.1",
			},
			Status: &Status{
				Code:   "404",
				Reason: "Not Found",
			},
		},
	})
	common.Must(err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)

	go func() {
		conn, err := listener.Accept()
		common.Must(err)
		authConn := auth.Server(conn)
		b := make([]byte, 256)
		for {
			n, err := authConn.Read(b)
			if err != nil {
				break
			}
			_, err = authConn.Write(b[:n])
			common.Must(err)
		}
	}()

	conn, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	common.Must(err)

	authConn := auth.Client(conn)
	defer authConn.Close()

	authConn.Write([]byte("Test payload"))
	authConn.Write([]byte("Test payload 2"))

	expectedResponse := "Test payloadTest payload 2"
	actualResponse := make([]byte, 256)
	deadline := time.Now().Add(time.Second * 5)
	totalBytes := 0
	for {
		n, err := authConn.Read(actualResponse[totalBytes:])
		common.Must(err)
		totalBytes += n
		if totalBytes >= len(expectedResponse) || time.Now().After(deadline) {
			break
		}
	}

	if string(actualResponse[:totalBytes]) != expectedResponse {
		t.Error("response: ", string(actualResponse[:totalBytes]))
	}
}

func TestConnectionInvPath(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Method: &Method{Value: "Post"},
			Uri:    []string{"/testpath"},
			Header: []*Header{
				{
					Name:  "Host",
					Value: []string{"www.example.com", "www.google.com"},
				},
				{
					Name:  "User-Agent",
					Value: []string{"Test-Agent"},
				},
			},
		},
		Response: &ResponseConfig{
			Version: &Version{
				Value: "1.1",
			},
			Status: &Status{
				Code:   "404",
				Reason: "Not Found",
			},
		},
	})
	common.Must(err)

	authR, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Method: &Method{Value: "Post"},
			Uri:    []string{"/testpathErr"},
			Header: []*Header{
				{
					Name:  "Host",
					Value: []string{"www.example.com", "www.google.com"},
				},
				{
					Name:  "User-Agent",
					Value: []string{"Test-Agent"},
				},
			},
		},
		Response: &ResponseConfig{
			Version: &Version{
				Value: "1.1",
			},
			Status: &Status{
				Code:   "404",
				Reason: "Not Found",
			},
		},
	})
	common.Must(err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)

	go func() {
		conn, err := listener.Accept()
		common.Must(err)
		authConn := auth.Server(conn)
		b := make([]byte, 256)
		for {
			n, err := authConn.Read(b)
			if err != nil {
				authConn.Close()
				break
			}
			_, err = authConn.Write(b[:n])
			common.Must(err)
		}
	}()

	conn, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	common.Must(err)

	authConn := authR.Client(conn)
	defer authConn.Close()

	authConn.Write([]byte("Test payload"))
	authConn.Write([]byte("Test payload 2"))

	expectedResponse := "Test payloadTest payload 2"
	actualResponse := make([]byte, 256)
	deadline := time.Now().Add(time.Second * 5)
	totalBytes := 0
	for {
		n, err := authConn.Read(actualResponse[totalBytes:])
		if err == nil {
			t.Error("Error Expected", err)
		} else {
			return
		}
		totalBytes += n
		if totalBytes >= len(expectedResponse) || time.Now().After(deadline) {
			break
		}
	}
}

func TestConnectionInvReq(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Method: &Method{Value: "Post"},
			Uri:    []string{"/testpath"},
			Header: []*Header{
				{
					Name:  "Host",
					Value: []string{"www.example.com", "www.google.com"},
				},
				{
					Name:  "User-Agent",
					Value: []string{"Test-Agent"},
				},
			},
		},
		Response: &ResponseConfig{
			Version: &Version{
				Value: "1.1",
			},
			Status: &Status{
				Code:   "404",
				Reason: "Not Found",
			},
		},
	})
	common.Must(err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)

	go func() {
		conn, err := listener.Accept()
		common.Must(err)
		authConn := auth.Server(conn)
		b := make([]byte, 256)
		for {
			n, err := authConn.Read(b)
			if err != nil {
				authConn.Close()
				break
			}
			_, err = authConn.Write(b[:n])
			common.Must(err)
		}
	}()

	conn, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	common.Must(err)

	conn.Write([]byte("ABCDEFGHIJKMLN\r\n\r\n"))
	l, _, err := bufio.NewReader(conn).ReadLine()
	common.Must(err)
	if !strings.HasPrefix(string(l), "HTTP/1.1 400 Bad Request") {
		t.Error("Resp to non http conn", string(l))
	}
}

func TestHeaderReaderStrictMatchDisabled(t *testing.T) {
	reader := new(HeaderReader).ExpectThisRequest(&RequestConfig{
		Method: &Method{Value: "POST"},
		Uri:    []string{"/strict"},
		Header: []*Header{{Name: "Host", Value: []string{"expected.example"}}},
	})

	buffer, err := reader.Read(bytes.NewBufferString("GET /strict HTTP/1.1\r\nHost: other.example\r\n\r\npayload"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := buffer.String(); got != "payload" {
		t.Fatalf("unexpected payload: %q", got)
	}
	buffer.Release()
}

func TestHeaderReaderStrictMatchEnabled(t *testing.T) {
	config := &RequestConfig{
		Method: &Method{Value: "POST"},
		Uri:    []string{"/strict"},
		Header: []*Header{
			{Name: "Host", Value: []string{"expected.example"}},
			{Name: "User-Agent", Value: []string{"Strict-UA"}},
			{Name: StrictMatchMarkerHeaderName, Value: []string{StrictMatchMarkerHeaderValue}},
		},
	}

	reader := new(HeaderReader).ExpectThisRequest(config)
	buffer, err := reader.Read(bytes.NewBufferString("POST /strict HTTP/1.1\r\nHost: expected.example\r\nUser-Agent: Strict-UA\r\n\r\npayload"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := buffer.String(); got != "payload" {
		t.Fatalf("unexpected payload: %q", got)
	}
	buffer.Release()

	reader = new(HeaderReader).ExpectThisRequest(config)
	_, err = reader.Read(bytes.NewBufferString("POST /strict HTTP/1.1\r\nHost: wrong.example\r\nUser-Agent: Strict-UA\r\n\r\npayload"))
	if err != ErrHeaderMisMatch {
		t.Fatalf("expected %v, got %v", ErrHeaderMisMatch, err)
	}
}

func TestHeaderReaderErrorPathsDoNotLeakOrPanic(t *testing.T) {
	config := &RequestConfig{
		Method: &Method{Value: "POST"},
		Uri:    []string{"/strict"},
		Header: []*Header{
			{Name: "Host", Value: []string{"expected.example"}},
			{Name: StrictMatchMarkerHeaderName, Value: []string{StrictMatchMarkerHeaderValue}},
		},
	}

	cases := []struct {
		name  string
		input string
		want  error
	}{
		{
			name:  "uri_mismatch_with_trailing_payload",
			input: "POST /other HTTP/1.1\r\nHost: expected.example\r\n\r\npayload",
			want:  ErrHeaderMisMatch,
		},
		{
			name:  "strict_method_mismatch_with_trailing_payload",
			input: "GET /strict HTTP/1.1\r\nHost: expected.example\r\n\r\npayload",
			want:  ErrHeaderMisMatch,
		},
		{
			name:  "strict_header_mismatch_with_trailing_payload",
			input: "POST /strict HTTP/1.1\r\nHost: wrong.example\r\n\r\npayload",
			want:  ErrHeaderMisMatch,
		},
		{
			name:  "malformed_request_with_trailing_payload",
			input: "NOT-HTTP\r\n\r\npayload",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := new(HeaderReader).ExpectThisRequest(config)
			gotBuf, err := reader.Read(bytes.NewBufferString(tc.input))
			if err == nil {
				t.Fatal("Read() error = nil, want non-nil error")
			}
			if tc.want != nil && err != tc.want {
				t.Fatalf("Read() error = %v, want %v", err, tc.want)
			}
			if gotBuf != nil {
				t.Fatalf("Read() buffer = %v, want nil on error", gotBuf)
			}
		})
	}
}

func TestAuthenticator_CloseReleasesUnusedWriters(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Uri: []string{"/ok"},
		},
		Response: &ResponseConfig{
			Status: &Status{Code: "200", Reason: "OK"},
		},
	})
	common.Must(err)

	srvConn, cliConn := stdnet.Pipe()
	defer cliConn.Close()

	wrapped := auth.Server(srvConn)
	readDone := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(cliConn)
		readDone <- string(raw)
	}()

	common.Must(wrapped.Close())
	select {
	case got := <-readDone:
		if !strings.Contains(got, "400 Bad Request") {
			t.Fatalf("expected lazy 400 response on early server close, got %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out reading error response")
	}
}

func TestConnConcurrentReadWriteCloseRace(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Uri: []string{"/race"},
		},
		Response: &ResponseConfig{
			Status: &Status{Code: "200", Reason: "OK"},
		},
	})
	common.Must(err)

	for range 20 {
		srvConn, cliConn := stdnet.Pipe()
		wrapped := auth.Server(srvConn)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			var b [64]byte
			_, _ = wrapped.Read(b[:])
		}()
		go func() {
			defer wg.Done()
			_, _ = wrapped.Write([]byte("hello"))
		}()
		go func() {
			defer wg.Done()
			_ = wrapped.Close()
		}()
		_ = cliConn.Close()
		wg.Wait()
	}
}

func TestConnCleanCloseAfterValidReadSendsNoErrorResponse(t *testing.T) {
	auth, err := NewAuthenticator(context.Background(), &Config{
		Request: &RequestConfig{
			Method: &Method{Value: "GET"},
			Uri:    []string{"/ok"},
		},
		Response: &ResponseConfig{
			Status: &Status{Code: "200", Reason: "OK"},
		},
	})
	common.Must(err)

	srvConn, cliConn := stdnet.Pipe()
	defer cliConn.Close()

	wrapped := auth.Server(srvConn)
	req := "GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\npayload"
	go func() {
		_, _ = cliConn.Write([]byte(req))
	}()

	var buf [64]byte
	n, err := wrapped.Read(buf[:])
	if err != nil {
		t.Fatalf("Read() unexpected error: %v", err)
	}
	if string(buf[:n]) != "payload" {
		t.Fatalf("Read() = %q, want %q", string(buf[:n]), "payload")
	}

	readDone := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(cliConn)
		readDone <- string(raw)
	}()

	common.Must(wrapped.Close())
	select {
	case got := <-readDone:
		if got != "" {
			t.Fatalf("expected empty response on clean post-handshake close, got %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for close")
	}
}

