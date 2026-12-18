package http

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type version byte

const (
	HTTP1 version = iota
	HTTP2
)

type SniffHeader struct {
	version version
	host    string
}

func (h *SniffHeader) Protocol() string {
	switch h.version {
	case HTTP1:
		return "http1"
	case HTTP2:
		return "http2"
	default:
		return "unknown"
	}
}

func (h *SniffHeader) Domain() string {
	return h.host
}

var (
	methods = [...]string{"get", "post", "head", "put", "delete", "options", "connect"}

	errNotHTTPMethod = errors.New("not an HTTP method")
)

func beginWithHTTPMethod(b []byte) error {
	for _, m := range &methods {
		if len(b) > len(m) {
			if b[len(m)] == ' ' && strings.EqualFold(string(b[:len(m)]), m) {
				return nil
			}
			continue
		}
		if strings.EqualFold(string(b), m[:len(b)]) {
			return common.ErrNoClue
		}
	}

	return errNotHTTPMethod
}

func SniffHTTP(b []byte, c context.Context) (*SniffHeader, error) {
	content := session.ContentFromContext(c)
	ShouldSniffAttr := true
	// If content.Attributes have information, that means it comes from HTTP inbound PlainHTTP mode.
	// It will set attributes, so skip it.
	if content == nil || len(content.Attributes) != 0 {
		ShouldSniffAttr = false
	}
	if err := beginWithHTTPMethod(b); err != nil {
		return nil, err
	}

	sh := &SniffHeader{
		version: HTTP1,
	}

	var line0 []byte
	firstLine := true
	for rem := b; len(rem) > 0; {
		var line []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			line = rem[:idx]
			rem = rem[idx+1:]
		} else {
			line = rem
			rem = nil
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if firstLine {
			line0 = line
			firstLine = false
			continue
		}
		if len(line) == 0 {
			break
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.ToLower(string(line[:colon]))
		value := string(bytes.TrimSpace(line[colon+1:]))
		if ShouldSniffAttr {
			content.SetAttribute(key, value)
		}
		if key == "host" && sh.host == "" {
			rawHost := strings.ToLower(value)
			dest, err := ParseHost(rawHost, net.Port(80))
			if err != nil {
				return nil, err
			}
			sh.host = dest.Address.String()
		}
	}
	// Parse request line ("GET /path HTTP/1.1")
	if len(line0) > 0 && ShouldSniffAttr {
		if sp1 := bytes.IndexByte(line0, ' '); sp1 > 0 {
			rest := line0[sp1+1:]
			if sp2 := bytes.IndexByte(rest, ' '); sp2 >= 0 && bytes.IndexByte(rest[sp2+1:], ' ') < 0 {
				content.SetAttribute(":method", string(line0[:sp1]))
				content.SetAttribute(":path", string(rest[:sp2]))
			}
		}
	}

	if len(sh.host) > 0 {
		return sh, nil
	}

	return nil, common.ErrNoClue
}
