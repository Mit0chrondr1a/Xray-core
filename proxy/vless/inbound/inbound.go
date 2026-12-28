package inbound

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"encoding/base64"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var (
	reverseOutboundWaitTimeout  = 5 * time.Second
	reverseOutboundPollInterval = 200 * time.Millisecond
	visionInputFieldType        = reflect.TypeOf(bytes.Reader{})
	visionRawInputFieldType     = reflect.TypeOf(bytes.Buffer{})
	visionRawInputPtrFieldType  = reflect.TypeOf((*bytes.Buffer)(nil))
)

// resolveVisionInternalReaders locates the TLS library's private input/rawInput
// buffers. Older TLS libraries hold rawInput as bytes.Buffer, newer ones (Go
// 1.27.3+ crypto/tls) as *bytes.Buffer; both are returned as **bytes.Buffer so
// the Vision reader dereferences the live buffer at switch time.
func resolveVisionInternalReaders(t reflect.Type, base unsafe.Pointer) (*bytes.Reader, **bytes.Buffer, error) {
	if t == nil {
		return nil, nil, nil
	}
	inputField, inputOK := t.FieldByName("input")
	rawInputField, rawInputOK := t.FieldByName("rawInput")
	if !inputOK || !rawInputOK {
		return nil, nil, errors.New("XTLS Vision internal layout mismatch for ", t.String(), ": missing input/rawInput fields")
	}
	if inputField.Type != visionInputFieldType ||
		(rawInputField.Type != visionRawInputFieldType && rawInputField.Type != visionRawInputPtrFieldType) {
		return nil, nil, errors.New(
			"XTLS Vision internal layout mismatch for ", t.String(),
			": unexpected input/rawInput types (input=", inputField.Type.String(),
			", rawInput=", rawInputField.Type.String(), ")",
		)
	}
	// Preserve pointer provenance for Go's checkptr instrumentation. Converting
	// the base pointer to uintptr before adding a field offset can make the
	// derived pointer appear unrelated to its allocation.
	input := (*bytes.Reader)(unsafe.Add(base, inputField.Offset))
	if rawInputField.Type == visionRawInputPtrFieldType {
		return input, (**bytes.Buffer)(unsafe.Add(base, rawInputField.Offset)), nil
	}
	rawInput := (*bytes.Buffer)(unsafe.Add(base, rawInputField.Offset))
	return input, &rawInput, nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		var dc dns.Client
		if err := core.RequireFeatures(ctx, func(d dns.Client) error {
			dc = d
			return nil
		}); err != nil {
			return nil, err
		}

		c := config.(*Config)

		validator := new(vless.MemoryValidator)
		for _, user := range c.Users {
			u, err := user.ToMemoryUser()
			if err != nil {
				return nil, errors.New("failed to get VLESS user").Base(err)
			}
			if err := validator.Add(u); err != nil {
				return nil, errors.New("failed to initiate user").Base(err)
			}
		}

		return New(ctx, c, dc, validator)
	}))
}

// Handler is an inbound connection handler that handles messages in VLess protocol.
type Handler struct {
	policyManager          policy.Manager
	stats                  stats.Manager
	validator              vless.Validator
	decryption             *encryption.ServerInstance
	outboundHandlerManager outbound.Manager
	observer               features.Feature
	ctx                    context.Context
	fallbacks              map[string]map[string]map[string]*Fallback // or nil
	rvsMu                  sync.Mutex
	closed                 bool
	reverseTags            map[string]struct{}
	// regexps               map[string]*regexp.Regexp       // or nil
}

// New creates a new VLess inbound handler.
func New(ctx context.Context, config *Config, dc dns.Client, validator vless.Validator) (*Handler, error) {
	v := core.MustFromContext(ctx)
	handler := &Handler{
		policyManager:          v.GetFeature(policy.ManagerType()).(policy.Manager),
		stats:                  v.GetFeature(stats.ManagerType()).(stats.Manager),
		validator:              validator,
		outboundHandlerManager: v.GetFeature(outbound.ManagerType()).(outbound.Manager),
		observer:               v.GetFeature(extension.ObservatoryType()),
		ctx:                    ctx,
	}

	if config.Decryption != "" && config.Decryption != "none" {
		s := strings.Split(config.Decryption, ".")
		var nfsSKeysBytes [][]byte
		for _, r := range s {
			b, _ := base64.RawURLEncoding.DecodeString(r)
			nfsSKeysBytes = append(nfsSKeysBytes, b)
		}
		handler.decryption = &encryption.ServerInstance{}
		if err := handler.decryption.Init(nfsSKeysBytes, config.XorMode, config.SecondsFrom, config.SecondsTo, config.Padding); err != nil {
			return nil, errors.New("failed to use decryption").Base(err)
		}
	}

	if config.Fallbacks != nil {
		handler.fallbacks = make(map[string]map[string]map[string]*Fallback)
		// handler.regexps = make(map[string]*regexp.Regexp)
		for _, fb := range config.Fallbacks {
			if handler.fallbacks[fb.Name] == nil {
				handler.fallbacks[fb.Name] = make(map[string]map[string]*Fallback)
			}
			if handler.fallbacks[fb.Name][fb.Alpn] == nil {
				handler.fallbacks[fb.Name][fb.Alpn] = make(map[string]*Fallback)
			}
			handler.fallbacks[fb.Name][fb.Alpn][fb.Path] = fb
			/*
				if fb.Path != "" {
					if r, err := regexp.Compile(fb.Path); err != nil {
						return nil, errors.New("invalid path regexp").Base(err)
					} else {
						handler.regexps[fb.Path] = r
					}
				}
			*/
		}
		if handler.fallbacks[""] != nil {
			for name, apfb := range handler.fallbacks {
				if name != "" {
					for alpn := range handler.fallbacks[""] {
						if apfb[alpn] == nil {
							apfb[alpn] = make(map[string]*Fallback)
						}
					}
				}
			}
		}
		for _, apfb := range handler.fallbacks {
			if apfb[""] != nil {
				for alpn, pfb := range apfb {
					if alpn != "" { // && alpn != "h2" {
						for path, fb := range apfb[""] {
							if pfb[path] == nil {
								pfb[path] = fb
							}
						}
					}
				}
			}
		}
		if handler.fallbacks[""] != nil {
			for name, apfb := range handler.fallbacks {
				if name != "" {
					for alpn, pfb := range handler.fallbacks[""] {
						for path, fb := range pfb {
							if apfb[alpn][path] == nil {
								apfb[alpn][path] = fb
							}
						}
					}
				}
			}
		}
	}

	return handler, nil
}

func isMuxAndNotXUDP(request *protocol.RequestHeader, first *buf.Buffer) bool {
	if request.Command != protocol.RequestCommandMux {
		return false
	}
	if first.Len() < 7 {
		return true
	}
	firstBytes := first.Bytes()
	return !(firstBytes[2] == 0 && // ID high
		firstBytes[3] == 0 && // ID low
		firstBytes[6] == 2) // Network type: UDP
}

func (h *Handler) GetReverse(a *vless.MemoryAccount) (*reverse.PublicEndpoint, error) {
	u := h.validator.Get(a.ID.UUID())
	if u == nil {
		return nil, errors.New("reverse: user " + a.ID.String() + " doesn't exist anymore")
	}
	a = u.Account.(*vless.MemoryAccount)
	if a.Reverse == nil || a.Reverse.Tag == "" {
		return nil, errors.New("reverse: user " + a.ID.String() + " is not allowed to create reverse proxy")
	}
	tag := a.Reverse.Tag

	h.rvsMu.Lock()
	if h.closed {
		h.rvsMu.Unlock()
		return nil, errors.New("reverse: inbound handler is closed")
	}
	if cur := h.validator.Get(a.ID.UUID()); cur == nil {
		h.rvsMu.Unlock()
		return nil, errors.New("reverse: user " + a.ID.String() + " doesn't exist anymore")
	} else if ca := cur.Account.(*vless.MemoryAccount); ca.Reverse == nil || ca.Reverse.Tag != tag {
		h.rvsMu.Unlock()
		return nil, errors.New("reverse: user " + a.ID.String() + " is not allowed to create reverse proxy")
	}
	if r := h.outboundHandlerManager.GetHandler(tag); r != nil {
		if pe, ok := r.(*reverse.PublicEndpoint); ok {
			if h.reverseTags == nil {
				h.reverseTags = make(map[string]struct{})
			}
			h.reverseTags[tag] = struct{}{}
			h.rvsMu.Unlock()
			return pe, nil
		}
		h.rvsMu.Unlock()
		return nil, errors.New("reverse: outbound " + tag + " is not type PublicEndpoint")
	}
	h.rvsMu.Unlock()

	if len(h.outboundHandlerManager.ListHandlers(h.ctx)) == 0 {
		waitTimer := time.NewTimer(reverseOutboundWaitTimeout)
		defer waitTimer.Stop()
		pollTicker := time.NewTicker(reverseOutboundPollInterval)
		defer pollTicker.Stop()
		for len(h.outboundHandlerManager.ListHandlers(h.ctx)) == 0 {
			select {
			case <-h.ctx.Done():
				return nil, errors.New("reverse: context cancelled while waiting for outbound handlers")
			case <-waitTimer.C:
				return nil, errors.New("reverse: timed out waiting for outbound handlers to register")
			case <-pollTicker.C:
			}
		}
	}

	h.rvsMu.Lock()
	defer h.rvsMu.Unlock()
	if h.closed {
		return nil, errors.New("reverse: inbound handler is closed")
	}
	if cur := h.validator.Get(a.ID.UUID()); cur == nil {
		return nil, errors.New("reverse: user " + a.ID.String() + " doesn't exist anymore")
	} else if ca := cur.Account.(*vless.MemoryAccount); ca.Reverse == nil || ca.Reverse.Tag != tag {
		return nil, errors.New("reverse: user " + a.ID.String() + " is not allowed to create reverse proxy")
	}
	if r := h.outboundHandlerManager.GetHandler(tag); r != nil {
		if pe, ok := r.(*reverse.PublicEndpoint); ok {
			if h.reverseTags == nil {
				h.reverseTags = make(map[string]struct{})
			}
			h.reverseTags[tag] = struct{}{}
			return pe, nil
		}
		return nil, errors.New("reverse: outbound " + tag + " is not type PublicEndpoint")
	}
	pe := reverse.NewPublicEndpoint(tag, h.observer)
	if err := h.outboundHandlerManager.AddHandler(h.ctx, pe); err != nil {
		pe.Close()
		if existing, ok := h.outboundHandlerManager.GetHandler(tag).(*reverse.PublicEndpoint); ok {
			if h.reverseTags == nil {
				h.reverseTags = make(map[string]struct{})
			}
			h.reverseTags[tag] = struct{}{}
			return existing, nil
		}
		return nil, err
	}
	if h.reverseTags == nil {
		h.reverseTags = make(map[string]struct{})
	}
	h.reverseTags[tag] = struct{}{}
	return pe, nil
}

func (h *Handler) removeReverseTagLocked(tag string) {
	if publicEndpoint, ok := h.outboundHandlerManager.GetHandler(tag).(*reverse.PublicEndpoint); ok {
		publicEndpoint.Close()
		h.outboundHandlerManager.RemoveHandler(h.ctx, tag)
	}
	delete(h.reverseTags, tag)
}

func (h *Handler) RemoveReverse(u *protocol.MemoryUser) {
	if u == nil {
		return
	}
	a := u.Account.(*vless.MemoryAccount)
	if a.Reverse == nil || a.Reverse.Tag == "" {
		return
	}
	h.rvsMu.Lock()
	defer h.rvsMu.Unlock()
	h.removeReverseTagLocked(a.Reverse.Tag)
}

// Close implements common.Closable.Close().
func (h *Handler) Close() error {
	if h.decryption != nil {
		h.decryption.Close()
	}
	h.rvsMu.Lock()
	h.closed = true
	for tag := range h.reverseTags {
		h.removeReverseTagLocked(tag)
	}
	h.rvsMu.Unlock()
	for _, u := range h.validator.GetAll() {
		h.RemoveReverse(u)
	}
	return errors.Combine(common.Close(h.validator))
}

// AddUser implements proxy.UserManager.AddUser().
func (h *Handler) AddUser(ctx context.Context, u *protocol.MemoryUser) error {
	return h.validator.Add(u)
}

// RemoveUser implements proxy.UserManager.RemoveUser().
func (h *Handler) RemoveUser(ctx context.Context, e string) error {
	u := h.validator.GetByEmail(e)
	err := h.validator.Del(e)
	if err == nil && u != nil {
		h.RemoveReverse(u)
	}
	return err
}

// GetUser implements proxy.UserManager.GetUser().
func (h *Handler) GetUser(ctx context.Context, email string) *protocol.MemoryUser {
	return h.validator.GetByEmail(email)
}

// GetUsers implements proxy.UserManager.GetUsers().
func (h *Handler) GetUsers(ctx context.Context) []*protocol.MemoryUser {
	return h.validator.GetAll()
}

// GetUsersCount implements proxy.UserManager.GetUsersCount().
func (h *Handler) GetUsersCount(context.Context) int64 {
	return h.validator.GetCount()
}

// Network implements proxy.Inbound.Network().
func (*Handler) Network() []net.Network {
	return []net.Network{net.Network_TCP, net.Network_UNIX}
}

// Process implements proxy.Inbound.Process().
func (h *Handler) Process(ctx context.Context, network net.Network, connection stat.Connection, dispatch routing.Dispatcher) error {
	iConn := stat.TryUnwrapStatsConn(connection)
	if realityConn, ok := iConn.(*reality.Conn); ok && realityConn != nil {
		defer realityConn.DisableRecordCap()
	}
	defer clearKeyCapture(iConn)

	sessionPolicy := h.policyManager.ForLevel(0)
	if err := proxy.SetHandshakeReadDeadline(connection, time.Now().Add(sessionPolicy.Timeouts.Handshake)); err != nil {
		return errors.New("unable to set read deadline").Base(err)
	}

	if h.decryption != nil {
		var err error
		if connection, err = h.decryption.Handshake(connection, nil); err != nil {
			return errors.New("ML-KEM-768 handshake failed").Base(err)
		}
	}

	first := buf.FromBytes(make([]byte, buf.Size))
	first.Clear()
	firstLen, errR := first.ReadFrom(connection)
	if errR != nil {
		return errR
	}

	reader := &buf.BufferedReader{
		Reader: buf.NewReader(connection),
		Buffer: buf.MultiBuffer{first},
	}

	var userSentID []byte // not MemoryAccount.ID
	var request *protocol.RequestHeader
	var requestAddons *encoding.Addons
	var err error

	napfb := h.fallbacks
	isfb := napfb != nil

	if isfb && firstLen < 18 {
		err = errors.New("fallback directly")
	} else {
		userSentID, request, requestAddons, isfb, err = encoding.DecodeRequestHeader(isfb, first, reader, h.validator)
	}

	if err != nil {
		if isfb {
			if err := proxy.ClearHandshakeReadDeadline(connection); err != nil {
				errors.LogWarningInner(ctx, err, "unable to set back read deadline")
			}
			errors.LogInfoInner(ctx, err, "fallback starts")

			name := ""
			alpn := ""
			if tlsConn, ok := iConn.(*tls.Conn); ok {
				cs := tlsConn.ConnectionState()
				name = cs.ServerName
				alpn = cs.NegotiatedProtocol
				errors.LogInfo(ctx, "realName = "+name)
				errors.LogInfo(ctx, "realAlpn = "+alpn)
			} else if realityConn, ok := iConn.(*reality.Conn); ok {
				cs := realityConn.ConnectionState()
				name = cs.ServerName
				alpn = cs.NegotiatedProtocol
				errors.LogInfo(ctx, "realName = "+name)
				errors.LogInfo(ctx, "realAlpn = "+alpn)
			}
			name = strings.ToLower(name)
			alpn = strings.ToLower(alpn)

			if len(napfb) > 1 || napfb[""] == nil {
				if name != "" && napfb[name] == nil {
					match := ""
					for n := range napfb {
						if n != "" && strings.Contains(name, n) && len(n) > len(match) {
							match = n
						}
					}
					name = match
				}
			}

			if napfb[name] == nil {
				name = ""
			}
			apfb := napfb[name]
			if apfb == nil {
				return errors.New(`failed to find the default "name" config`)
			}

			if apfb[alpn] == nil {
				alpn = ""
			}
			pfb := apfb[alpn]
			if pfb == nil {
				return errors.New(`failed to find the default "alpn" config`)
			}

			path := ""
			if len(pfb) > 1 || pfb[""] == nil {
				/*
					if lines := bytes.Split(firstBytes, []byte{'\r', '\n'}); len(lines) > 1 {
						if s := bytes.Split(lines[0], []byte{' '}); len(s) == 3 {
							if len(s[0]) < 8 && len(s[1]) > 0 && len(s[2]) == 8 {
								errors.New("realPath = " + string(s[1])).WriteToLog(sid)
								for _, fb := range pfb {
									if fb.Path != "" && h.regexps[fb.Path].Match(s[1]) {
										path = fb.Path
										break
									}
								}
							}
						}
					}
				*/
				if firstLen >= 18 && first.Byte(4) != '*' { // not h2c
					firstBytes := first.Bytes()
					for i := 4; i <= 8; i++ { // 5 -> 9
						if firstBytes[i] == '/' && firstBytes[i-1] == ' ' {
							search := len(firstBytes)
							if search > 64 {
								search = 64 // up to about 60
							}
							for j := i + 1; j < search; j++ {
								k := firstBytes[j]
								if k == '\r' || k == '\n' { // avoid logging \r or \n
									break
								}
								if k == '?' || k == ' ' {
									path = string(firstBytes[i:j])
									errors.LogInfo(ctx, "realPath = "+path)
									if pfb[path] == nil {
										path = ""
									}
									break
								}
							}
							break
						}
					}
				}
			}
			fb := pfb[path]
			if fb == nil {
				return errors.New(`failed to find the default "path" config`)
			}

			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)
			defer timer.SetTimeout(0)
			ctx = policy.ContextWithBufferPolicy(ctx, sessionPolicy.Buffer)

			var conn net.Conn
			if err := retry.ExponentialBackoff(5, 100).On(func() error {
				var dialer net.Dialer
				conn, err = dialer.DialContext(ctx, fb.Type, fb.Dest)
				if err != nil {
					return err
				}
				return nil
			}); err != nil {
				return errors.New("failed to dial to " + fb.Dest).Base(err)
			}
			defer conn.Close()

			if err := promoteFallbackKTLS(ctx, iConn); err != nil {
				return err
			}

			serverReader := buf.NewReader(conn)
			serverWriter := buf.NewWriter(conn)

			postRequest := func() error {
				defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
				if fb.Xver != 0 {
					ipType := 4
					remoteAddr, remotePort, err := net.SplitHostPort(connection.RemoteAddr().String())
					if err != nil {
						ipType = 0
					}
					localAddr, localPort, err := net.SplitHostPort(connection.LocalAddr().String())
					if err != nil {
						ipType = 0
					}
					if ipType == 4 {
						for i := 0; i < len(remoteAddr); i++ {
							if remoteAddr[i] == ':' {
								ipType = 6
								break
							}
						}
					}
					pro := buf.New()
					defer pro.Release()
					switch fb.Xver {
					case 1:
						if ipType == 0 {
							pro.Write([]byte("PROXY UNKNOWN\r\n"))
							break
						}
						if ipType == 4 {
							pro.Write([]byte("PROXY TCP4 " + remoteAddr + " " + localAddr + " " + remotePort + " " + localPort + "\r\n"))
						} else {
							pro.Write([]byte("PROXY TCP6 " + remoteAddr + " " + localAddr + " " + remotePort + " " + localPort + "\r\n"))
						}
					case 2:
						pro.Write([]byte("\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A")) // signature
						if ipType == 0 {
							pro.Write([]byte("\x20\x00\x00\x00")) // v2 + LOCAL + UNSPEC + UNSPEC + 0 bytes
							break
						}
						if ipType == 4 {
							pro.Write([]byte("\x21\x11\x00\x0C")) // v2 + PROXY + AF_INET + STREAM + 12 bytes
							pro.Write(net.ParseIP(remoteAddr).To4())
							pro.Write(net.ParseIP(localAddr).To4())
						} else {
							pro.Write([]byte("\x21\x21\x00\x24")) // v2 + PROXY + AF_INET6 + STREAM + 36 bytes
							pro.Write(net.ParseIP(remoteAddr).To16())
							pro.Write(net.ParseIP(localAddr).To16())
						}
						p1, _ := strconv.ParseUint(remotePort, 10, 16)
						p2, _ := strconv.ParseUint(localPort, 10, 16)
						pro.Write([]byte{byte(p1 >> 8), byte(p1), byte(p2 >> 8), byte(p2)})
					}
					if err := serverWriter.WriteMultiBuffer(buf.MultiBuffer{pro}); err != nil {
						return errors.New("failed to set PROXY protocol v", fb.Xver).Base(err)
					}
				}
				if err := proxy.CopyFallbackRequest(ctx, connection, conn, reader, serverWriter, timer); err != nil {
					return errors.New("failed to fallback request payload").Base(err)
				}
				return nil
			}

			writer := buf.NewWriter(connection)

			getResponse := func() error {
				defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
				if err := proxy.CopyFallbackResponse(ctx, conn, connection, serverReader, writer, timer); err != nil {
					return errors.New("failed to deliver response payload").Base(err)
				}
				return nil
			}

			if err := task.Run(ctx, task.OnSuccess(postRequest, closeFallbackWriter(conn, serverWriter)), task.OnSuccess(getResponse, task.Close(writer))); err != nil {
				common.Interrupt(serverReader)
				common.Interrupt(serverWriter)
				return errors.New("fallback ends").Base(err)
			}
			return nil
		}

		if errors.Cause(err) != io.EOF {
			log.Record(&log.AccessMessage{
				From:   connection.RemoteAddr(),
				To:     "",
				Status: log.AccessRejected,
				Reason: err,
			})
			err = errors.New("invalid request from ", connection.RemoteAddr()).Base(err)
		}
		return err
	}

	if err := proxy.ClearHandshakeReadDeadline(connection); err != nil {
		errors.LogWarningInner(ctx, err, "unable to set back read deadline")
	}
	errors.LogInfo(ctx, "received request for ", request.Destination())

	if stream, ok := session.StreamSettingsFromContext(h.ctx).(*internet.MemoryStreamConfig); ok && stream.ProtocolName == "xdrive" {
		if request.Command != protocol.RequestCommandMux && request.Command != protocol.RequestCommandRvs {
			return errors.New("VLESS over XDRIVE: inbound received a non-Mux/Rvs request")
		}
	}

	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return errors.New("no inbound metadata in context")
	}
	inbound.Name = "vless"
	inbound.User = request.User
	inbound.VlessRoute = net.PortFromBytes(userSentID[6:8])

	account := request.User.Account.(*vless.MemoryAccount)

	if account.Reverse != nil && request.Command != protocol.RequestCommandRvs {
		return errors.New("for safety reasons, user " + account.ID.String() + " is not allowed to use forward proxy")
	}

	var input *bytes.Reader
	var rawInput **bytes.Buffer
	switch requestAddons.Flow {
	case vless.XRV:
		if realityConn, ok := iConn.(*reality.Conn); ok {
			realityConn.DisableRecordCap()
		}
		clearKeyCapture(iConn)
		if account.Flow == requestAddons.Flow {
			inbound.CanSpliceCopy = 2
			switch request.Command {
			case protocol.RequestCommandUDP:
				return errors.New(requestAddons.Flow + " doesn't support UDP")
			case protocol.RequestCommandMux, protocol.RequestCommandRvs:
				inbound.CanSpliceCopy = 3
				fallthrough // we will break Mux connections that contain TCP requests
			case protocol.RequestCommandTCP:
				var t reflect.Type
				var p unsafe.Pointer
				if commonConn, ok := connection.(*encryption.CommonConn); ok {
					if _, ok := commonConn.Conn.(*encryption.XorConn); ok || !proxy.IsRAWTransportWithoutSecurity(iConn) {
						inbound.CanSpliceCopy = 3 // full-random xorConn / non-RAW transport / another securityConn should not be penetrated
					}
					t = reflect.TypeOf(commonConn).Elem()
					p = unsafe.Pointer(commonConn)
				} else if tlsConn, ok := iConn.(*tls.Conn); ok {
					if tlsConn.ConnectionState().Version != gotls.VersionTLS13 {
						return errors.New(`failed to use `+requestAddons.Flow+`, found outer tls version `, tlsConn.ConnectionState().Version)
					}
					t = reflect.TypeOf(tlsConn.Conn).Elem()
					p = unsafe.Pointer(tlsConn.Conn)
				} else if realityConn, ok := iConn.(*reality.Conn); ok {
					t = reflect.TypeOf(realityConn.Conn).Elem()
					p = unsafe.Pointer(realityConn.Conn)
				} else {
					return errors.New("XTLS only supports TLS and REALITY directly for now.")
				}
				var layoutErr error
				input, rawInput, layoutErr = resolveVisionInternalReaders(t, p)
				if layoutErr != nil {
					return layoutErr
				}
			}
		} else {
			return errors.New("account " + account.ID.String() + " is not able to use the flow " + requestAddons.Flow)
		}
	case "":
		inbound.CanSpliceCopy = 3
		if strings.HasPrefix(account.Flow, vless.XRV) &&
			(request.Command == protocol.RequestCommandTCP || isMuxAndNotXUDP(request, first)) {
			return errors.New("account " + account.ID.String() + " is rejected since the client flow is empty. Note that the pure TLS proxy has certain TLS in TLS characters.")
		}
		if err := promoteNonVisionKTLS(ctx, iConn, request.Command); err != nil {
			return err
		}
	default:
		return errors.New("unknown request flow " + requestAddons.Flow)
	}

	if request.Command != protocol.RequestCommandMux {
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   connection.RemoteAddr(),
			To:     request.Destination(),
			Status: log.AccessAccepted,
			Reason: "",
			Email:  request.User.Email,
		})
	} else if account.Flow == vless.XRV {
		ctx = session.ContextWithAllowedNetwork(ctx, net.Network_UDP)
	}

	trafficState := proxy.NewTrafficState(userSentID)
	clientReader := encoding.DecodeBodyAddons(reader, request, requestAddons)
	if requestAddons.Flow == vless.XRV {
		clientReader = proxy.NewVisionReader(clientReader, trafficState, true, ctx, connection, input, rawInput, nil)
	}

	bufferWriter := buf.NewBufferedWriter(buf.NewWriter(connection))
	if err := encoding.EncodeResponseHeader(bufferWriter, request, &encoding.Addons{}); err != nil {
		return errors.New("failed to encode response header").Base(err)
	}
	clientWriter := encoding.EncodeBodyAddons(bufferWriter, request, requestAddons, trafficState, false, ctx, connection, nil)
	bufferWriter.SetFlushNext()
	link := &transport.Link{Reader: clientReader, Writer: clientWriter}

	if request.Command == protocol.RequestCommandRvs {
		r, err := h.GetReverse(account)
		if err != nil {
			return err
		}
		return r.Accept(ctx, dispatcher.WrapLink(ctx, h.policyManager, h.stats, link))
	}

	if request.Command == protocol.RequestCommandMux {
		worker := multiplex.NewServerWorker(ctx, dispatch.DispatchLink, link)
		<-worker.WaitClosed()
		return nil
	}

	if err := dispatch.DispatchLink(ctx, request.Destination(), link); err != nil {
		return errors.New("failed to dispatch request").Base(err)
	}
	return nil
}

func shouldPromoteNonVisionKTLS(cmd protocol.RequestCommand) bool {
	return cmd == protocol.RequestCommandTCP
}

func promoteFallbackKTLS(ctx context.Context, iConn net.Conn) error {
	switch c := iConn.(type) {
	case *reality.Conn:
		if c == nil {
			return nil
		}
		if err := c.EnableKTLS(); err != nil {
			return errors.New("kTLS enable failed for VLESS REALITY fallback connection").Base(err)
		}
	case *tls.Conn:
		if c == nil {
			return nil
		}
		if err := c.HandshakeAndEnableKTLS(ctx); err != nil {
			return errors.New("kTLS enable failed for VLESS TLS fallback connection").Base(err)
		}
	}
	return nil
}

func promoteNonVisionKTLS(ctx context.Context, iConn net.Conn, cmd protocol.RequestCommand) error {
	switch c := iConn.(type) {
	case *tls.Conn:
		if c == nil {
			return nil
		}
		if shouldPromoteNonVisionKTLS(cmd) {
			if err := c.HandshakeAndEnableKTLS(ctx); err != nil {
				return errors.New("kTLS enable failed for non-Vision VLESS TLS connection").Base(err)
			}
		} else {
			clearKeyCapture(c)
		}
	case *reality.Conn:
		if c == nil {
			return nil
		}
		if shouldPromoteNonVisionKTLS(cmd) {
			if err := c.EnableKTLS(); err != nil {
				return errors.New("kTLS enable failed for non-Vision VLESS REALITY connection").Base(err)
			}
		} else {
			c.DisableRecordCap()
		}
	default:
		if !shouldPromoteNonVisionKTLS(cmd) {
			clearKeyCapture(iConn)
		}
	}
	return nil
}

func clearKeyCapture(conn net.Conn) {
	if conn == nil {
		return
	}
	if tc, ok := conn.(*tls.Conn); ok && tc == nil {
		return
	}
	if kc, ok := conn.(interface{ ClearKeyCapture() }); ok {
		kc.ClearKeyCapture()
	}
}

func closeFallbackWriter(conn net.Conn, w buf.Writer) func() error {
	return func() error {
		if conn != nil {
			if cw, ok := stat.TryUnwrapStatsConn(conn).(interface{ CloseWrite() error }); ok {
				return cw.CloseWrite()
			}
		}
		return common.Close(w)
	}
}
