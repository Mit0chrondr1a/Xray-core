package http

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
)

const (
	// CRLF is the line ending in HTTP header
	CRLF = "\r\n"

	// ENDING is the double line ending between HTTP header and body.
	ENDING = CRLF + CRLF

	// max length of HTTP header. Safety precaution for DDoS attack.
	maxHeaderLength = 8192
)

var (
	ErrHeaderToLong = errors.New("Header too long.")

	ErrHeaderMisMatch = errors.New("Header Mismatch.")
)

type Reader interface {
	Read(io.Reader) (*buf.Buffer, error)
}

type Writer interface {
	Write(io.Writer) error
}

type NoOpReader struct{}

func (NoOpReader) Read(io.Reader) (*buf.Buffer, error) {
	return nil, nil
}

type NoOpWriter struct{}

func (NoOpWriter) Write(io.Writer) error {
	return nil
}

type HeaderReader struct {
	req            *http.Request
	expectedHeader *RequestConfig
}

func matchRequestHeader(req *http.Request, expected *Header) bool {
	var actualValues []string
	if strings.EqualFold(expected.GetName(), "host") {
		if req.Host != "" {
			actualValues = []string{req.Host}
		}
	} else {
		actualValues = req.Header.Values(expected.GetName())
	}
	if len(actualValues) == 0 {
		return false
	}
	if len(expected.GetValue()) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(expected.GetValue()))
	for _, rawExpected := range expected.GetValue() {
		allowed[strings.TrimSpace(rawExpected)] = struct{}{}
	}
	for _, rawActual := range actualValues {
		for _, candidate := range strings.Split(rawActual, ",") {
			if _, ok := allowed[strings.TrimSpace(candidate)]; ok {
				return true
			}
		}
	}
	return false
}

func isStrictMatchMarker(expected *Header) bool {
	if !strings.EqualFold(expected.GetName(), StrictMatchMarkerHeaderName) {
		return false
	}
	values := expected.GetValue()
	if len(values) == 0 {
		return true
	}
	for _, value := range values {
		if strings.TrimSpace(value) == StrictMatchMarkerHeaderValue {
			return true
		}
	}
	return false
}

func (h *HeaderReader) ExpectThisRequest(expectedHeader *RequestConfig) *HeaderReader {
	h.expectedHeader = expectedHeader
	return h
}

func (h *HeaderReader) Read(reader io.Reader) (*buf.Buffer, error) {
	buffer := buf.New()
	keepBuffer := false
	defer func() {
		if !keepBuffer {
			buffer.Release()
		}
	}()
	totalBytes := int32(0)
	endingDetected := false

	var headerBuf bytes.Buffer

	for totalBytes < maxHeaderLength {
		_, err := buffer.ReadFrom(reader)
		if err != nil {
			return nil, err
		}
		if n := bytes.Index(buffer.Bytes(), []byte(ENDING)); n != -1 {
			headerBuf.Write(buffer.BytesRange(0, int32(n+len(ENDING))))
			buffer.Advance(int32(n + len(ENDING)))
			endingDetected = true
			break
		}
		lenEnding := int32(len(ENDING))
		if buffer.Len() >= lenEnding {
			totalBytes += buffer.Len() - lenEnding
			headerBuf.Write(buffer.BytesRange(0, buffer.Len()-lenEnding))
			leftover := buffer.BytesFrom(-lenEnding)
			buffer.Clear()
			copy(buffer.Extend(lenEnding), leftover)

			if _, err := readRequest(bufio.NewReader(bytes.NewReader(headerBuf.Bytes()))); err != io.ErrUnexpectedEOF {
				return nil, err
			}
		}
	}

	if !endingDetected {
		return nil, ErrHeaderToLong
	}

	if h.expectedHeader == nil {
		if buffer.IsEmpty() {
			return nil, nil
		}
		keepBuffer = true
		return buffer, nil
	}

	// Parse the request
	if req, err := readRequest(bufio.NewReader(bytes.NewReader(headerBuf.Bytes()))); err != nil {
		return nil, err
	} else {
		h.req = req
	}

	// Check req
	path := h.req.URL.Path
	hasThisURI := false
	for _, u := range h.expectedHeader.Uri {
		if u == path {
			hasThisURI = true
		}
	}

	if !hasThisURI {
		return nil, ErrHeaderMisMatch
	}
	strictMatch := false
	for _, expected := range h.expectedHeader.GetHeader() {
		if isStrictMatchMarker(expected) {
			strictMatch = true
			break
		}
	}
	if strictMatch {
		if method := h.expectedHeader.GetMethod(); method != nil && !strings.EqualFold(h.req.Method, method.GetValue()) {
			return nil, ErrHeaderMisMatch
		}
		for _, expected := range h.expectedHeader.GetHeader() {
			if isStrictMatchMarker(expected) {
				continue
			}
			if !matchRequestHeader(h.req, expected) {
				return nil, ErrHeaderMisMatch
			}
		}
	}

	if buffer.IsEmpty() {
		return nil, nil
	}

	keepBuffer = true
	return buffer, nil
}

type HeaderWriter struct {
	header *buf.Buffer
}

func NewHeaderWriter(header *buf.Buffer) *HeaderWriter {
	return &HeaderWriter{
		header: header,
	}
}

func (w *HeaderWriter) Write(writer io.Writer) error {
	if w.header == nil {
		return nil
	}
	err := buf.WriteAllBytes(writer, w.header.Bytes(), nil)
	w.header.Release()
	w.header = nil
	return err
}

func (w *HeaderWriter) Release() {
	if w != nil && w.header != nil {
		w.header.Release()
		w.header = nil
	}
}

type lazyResponseWriter struct {
	config *ResponseConfig
}

func (w lazyResponseWriter) Write(writer io.Writer) error {
	if w.config == nil {
		return nil
	}
	return formResponseHeader(w.config).Write(writer)
}

type Conn struct {
	net.Conn

	readMu              sync.Mutex
	readClosed          bool
	writeMu             sync.Mutex
	writeClosed         bool
	closeOnce           sync.Once
	readBuffer          *buf.Buffer
	oneTimeReader       Reader
	oneTimeWriter       Writer
	errorWriter         Writer
	errorMismatchWriter Writer
	errorTooLongWriter  Writer
	errReason           error
}

func NewConn(conn net.Conn, reader Reader, writer Writer, errorWriter Writer, errorMismatchWriter Writer, errorTooLongWriter Writer) *Conn {
	return &Conn{
		Conn:                conn,
		oneTimeReader:       reader,
		oneTimeWriter:       writer,
		errorWriter:         errorWriter,
		errorMismatchWriter: errorMismatchWriter,
		errorTooLongWriter:  errorTooLongWriter,
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	if c.readClosed {
		c.readMu.Unlock()
		return 0, net.ErrClosed
	}
	otr := c.oneTimeReader
	c.readMu.Unlock()

	if otr != nil {
		buffer, err := otr.Read(c.Conn)
		if err != nil {
			c.readMu.Lock()
			c.oneTimeReader = nil
			c.errReason = err
			c.readMu.Unlock()
			return 0, err
		}
		c.readMu.Lock()
		c.oneTimeReader = nil
		if c.readClosed {
			c.readMu.Unlock()
			buffer.Release()
			return 0, net.ErrClosed
		}
		c.readBuffer = buffer
	} else {
		c.readMu.Lock()
		if c.readClosed {
			c.readMu.Unlock()
			return 0, net.ErrClosed
		}
	}

	if !c.readBuffer.IsEmpty() {
		nBytes, _ := c.readBuffer.Read(b)
		if c.readBuffer.IsEmpty() {
			c.readBuffer.Release()
			c.readBuffer = nil
		}
		c.readMu.Unlock()
		return nBytes, nil
	}
	c.readMu.Unlock()

	return c.Conn.Read(b)
}

// Write implements io.Writer.
func (c *Conn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	if c.writeClosed {
		c.writeMu.Unlock()
		return 0, net.ErrClosed
	}
	otw := c.oneTimeWriter
	c.oneTimeWriter = nil
	c.writeMu.Unlock()

	if otw != nil {
		err := otw.Write(c.Conn)
		if err != nil {
			return 0, err
		}
	}

	return c.Conn.Write(b)
}

// Close implements net.Conn.Close().
func (c *Conn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.readMu.Lock()
		c.readClosed = true
		rb := c.readBuffer
		c.readBuffer = nil
		otrPending := c.oneTimeReader != nil
		errReason := c.errReason
		c.readMu.Unlock()
		if rb != nil {
			rb.Release()
		}

		c.writeMu.Lock()
		c.writeClosed = true
		otw := c.oneTimeWriter
		c.oneTimeWriter = nil
		ew := c.errorWriter
		emw := c.errorMismatchWriter
		etw := c.errorTooLongWriter
		c.errorWriter = nil
		c.errorMismatchWriter = nil
		c.errorTooLongWriter = nil
		c.writeMu.Unlock()

		if otw != nil {
			if ew != nil && (errReason != nil || otrPending) {
				var errW Writer
				switch errReason {
				case ErrHeaderMisMatch:
					errW = emw
				case ErrHeaderToLong:
					errW = etw
				default:
					errW = ew
				}
				if errW != nil {
					_ = errW.Write(c.Conn)
				}
			}
			if hw, ok := otw.(*HeaderWriter); ok {
				hw.Release()
			}
		}
		for _, w := range []Writer{ew, emw, etw} {
			if hw, ok := w.(*HeaderWriter); ok {
				hw.Release()
			}
		}

		closeErr = c.Conn.Close()
	})
	return closeErr
}

func formResponseHeader(config *ResponseConfig) *HeaderWriter {
	header := buf.New()
	common.Must2(header.WriteString(strings.Join([]string{config.GetFullVersion(), config.GetStatusValue().Code, config.GetStatusValue().Reason}, " ")))
	common.Must2(header.WriteString(CRLF))

	headers := config.PickHeaders()
	for _, h := range headers {
		common.Must2(header.WriteString(h))
		common.Must2(header.WriteString(CRLF))
	}
	if !config.HasHeader("Date") {
		common.Must2(header.WriteString("Date: "))
		common.Must2(header.WriteString(time.Now().Format(http.TimeFormat)))
		common.Must2(header.WriteString(CRLF))
	}
	common.Must2(header.WriteString(CRLF))
	return &HeaderWriter{
		header: header,
	}
}

type Authenticator struct {
	config *Config
}

func (a Authenticator) GetClientWriter() *HeaderWriter {
	header := buf.New()
	config := a.config.Request
	common.Must2(header.WriteString(strings.Join([]string{config.GetMethodValue(), config.PickURI(), config.GetFullVersion()}, " ")))
	common.Must2(header.WriteString(CRLF))

	headers := config.PickHeaders()
	for _, h := range headers {
		common.Must2(header.WriteString(h))
		common.Must2(header.WriteString(CRLF))
	}
	common.Must2(header.WriteString(CRLF))
	return &HeaderWriter{
		header: header,
	}
}

func (a Authenticator) GetServerWriter() *HeaderWriter {
	return formResponseHeader(a.config.Response)
}

func (a Authenticator) Client(conn net.Conn) net.Conn {
	if a.config.Request == nil && a.config.Response == nil {
		return conn
	}
	var reader Reader = NoOpReader{}
	if a.config.Request != nil {
		reader = new(HeaderReader)
	}

	var writer Writer = NoOpWriter{}
	if a.config.Response != nil {
		writer = a.GetClientWriter()
	}
	return NewConn(conn, reader, writer, NoOpWriter{}, NoOpWriter{}, NoOpWriter{})
}

func (a Authenticator) Server(conn net.Conn) net.Conn {
	if a.config.Request == nil && a.config.Response == nil {
		return conn
	}
	return NewConn(conn, new(HeaderReader).ExpectThisRequest(a.config.Request), a.GetServerWriter(),
		lazyResponseWriter{config: resp400},
		lazyResponseWriter{config: resp404},
		lazyResponseWriter{config: resp400})
}

func NewAuthenticator(ctx context.Context, config *Config) (Authenticator, error) {
	return Authenticator{
		config: config,
	}, nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewAuthenticator(ctx, config.(*Config))
	}))
}
