package log

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/platform"
)

// Writer is the interface for writing logs.
type Writer interface {
	Write(string) error
	io.Closer
}

// WriterCreator is a function to create LogWriters.
type WriterCreator func() Writer

type loggerState uint8

const (
	loggerIdle loggerState = iota
	loggerRunning
	loggerClosed
)

type generalLogger struct {
	creator     WriterCreator
	buffer      chan Message
	idleTimeout time.Duration
	mu          sync.Mutex
	state       loggerState
	stopCh      chan struct{}
	workerDone  chan struct{}
	dropped     atomic.Int64
}

type serverityLogger struct {
	inner    *generalLogger
	logLevel Severity
}

func newGeneralLogger(logWriterCreator WriterCreator) *generalLogger {
	return &generalLogger{
		creator:     logWriterCreator,
		buffer:      make(chan Message, 256),
		idleTimeout: time.Minute,
		state:       loggerIdle,
		stopCh:      make(chan struct{}),
	}
}

// NewLogger returns a generic log handler that can handle all type of messages.
func NewLogger(logWriterCreator WriterCreator) Handler {
	return newGeneralLogger(logWriterCreator)
}

func ReplaceWithSeverityLogger(serverity Severity) {
	w := CreateStdoutLogWriter()
	s := &serverityLogger{
		inner:    newGeneralLogger(w),
		logLevel: serverity,
	}
	RegisterHandler(s)
}

func (l *serverityLogger) Handle(msg Message) {
	switch msg := msg.(type) {
	case *GeneralMessage:
		if msg.Severity <= l.logLevel {
			l.inner.Handle(msg)
		}
	default:
		l.inner.Handle(msg)
	}
}

func (l *generalLogger) flushDropped(logger Writer) {
	if n := l.dropped.Swap(0); n > 0 {
		logger.Write(fmt.Sprintf("[Warning] %d log message(s) were dropped due to buffer overflow", n) + platform.LineSeparator())
	}
}

func (l *serverityLogger) Severity() Severity {
	return l.logLevel
}

func (l *generalLogger) drain(logger Writer) {
	for {
		select {
		case msg := <-l.buffer:
			_ = logger.Write(msg.String() + platform.LineSeparator())
		default:
			l.flushDropped(logger)
			return
		}
	}
}

func (l *generalLogger) run(doneCh chan struct{}) {
	var logger Writer
	defer func() {
		if logger != nil {
			_ = logger.Close()
		}
		close(doneCh)
	}()

	logger = l.creator()
	if logger == nil {
		l.mu.Lock()
		if l.state == loggerRunning {
			l.state = loggerIdle
			l.workerDone = nil
		}
		l.mu.Unlock()
		return
	}

	idleTimeout := l.idleTimeout
	if idleTimeout <= 0 {
		idleTimeout = time.Minute
	}
	dataWritten := false
	ticker := time.NewTicker(idleTimeout)
	defer ticker.Stop()

	for {
		select {
		case <-l.stopCh:
			l.drain(logger)
			return
		case msg := <-l.buffer:
			_ = logger.Write(msg.String() + platform.LineSeparator())
			dataWritten = true
			l.flushDropped(logger)
		case <-ticker.C:
			l.flushDropped(logger)
			if dataWritten {
				dataWritten = false
				continue
			}

			l.mu.Lock()
			if l.state == loggerClosed {
				l.mu.Unlock()
				l.drain(logger)
				return
			}
			if len(l.buffer) > 0 || l.dropped.Load() > 0 {
				l.mu.Unlock()
				continue
			}
			l.mu.Unlock()

			_ = logger.Close()
			logger = nil

			l.mu.Lock()
			if l.state == loggerClosed {
				hasPending := len(l.buffer) > 0 || l.dropped.Load() > 0
				l.mu.Unlock()
				if hasPending {
					logger = l.creator()
					if logger != nil {
						l.drain(logger)
					}
				}
				return
			}
			if len(l.buffer) == 0 && l.dropped.Load() == 0 {
				l.state = loggerIdle
				l.workerDone = nil
				l.mu.Unlock()
				return
			}
			l.mu.Unlock()

			logger = l.creator()
			if logger == nil {
				l.mu.Lock()
				if l.state == loggerRunning {
					l.state = loggerIdle
					l.workerDone = nil
				}
				l.mu.Unlock()
				return
			}
		}
	}
}

func (l *generalLogger) Handle(msg Message) {
	l.mu.Lock()
	if l.state == loggerClosed {
		l.mu.Unlock()
		return
	}
	select {
	case l.buffer <- msg:
	default:
		l.dropped.Add(1)
	}
	if l.state == loggerIdle {
		l.state = loggerRunning
		doneCh := make(chan struct{})
		l.workerDone = doneCh
		go l.run(doneCh)
	}
	l.mu.Unlock()
}

func (l *generalLogger) Close() error {
	l.mu.Lock()
	if l.state != loggerClosed {
		l.state = loggerClosed
		close(l.stopCh)
	}
	doneCh := l.workerDone
	l.mu.Unlock()

	if doneCh != nil {
		<-doneCh
	}
	return nil
}

type consoleLogWriter struct {
	logger *log.Logger
}

func (w *consoleLogWriter) Write(s string) error {
	w.logger.Print(s)
	return nil
}

func (w *consoleLogWriter) Close() error {
	return nil
}

type fileLogWriter struct {
	file   *os.File
	logger *log.Logger
}

func (w *fileLogWriter) Write(s string) error {
	w.logger.Print(s)
	return nil
}

func (w *fileLogWriter) Close() error {
	return w.file.Close()
}

// CreateStdoutLogWriter returns a LogWriterCreator that creates LogWriter for stdout.
func CreateStdoutLogWriter() WriterCreator {
	return func() Writer {
		return &consoleLogWriter{
			logger: log.New(os.Stdout, "", log.Ldate|log.Ltime|log.Lmicroseconds),
		}
	}
}

// CreateStderrLogWriter returns a LogWriterCreator that creates LogWriter for stderr.
func CreateStderrLogWriter() WriterCreator {
	return func() Writer {
		return &consoleLogWriter{
			logger: log.New(os.Stderr, "", log.Ldate|log.Ltime|log.Lmicroseconds),
		}
	}
}

// CreateFileLogWriter returns a LogWriterCreator that creates LogWriter for the given file.
func CreateFileLogWriter(path string) (WriterCreator, error) {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	file.Close()
	return func() Writer {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return nil
		}
		return &fileLogWriter{
			file:   file,
			logger: log.New(file, "", log.Ldate|log.Ltime|log.Lmicroseconds),
		}
	}, nil
}

func init() {
	RegisterHandler(NewLogger(CreateStdoutLogWriter()))
}
