package log // import "github.com/xtls/xray-core/common/log"

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common/serial"
)

// Message is the interface for all log messages.
type Message interface {
	String() string
}

// Handler is the interface for log handler.
type Handler interface {
	Handle(msg Message)
}

// GeneralMessage is a general log message that can contain all kind of content.
type GeneralMessage struct {
	Severity Severity
	Content  interface{}
}

// String implements Message.
func (m *GeneralMessage) String() string {
	return serial.Concat("[", m.Severity, "] ", m.Content)
}

// Record writes a message into log stream.
func Record(msg Message) {
	if h := currentHandler.Load(); h != nil && h.handler != nil {
		h.handler.Handle(msg)
	}
}

type SeverityLogger interface {
	Handler
	Severity() Severity
}

func GetSeverity() Severity {
	if h := currentHandler.Load(); h != nil {
		return h.severity
	}
	return Severity_Debug
}

type registeredHandler struct {
	handler  Handler
	severity Severity
}

var currentHandler atomic.Pointer[registeredHandler]

// RegisterHandler registers a new handler as current log handler. Previous registered handler will be discarded.
func RegisterHandler(handler Handler) {
	if handler == nil {
		return // silently ignore nil handler rather than crashing the process
	}
	sev := Severity_Debug
	if sh, ok := handler.(SeverityLogger); ok {
		sev = sh.Severity()
	}
	currentHandler.Store(&registeredHandler{handler: handler, severity: sev})
}

// ReplaceHandlerIfCurrent atomically swaps the active log handler to replacement
// if and only if current is still the registered handler.
func ReplaceHandlerIfCurrent(current, replacement Handler) {
	if current == nil || replacement == nil {
		return
	}
	sev := Severity_Debug
	if sh, ok := replacement.(SeverityLogger); ok {
		sev = sh.Severity()
	}
	next := &registeredHandler{handler: replacement, severity: sev}
	for {
		curPtr := currentHandler.Load()
		if curPtr == nil || curPtr.handler != current {
			return
		}
		if currentHandler.CompareAndSwap(curPtr, next) {
			return
		}
	}
}
