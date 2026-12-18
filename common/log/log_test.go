package log_test

import (
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

type testLogger struct {
	value string
}

func (l *testLogger) Handle(msg log.Message) {
	l.value = msg.String()
}

func TestLogRecord(t *testing.T) {
	var logger testLogger
	log.RegisterHandler(&logger)

	ip := "8.8.8.8"
	log.Record(&log.GeneralMessage{
		Severity: log.Severity_Error,
		Content:  net.ParseAddress(ip),
	})

	if diff := cmp.Diff("[Error] "+ip, logger.value); diff != "" {
		t.Error(diff)
	}
}

type severityTestLogger struct {
	sev log.Severity
}

func (l *severityTestLogger) Handle(log.Message) {}
func (l *severityTestLogger) Severity() log.Severity {
	return l.sev
}

func TestRegisterAndReplaceHandlerConcurrentRace(t *testing.T) {
	warn := &severityTestLogger{sev: log.Severity_Warning}
	dbg := &severityTestLogger{sev: log.Severity_Debug}
	defer log.RegisterHandler(dbg)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				log.RegisterHandler(warn)
				log.ReplaceHandlerIfCurrent(warn, dbg)
				sev := log.GetSeverity()
				if sev != log.Severity_Warning && sev != log.Severity_Debug {
					t.Errorf("unexpected severity: %v", sev)
					return
				}
			}
		}()
	}
	wg.Wait()
}
