package errors_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	. "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
)

func TestError(t *testing.T) {
	err := New("TestError")
	if v := err.Error(); !strings.Contains(v, "TestError") {
		t.Error("error: ", v)
	}

	err = New("TestError2").Base(io.EOF)
	if v := err.Error(); !strings.Contains(v, "EOF") {
		t.Error("error: ", v)
	}

	err = New("TestError3").Base(io.EOF)
	err = New("TestError4").Base(err)
	if v := err.Error(); !strings.Contains(v, "EOF") {
		t.Error("error: ", v)
	}
}

func TestErrorMessage(t *testing.T) {
	data := []struct {
		err error
		msg string
	}{
		{
			err: New("a").Base(New("b")),
			msg: "common/errors_test: a > common/errors_test: b",
		},
	}

	for _, d := range data {
		if diff := cmp.Diff(d.msg, d.err.Error()); diff != "" {
			t.Error(diff)
		}
	}
}

type testSevHandler log.Severity

func (h testSevHandler) Handle(log.Message) {}
func (h testSevHandler) Severity() log.Severity {
	return log.Severity(h)
}

func BenchmarkLogDebugDisabled(b *testing.B) {
	log.RegisterHandler(testSevHandler(log.Severity_Warning))
	defer log.RegisterHandler(testSevHandler(log.Severity_Debug))
	ctx := context.Background()
	dyn := "example.com"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		LogDebug(ctx, "prefix ", dyn, " ", i)
	}
}
