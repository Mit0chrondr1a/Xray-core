package reality

import (
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type atomicStatCounter struct {
	val atomic.Int64
}

func (c *atomicStatCounter) Value() int64     { return c.val.Load() }
func (c *atomicStatCounter) Set(v int64) int64  { return c.val.Swap(v) }
func (c *atomicStatCounter) Add(v int64) int64  { return c.val.Add(v) }

func TestRealityConnImplementsBufWriterUnderStats(t *testing.T) {
	var _ buf.Writer = (*Conn)(nil)

	w := buf.NewWriter(&stat.CounterConnection{
		Connection:   &Conn{},
		WriteCounter: &atomicStatCounter{},
	})
	if _, isSeq := w.(*buf.SequentialWriter); isSeq {
		t.Fatal("expected *reality.Conn under *stat.CounterConnection to avoid buf.SequentialWriter")
	}
}
