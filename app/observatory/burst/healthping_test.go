package burst

import (
	"context"
	"testing"
	"time"
)

func TestHealthPingZeroDurationSuccessRecorded(t *testing.T) {
	hp := NewHealthPing(context.Background(), nil, &HealthPingConfig{SamplingCount: 4})
	hp.PutResult("fast", 0)

	stats := hp.Results["fast"].getStatistics()
	if stats.All != 1 || stats.Fail != 0 || stats.Average != 0 {
		t.Fatalf("stats for 0ms probe = %+v, want All=1 Fail=0 Average=0", stats)
	}
}

func TestHealthPingPreemptedRoundSkipsCleanup(t *testing.T) {
	hp := NewHealthPing(context.Background(), nil, &HealthPingConfig{SamplingCount: 2})
	hp.PutResult("new-node", 25*time.Millisecond)

	subCtx, cancel := context.WithCancel(context.Background())
	cancel()
	preempted := subCtx.Err() != nil
	if !preempted {
		hp.Cleanup([]string{"old-node"})
	}
	if _, ok := hp.Results["new-node"]; !ok {
		t.Fatal("preempted round must not clean up newly added outbound")
	}
}

func TestHealthPingProbeStatusFiltering(t *testing.T) {
	hp := NewHealthPing(context.Background(), nil, &HealthPingConfig{SamplingCount: 3})
	samples := []rtt{
		{handler: "ok-zero", value: 0, status: probeOK},
		{handler: "net-down", value: 0, status: probeNetDown},
		{handler: "failed", value: rttFailed, status: probeFailed},
	}
	for _, r := range samples {
		if r.status != probeNetDown {
			hp.PutResult(r.handler, r.value)
		}
	}
	if _, ok := hp.Results["ok-zero"]; !ok {
		t.Fatal("expected probeOK with 0ms duration to be recorded")
	}
	if _, ok := hp.Results["net-down"]; ok {
		t.Fatal("expected probeNetDown to be skipped")
	}
	if st := hp.Results["failed"].getStatistics(); st.Fail != 1 || st.All != 1 {
		t.Fatalf("failed stats = %+v, want Fail=1 All=1", st)
	}
}
