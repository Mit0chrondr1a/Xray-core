package core

import (
	"context"
	"errors"
	"testing"
)

type stubFeature struct {
	id         int
	startErr   error
	startCalls int
	closeCalls int
}

func (f *stubFeature) Type() interface{} { return f }

func (f *stubFeature) Start() error {
	f.startCalls++
	return f.startErr
}

func (f *stubFeature) Close() error {
	f.closeCalls++
	return nil
}

func TestInstanceRestartDoesNotDoubleCount(t *testing.T) {
	before := runningInstanceCount.Load()
	f := &stubFeature{id: 1}
	inst := &Instance{ctx: context.Background()}
	if err := inst.AddFeature(f); err != nil {
		t.Fatalf("AddFeature() error = %v", err)
	}

	if err := inst.Start(); err != nil {
		t.Fatalf("first Start() error = %v", err)
	}
	if got := runningInstanceCount.Load(); got != before+1 {
		t.Fatalf("runningInstanceCount after first Start = %d, want %d", got, before+1)
	}

	if err := inst.Start(); err != nil {
		t.Fatalf("second Start() error = %v", err)
	}
	if f.startCalls != 1 {
		t.Fatalf("feature Start() calls = %d, want 1", f.startCalls)
	}
	if got := runningInstanceCount.Load(); got != before+1 {
		t.Fatalf("runningInstanceCount after second Start = %d, want %d", got, before+1)
	}

	if err := inst.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	if inst.IsRunning() {
		t.Fatal("expected IsRunning() == false after Close()")
	}
	if got := runningInstanceCount.Load(); got != before {
		t.Fatalf("runningInstanceCount after Close = %d, want %d", got, before)
	}

	if err := inst.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if got := runningInstanceCount.Load(); got != before {
		t.Fatalf("runningInstanceCount after second Close = %d, want %d", got, before)
	}
}

func TestInstanceStartFailureRevertsRunningCount(t *testing.T) {
	before := runningInstanceCount.Load()
	wantErr := errors.New("boom")
	f1 := &stubFeature{id: 1}
	f2 := &stubFeature{id: 2, startErr: wantErr}
	inst := &Instance{ctx: context.Background()}
	if err := inst.AddFeature(f1); err != nil {
		t.Fatalf("AddFeature(f1) error = %v", err)
	}
	if err := inst.AddFeature(f2); err != nil {
		t.Fatalf("AddFeature(f2) error = %v", err)
	}

	if err := inst.Start(); !errors.Is(err, wantErr) {
		t.Fatalf("Start() error = %v, want %v", err, wantErr)
	}
	if inst.IsRunning() {
		t.Fatal("expected IsRunning() == false after failed Start()")
	}
	if f1.closeCalls != 1 {
		t.Fatalf("f1 Close() rollback calls = %d, want 1", f1.closeCalls)
	}
	if got := runningInstanceCount.Load(); got != before {
		t.Fatalf("runningInstanceCount after failed Start = %d, want %d", got, before)
	}
}

func TestNewInstanceCloseCancelsContext(t *testing.T) {
	inst, err := New(&Config{})
	if err != nil {
		t.Fatalf("New(&Config{}) error = %v", err)
	}
	if inst.ctx.Err() != nil {
		t.Fatalf("new instance ctx.Err() = %v, want nil", inst.ctx.Err())
	}
	if err := inst.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !errors.Is(inst.ctx.Err(), context.Canceled) {
		t.Fatalf("closed instance ctx.Err() = %v, want context.Canceled", inst.ctx.Err())
	}
}
