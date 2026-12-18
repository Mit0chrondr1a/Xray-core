package task

import (
	"sync"
	"time"
)

// Periodic is a task that runs periodically.
type Periodic struct {
	// Interval of the task being run
	Interval time.Duration
	// Execute is the task function
	Execute func() error

	access         sync.Mutex
	timer          *time.Timer
	running        bool
	executing      bool
	restartPending bool
	gen            uint64
}

func (t *Periodic) checkedExecute(gen uint64) error {
	t.access.Lock()
	if !t.running || t.gen != gen {
		t.access.Unlock()
		return nil
	}
	t.executing = true
	t.restartPending = false
	t.access.Unlock()

	err := t.Execute()

	t.access.Lock()
	if t.gen != gen {
		t.access.Unlock()
		return err
	}
	t.executing = false
	if err != nil && !t.restartPending {
		t.running = false
		t.access.Unlock()
		return err
	}
	t.restartPending = false
	if t.running {
		t.timer = time.AfterFunc(t.Interval, func() {
			t.checkedExecute(gen)
		})
	}
	t.access.Unlock()

	return err
}

// Start implements common.Runnable.
func (t *Periodic) Start() error {
	t.access.Lock()
	if t.running {
		if t.executing {
			t.restartPending = true
		}
		t.access.Unlock()
		return nil
	}
	t.running = true
	t.restartPending = false
	t.gen++
	gen := t.gen
	t.timer = time.AfterFunc(t.Interval, func() {
		t.checkedExecute(gen)
	})
	t.access.Unlock()

	return nil
}

// Close implements common.Closable.
func (t *Periodic) Close() error {
	t.access.Lock()
	defer t.access.Unlock()

	t.running = false
	t.executing = false
	t.restartPending = false
	t.gen++
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}

	return nil
}
