package macosnetwork

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedSweepWaitsForResult(t *testing.T) {
	scope := t.Name()
	defer sweeps.Delete(scope)
	var calls atomic.Int32
	release := make(chan struct{})
	want := &sweep{until: time.Now().Add(time.Minute)}
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			if sharedSweep(scope, func() *sweep { calls.Add(1); <-release; return want }) != want {
				t.Error("empty sweep")
			}
		})
	}
	close(release)
	group.Wait()
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}
