package sandbox

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCoreCircuitTransitionsIgnoreStaleResults(t *testing.T) {
	var circuit coreCircuit
	now := time.Unix(1, 0)
	stale, ok := circuit.allow(now)
	if !ok {
		t.Fatal("new circuit rejected work")
	}
	for i := 0; i < 3; i++ {
		permit, ok := circuit.allow(now)
		if !ok {
			t.Fatal("closed circuit rejected work")
		}
		circuit.finish(permit, now, true)
	}
	circuit.finish(stale, now, false)
	if _, ok := circuit.allow(now.Add(mockCircuitPause - time.Nanosecond)); ok {
		t.Fatal("stale success or early clock closed the circuit")
	}
	now = now.Add(mockCircuitPause)
	probe, ok := circuit.allow(now)
	if !ok {
		t.Fatal("recovery probe rejected at exact boundary")
	}
	if _, ok := circuit.allow(now); ok {
		t.Fatal("second recovery probe admitted")
	}
	circuit.cancel(probe)
	probe, ok = circuit.allow(now)
	if !ok {
		t.Fatal("unused probe was not released")
	}
	circuit.finish(probe, now, true)
	if _, ok := circuit.allow(now); ok {
		t.Fatal("failed recovery did not reopen")
	}
	now = now.Add(mockCircuitPause)
	probe, ok = circuit.allow(now)
	if !ok {
		t.Fatal("later recovery probe rejected")
	}
	circuit.finish(probe, now, false)
	if _, ok := circuit.allow(now); !ok {
		t.Fatal("successful recovery did not close")
	}
}

func TestCoreCircuitCountsConsecutiveFailures(t *testing.T) {
	var circuit coreCircuit
	now := time.Unix(1, 0)
	for _, failed := range []bool{true, true, false, true, true} {
		permit, ok := circuit.allow(now)
		if !ok {
			t.Fatal("success did not reset the failure count")
		}
		circuit.finish(permit, now, failed)
	}
	permit, ok := circuit.allow(now)
	if !ok {
		t.Fatal("circuit opened before three consecutive failures")
	}
	circuit.finish(permit, now, true)
	if _, ok := circuit.allow(now); ok {
		t.Fatal("three consecutive failures did not open")
	}
}

func TestCoreCircuitAllowsOneConcurrentRecoveryProbe(t *testing.T) {
	var circuit coreCircuit
	now := time.Unix(1, 0)
	for i := 0; i < 3; i++ {
		permit, _ := circuit.allow(now)
		circuit.finish(permit, now, true)
	}
	var workers sync.WaitGroup
	var admitted atomic.Int64
	permits := make(chan corePermit, 64)
	for i := 0; i < 64; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if permit, ok := circuit.allow(now.Add(mockCircuitPause)); ok {
				admitted.Add(1)
				permits <- permit
			}
		}()
	}
	workers.Wait()
	if admitted.Load() != 1 {
		t.Fatal("concurrent recovery probes escaped the bound")
	}
	circuit.finish(<-permits, now.Add(mockCircuitPause), false)
	if _, ok := circuit.allow(now.Add(mockCircuitPause)); !ok {
		t.Fatal("recovered circuit stayed blocked")
	}
}
