package sandbox

import (
	"sync"
	"time"
)

// Synthetic per-handler settings; production budgets and fallback policy remain pending.
const (
	mockAdmissionLimit  = 128
	mockCircuitFailures = 3
	mockCircuitPause    = 30 * time.Second
)

type corePermit struct{ generation uint64 }

// shortcut: state resets per handler restart; shared policy awaits the approved topology.
type coreCircuit struct {
	mu         sync.Mutex
	generation uint64
	failures   int
	openUntil  time.Time
	probe      bool
}

func (c *coreCircuit) allow(now time.Time) (corePermit, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.openUntil.IsZero() {
		if now.Before(c.openUntil) || c.probe {
			return corePermit{}, false
		}
		c.probe = true
	}
	return corePermit{c.generation}, true
}

func (c *coreCircuit) finish(permit corePermit, now time.Time, failed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if permit.generation != c.generation {
		return // An older request cannot undo a newer open/recovery transition.
	}
	if !failed {
		if c.probe {
			c.generation++
		}
		c.failures, c.probe, c.openUntil = 0, false, time.Time{}
		return
	}
	c.failures++
	if c.probe || c.failures >= mockCircuitFailures {
		c.generation++
		c.openUntil = now.Add(mockCircuitPause)
		c.probe = false
	}
}

func (c *coreCircuit) cancel(permit corePermit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if permit.generation == c.generation {
		c.probe = false
	}
}
