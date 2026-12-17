package sandbox

import (
	"sync"
	"testing"
	"time"
)

func TestStageMetricsAreConcurrentAndBounded(t *testing.T) {
	store := NewStore(nil)
	var workers sync.WaitGroup
	for i := 0; i < 100; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			store.observe("dispatch", time.Millisecond, true)
			store.observe("PRIVATE-ACCOUNT-SENTINEL", time.Millisecond, false)
		}()
	}
	workers.Wait()
	if len(store.metrics.stages) != 1 || store.metrics.stages["dispatch"].count != 100 ||
		store.metrics.stages["dispatch"].errors != 100 || store.metrics.stages["dispatch"].buckets[0] != 100 {
		t.Fatal("lost samples or unbounded metric labels")
	}
}
