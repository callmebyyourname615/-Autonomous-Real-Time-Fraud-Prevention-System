package observations

import (
	"bufio"
	"container/heap"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type featureIdentity struct {
	source       int64
	from, to, at string
	file         string
	line         int
}

type selectedFeature struct {
	record     FeatureSnapshotRecord
	event      time.Time
	captured   time.Time
	historical bool
	file       string
	line       int
	index      int
	key        featureIdentity
}

func newerFeature(a, b *selectedFeature) bool {
	if !a.event.Equal(b.event) {
		return a.event.After(b.event)
	}
	if a.historical != b.historical {
		return !a.historical
	}
	if !a.captured.Equal(b.captured) {
		return a.captured.After(b.captured)
	}
	if a.record.SourceID != b.record.SourceID {
		return a.record.SourceID > b.record.SourceID
	}
	if a.file != b.file {
		return a.file > b.file
	}
	return a.line > b.line
}

// Keep the oldest selected row at the root so the cap always retains newer events.
type featureHeap []*selectedFeature

func (h featureHeap) Len() int           { return len(h) }
func (h featureHeap) Less(i, j int) bool { return newerFeature(h[j], h[i]) }
func (h featureHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *featureHeap) Push(value any) {
	item := value.(*selectedFeature)
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *featureHeap) Pop() any {
	old := *h
	item := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	item.index = -1
	return item
}

// LoadFeatureSnapshotsFromDir selects the latest unique events across live and historical files.
// Legacy live rows remain readable. Historical rows require point-in-time generation provenance.
func LoadFeatureSnapshotsFromDir(featureDir string, maxRows int) ([]FeatureSnapshotRecord, error) {
	entries, err := os.ReadDir(featureDir)
	if err != nil {
		return nil, err
	}
	selected := &featureHeap{}
	byIdentity := map[featureIdentity]*selectedFeature{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		if err := selectFeatureFile(filepath.Join(featureDir, entry.Name()), entry.Name(),
			selected, byIdentity, maxRows); err != nil {
			return nil, err
		}
	}
	sort.Slice(*selected, func(i, j int) bool { return newerFeature((*selected)[j], (*selected)[i]) })
	records := make([]FeatureSnapshotRecord, len(*selected))
	for i, item := range *selected {
		records[i] = item.record
	}
	return records, nil
}

func selectFeatureFile(path, name string, selected *featureHeap,
	byIdentity map[featureIdentity]*selectedFeature, maxRows int) error {
	file, err := os.Open(path)
	if err != nil {
		return failure("CORE_ML_FEATURE_OPEN_FAILED")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return failure("CORE_ML_FEATURE_STAT_FAILED")
	}
	// Bound this read even while the live writer keeps appending.
	scanner := bufio.NewScanner(io.LimitReader(file, info.Size()))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for line := 1; scanner.Scan(); line++ {
		if len(strings.TrimSpace(scanner.Text())) == 0 {
			continue
		}
		var record FeatureSnapshotRecord
		if json.Unmarshal(scanner.Bytes(), &record) != nil {
			return failure("CORE_ML_FEATURE_JSON_INVALID")
		}
		if record.Contract != CoreFeatureSnapContract {
			continue
		}
		historical := name == "features-historical.jsonl" || record.SampleReason == "HISTORICAL_1PCT"
		if historical && record.FeatureMethod != CoreHistoricalFeatureMethod {
			continue
		}
		at, valid := parseLaoWallTime(record.TxTimeLao)
		captured, _ := time.Parse(time.RFC3339Nano, record.CapturedAtUtc)
		if !valid {
			// Older live snapshots can carry only their capture clock.
			if historical || strings.TrimSpace(record.TxTimeLao) != "" || captured.IsZero() {
				return failure("CORE_ML_FEATURE_TIME_INVALID")
			}
			at = captured
		}
		key := featureIdentity{source: record.SourceID, from: record.FromMember,
			to: record.ToMember, at: at.UTC().Format(time.RFC3339Nano)}
		if record.SourceID <= 0 {
			// Rows without a stable source ID cannot safely be deduplicated.
			key.file, key.line = name, line
		}
		item := &selectedFeature{record: record, event: at, captured: captured,
			historical: historical, file: name, line: line, key: key}
		if prior, exists := byIdentity[key]; exists {
			if newerFeature(item, prior) {
				item.index = prior.index
				(*selected)[prior.index] = item
				byIdentity[key] = item
				heap.Fix(selected, item.index)
			}
			continue
		}
		if maxRows > 0 && selected.Len() >= maxRows {
			if !newerFeature(item, (*selected)[0]) {
				continue
			}
			old := heap.Pop(selected).(*selectedFeature)
			delete(byIdentity, old.key)
		}
		heap.Push(selected, item)
		byIdentity[key] = item
	}
	if scanner.Err() != nil {
		return failure("CORE_ML_FEATURE_READ_FAILED")
	}
	return nil
}
