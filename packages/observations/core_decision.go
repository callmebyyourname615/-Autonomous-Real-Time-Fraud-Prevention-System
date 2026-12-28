package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// shadowCooldownKey preserves the local composite escalation across worker restarts.
func shadowCooldownKey(entity string, rules []string) string {
	hits := map[string]bool{}
	for _, rule := range rules {
		hits[rule] = true
	}
	parts := []string{"W2"}
	for _, id := range []string{"R001", "R009", "R017", "R047"} {
		if hits[id] {
			parts = append(parts, id)
		}
	}
	for _, id := range []string{"C001", "C002", "C005", "C007"} {
		if hits[id] {
			parts = append(parts, id)
			break
		}
	}
	return strings.Join(append(parts, entity), "|")
}

type CoreRuleEvaluation struct {
	RuleID string `json:"ruleId"`
	State  string `json:"state"`
}

type CoreDecisionRecord struct {
	WindowSeconds  int64                `json:"windowSeconds"`
	SourceID       int64                `json:"sourceId"`
	EventID        int64                `json:"eventId"`
	TransactionAt  string               `json:"transactionAt"`
	FromMember     string               `json:"fromMember"`
	ToMember       string               `json:"toMember"`
	State          string               `json:"state"`
	Score          int                  `json:"score"`
	MatchedRules   []string             `json:"matchedRules"`
	ReasonCodes    []string             `json:"reasonCodes"`
	Rules          []CoreRuleEvaluation `json:"rules,omitempty"`
	Sources        map[string]string    `json:"sources,omitempty"`
	ComponentScore map[string]int       `json:"componentScores,omitempty"`
}

type CoreDecisionBatch struct {
	FeatureStoreState string               `json:"featureStoreState"`
	ModelDigests      map[string]string    `json:"modelDigests"`
	Contract          string               `json:"contract"`
	Configuration     string               `json:"configuration"`
	GeneratedAtUtc    string               `json:"generatedAtUtc"`
	LastObservedAt    time.Time            `json:"lastObservedAt"`
	LastEventID       int64                `json:"lastEventId"`
	ScoredRows        int                  `json:"scoredRows"`
	AlertedRows       int                  `json:"alertedRows"`
	SuppressedRows    int                  `json:"suppressedRows"`
	DeferredLateRows  int                  `json:"deferredLateRows"`
	InvalidRows       int                  `json:"invalidRows"`
	Watermark         time.Time            `json:"watermark"`
	ModelVersions     map[string]string    `json:"modelVersions"`
	Records           []CoreDecisionRecord `json:"records"`
}

func (b *CoreDecisionBatch) stageFile(path string) error {
	if path == "" {
		return nil
	}
	b.GeneratedAtUtc = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(b)
	if err != nil || writeFileAtomic(path+".pending", raw, 0o600) != nil {
		return failure("CORE_DECISION_STAGE_FAILED")
	}
	return nil
}

func publishCoreDecisions(path string) error {
	if path == "" {
		return nil
	}
	if os.Rename(path+".pending", path) != nil {
		return failure("CORE_DECISION_PUBLISH_FAILED")
	}
	return nil
}

var coreRuleWindowSeconds = func() map[string]int64 {
	result := map[string]int64{}
	for seconds, rules := range map[int64]string{
		60: "R002 R020", 300: "R014 R015 R017 R019", 600: "R018 R036",
		900: "R006 R039 A008", 1800: "R038 A004 A006",
		3600:  "R004 R007 R021 R022 R023 R024 R025 R028 R033 R037",
		86400: "R026", 7 * 86400: "R040",
	} {
		for _, rule := range strings.Fields(rules) {
			result[rule] = seconds
		}
	}
	return result
}()

func coreRuleCoverage(matched []string, sources map[string]string, snap FeatureSnapshotRecord, currency string, windowSeconds int64) []CoreRuleEvaluation {
	hits := map[string]bool{}
	for _, id := range matched {
		hits[id] = true
	}
	result := make([]CoreRuleEvaluation, 0, 66)
	for _, prefix := range []struct {
		name  string
		count int
	}{{"R", 50}, {"C", 8}, {"A", 8}} {
		for n := 1; n <= prefix.count; n++ {
			id := fmt.Sprintf("%s%03d", prefix.name, n)
			state := "NO_MATCH"
			switch {
			case hits[id]:
				state = "MATCHED"
			case id == "R030":
				state = "UNAVAILABLE_CHANNEL_DATA"
			case id == "R016" || id == "R046" || id == "R048" || id == "R044":
				state = "NOT_APPLICABLE"
			case strings.Contains("|R001|R009|R010|C003|", "|"+id+"|") && sources["feedback"] != "LOADED":
				state = "UNAVAILABLE"
			case strings.Contains("|R011|R012|R013|R031|R035|R049|R050|C008|R047|", "|"+id+"|") && sources["signals"] != "AVAILABLE":
				state = "UNAVAILABLE"
			case strings.Contains("|R008|R043|R045|C004|", "|"+id+"|") && sources["graph"] != "LOADED":
				state = "UNAVAILABLE"
			case (id == "A002" || id == "A003") && sources["iforest"] != "LOADED":
				state = "UNAVAILABLE"
			case id == "R028" && sources["receiverBaseline"] != "AVAILABLE":
				state = "INSUFFICIENT_HISTORY"
			case strings.Contains("|R003|R005|R007|R032|A001|A008|", "|"+id+"|") && snap.SenderHasBaseline == 0:
				state = "INSUFFICIENT_HISTORY"
			case currency != "LAK" && strings.Contains("|R006|R018|R019|R021|R022|R023|R024|R026|R027|R028|R033|R034|R036|R037|R038|R039|R040|C001|C005|C007|A001|A002|A003|A004|A005|A006|A007|A008|", "|"+id+"|"):
				state = "NOT_APPLICABLE"
			}
			if state == "NO_MATCH" && windowSeconds < coreRuleWindowSeconds[id] {
				state = "WARMING_UP"
			}
			result = append(result, CoreRuleEvaluation{RuleID: id, State: state})
		}
	}
	return result
}

func mergeCoreAlerts(alerts []shadowAlertPayload) []shadowAlertPayload {
	result := make([]shadowAlertPayload, 0, len(alerts))
	positions := map[string]int{}
	for _, alert := range alerts {
		key := fmt.Sprintf("%s|%d|%s", alert.ObservedAt.UTC().Format(time.RFC3339Nano), alert.EventID, alert.AlertEntityHash)
		if index, exists := positions[key]; exists && alert.SourceID > 0 && result[index].SourceID == alert.SourceID {
			prior := &result[index]
			prior.MatchedRules = uniqueCoreStrings(append(prior.MatchedRules, alert.MatchedRules...))
			prior.ReasonCodes = mergeCoreReasons(append(prior.ReasonCodes, alert.ReasonCodes...))
			continue
		}
		positions[key] = len(result)
		result = append(result, alert)
	}
	return result
}

func uniqueCoreStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func recoverCoreDecisions(path, configuration string, cursor time.Time, eventID int64) (*CoreDecisionBatch, error) {
	if path == "" {
		return nil, nil
	}
	for _, name := range []string{path + ".pending", path} {
		raw, err := os.ReadFile(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, failure("CORE_DECISION_RECOVERY_READ_FAILED")
		}
		var batch CoreDecisionBatch
		if json.Unmarshal(raw, &batch) != nil || batch.Contract != "lmps-core-decision-batch-v1" {
			return nil, failure("CORE_DECISION_RECOVERY_INVALID")
		}
		if batch.Configuration != configuration {
			continue
		}
		committed := batch.LastObservedAt.Before(cursor) ||
			(batch.LastObservedAt.Equal(cursor) && batch.LastEventID <= eventID)
		if !committed {
			continue
		}
		if name == path+".pending" {
			if err := publishCoreDecisions(path); err != nil {
				return nil, err
			}
		}
		return &batch, nil
	}
	return nil, nil
}

func appendDeferredCoreDecision(path string, record CoreDecisionRecord) error {
	if path == "" {
		return nil
	}
	path += ".deferred.jsonl"
	if info, err := os.Stat(path); err == nil && info.Size() >= 16*1024*1024 {
		if os.Rename(path, path+".1") != nil {
			return failure("CORE_DEFERRED_ROTATION_FAILED")
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return failure("CORE_DEFERRED_WRITE_FAILED")
	}
	encodeErr := json.NewEncoder(file).Encode(record)
	syncErr := file.Sync()
	closeErr := file.Close()
	if encodeErr != nil || syncErr != nil || closeErr != nil {
		return failure("CORE_DEFERRED_WRITE_FAILED")
	}
	return nil
}

func mergeCoreReasons(values []string) []string {
	seen := map[string]bool{}
	facts := map[string]string{}
	conflicts := map[string]bool{}
	var binding *alertProvenance
	var result []string
	for _, value := range values {
		if seen[value] {
			continue
		}
		seen[value] = true
		if strings.HasPrefix(value, "FACT:") {
			key, content, valid := strings.Cut(strings.TrimPrefix(value, "FACT:"), "=")
			if valid {
				if prior, found := facts[key]; found && prior != content {
					conflicts[key] = true
					// Keep both values so the consumer can reject a conflicting wave.
					if strings.HasPrefix(value, decisionScoreFactPrefix) || strings.HasPrefix(value, decisionEvidenceFactPrefix) {
						result = append(result, value)
					}
					continue
				}
				facts[key] = content
				if strings.HasPrefix(value, decisionEvidenceFactPrefix) && len(content) <= maxAlertEvidenceBytes {
					var meta struct {
						Provenance alertProvenance `json:"provenance"`
					}
					if json.Unmarshal([]byte(content), &meta) == nil {
						// Only binding and engine identity must agree across waves.
						meta.Provenance.Models = [3]alertEvidenceModel{}
						if binding != nil && *binding != meta.Provenance {
							conflicts["DECISION_EVIDENCE_V1_PROVENANCE"] = true
						}
						binding = &meta.Provenance
					}
				}
			}
		}
		result = append(result, value)
	}
	if len(conflicts) > 0 {
		marker := fmt.Sprintf("FACT:EVIDENCE_CONFLICTS=%d", len(conflicts))
		if !seen[marker] {
			result = append(result, marker)
		}
	}
	return result
}

func coreModelDigest(model any) string {
	raw, err := json.Marshal(model)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
