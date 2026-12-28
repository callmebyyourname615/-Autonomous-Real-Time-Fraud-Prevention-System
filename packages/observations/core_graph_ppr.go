package observations

import (
	"compress/gzip"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	CoreGraphRiskContract    = "lmps-core-graph-risk-v1"
	CoreGraphSummaryContract = "lmps-core-graph-summary-v1"
	maxGraphRiskEntries      = 50000
)

type GraphRiskNode struct {
	RiskScore           float64 `json:"riskScore"`
	MinHop              int     `json:"minHop"`
	LinkedSeeds         int     `json:"linkedSeeds"`
	SharedFraudReceiver bool    `json:"sharedFraudReceiver,omitempty"`
}

type CoreGraphRiskModel struct {
	Contract     string                   `json:"contract"`
	BuiltAtUtc   string                   `json:"builtAtUtc"`
	EdgesIndexed int                      `json:"edgesIndexed"`
	NodesIndexed int                      `json:"nodesIndexed"`
	SeedCount    int                      `json:"seedCount"`
	RiskyNodes   map[string]GraphRiskNode `json:"riskyNodes"` // keyed by full 64-char hash
	prefixIndex  map[string]GraphRiskNode // runtime O(1) 12-char prefix index
}

type CoreGraphSummary struct {
	Contract            string `json:"contract"`
	BuiltAtUtc          string `json:"builtAtUtc"`
	EdgesIndexed        int    `json:"edgesIndexed"`
	NodesIndexed        int    `json:"nodesIndexed"`
	SeedCount           int    `json:"seedCount"`
	PropagatedRiskNodes int    `json:"propagatedRiskNodes"`
	SharedFraudRecvCnt  int    `json:"sharedFraudReceivers"`
	MultiNetworkNodes   int    `json:"multiNetworkNodes"`
	Ready               bool   `json:"ready"`
}

func (g *CoreGraphRiskModel) buildPrefixIndex() {
	if g == nil {
		return
	}
	g.prefixIndex = make(map[string]GraphRiskNode, len(g.RiskyNodes))
	for k, v := range g.RiskyNodes {
		if len(k) >= 12 {
			p := k[:12]
			if cur, ok := g.prefixIndex[p]; !ok || v.RiskScore > cur.RiskScore {
				g.prefixIndex[p] = v
			}
		}
	}
}

func (g *CoreGraphRiskModel) Lookup(fullHash string) (GraphRiskNode, bool) {
	if g == nil || len(fullHash) < 12 {
		return GraphRiskNode{}, false
	}
	if v, ok := g.RiskyNodes[fullHash]; ok {
		return v, true
	}
	if g.prefixIndex == nil {
		g.buildPrefixIndex()
	}
	v, ok := g.prefixIndex[fullHash[:12]]
	return v, ok
}

// BuildGraphRiskModel performs 2-hop decaying Personalized Risk Propagation across the observed
// cross-bank transfer graph (Zero-PII hashes only) to unlock R008, R043, R045, and C004.
func BuildGraphRiskModel(snap *Wave2BaselineSnapshot, fb *CoreFeedbackState, alertRecords []FeatureSnapshotRecord) *CoreGraphRiskModel {
	outAdj := map[string][]string{}
	inAdj := map[string][]string{}
	nodes := map[string]struct{}{}
	edgesIndexed := 0

	if snap != nil {
		for src, dsts := range snap.SenderKnownPairs {
			nodes[src] = struct{}{}
			for _, dst := range dsts {
				if src == "" || dst == "" || src == dst {
					continue
				}
				nodes[dst] = struct{}{}
				outAdj[src] = append(outAdj[src], dst)
				inAdj[dst] = append(inAdj[dst], src)
				edgesIndexed++
			}
		}
		for dst, srcs := range snap.RecvSenders {
			nodes[dst] = struct{}{}
			seen := map[string]bool{}
			for _, existing := range inAdj[dst] {
				seen[existing] = true
			}
			for _, src := range srcs {
				if src == "" || dst == "" || src == dst || seen[src] {
					continue
				}
				seen[src] = true
				nodes[src] = struct{}{}
				outAdj[src] = append(outAdj[src], dst)
				inAdj[dst] = append(inAdj[dst], src)
				edgesIndexed++
			}
		}
	}

	// Collect seed risk scores (full hash -> weight). Match both full hashes and 12-char prefixes.
	seedWeights := map[string]float64{}
	prefixToFull := map[string][]string{}
	for n := range nodes {
		if len(n) >= 12 {
			prefixToFull[n[:12]] = append(prefixToFull[n[:12]], n)
		}
	}
	addSeedToken := func(tok string, weight float64) {
		tok = normalizeHexToken(tok)
		if tok == "" {
			return
		}
		if len(tok) == 64 {
			if weight > seedWeights[tok] {
				seedWeights[tok] = weight
			}
			return
		}
		for _, full := range prefixToFull[tok] {
			if weight > seedWeights[full] {
				seedWeights[full] = weight
			}
		}
	}

	if fb != nil && fb.Loaded {
		for tok := range fb.confirmedFraud {
			addSeedToken(tok, 1.0)
		}
		for tok := range fb.restricted {
			addSeedToken(tok, 1.0)
		}
		for tok := range fb.watchlist {
			addSeedToken(tok, 0.65)
		}
	}
	for _, rec := range alertRecords {
		if rec.AlertEligible == 1 {
			if rec.SenderPrefix12 != "" {
				addSeedToken(rec.SenderPrefix12, 0.50)
			}
			if rec.ReceiverPrefix12 != "" {
				addSeedToken(rec.ReceiverPrefix12, 0.50)
			}
		}
	}

	// Propagate risk 1-hop (decay 0.55) and 2-hop (decay 0.25) while tracking distinct seed linkages.
	type accNode struct {
		score        float64
		minHop       int
		seeds        map[string]struct{}
		inboundSeeds map[string]struct{} // distinct risky seeds that sent money INTO this node (R043)
	}
	acc := map[string]*accNode{}
	touch := func(node, seed string, hop int, addScore float64, inboundFromSeed bool) {
		if node == seed || addScore <= 0.01 {
			return
		}
		a := acc[node]
		if a == nil {
			a = &accNode{minHop: hop, seeds: map[string]struct{}{}, inboundSeeds: map[string]struct{}{}}
			acc[node] = a
		}
		if hop < a.minHop {
			a.minHop = hop
		}
		if _, already := a.seeds[seed]; !already {
			a.seeds[seed] = struct{}{}
			a.score = math.Min(1.0, a.score+addScore)
		}
		if inboundFromSeed {
			a.inboundSeeds[seed] = struct{}{}
		}
	}

	for seed, w := range seedWeights {
		// Hop 1 downstream (seed -> dst) & upstream (src -> seed)
		hop1 := make([]string, 0, len(outAdj[seed])+len(inAdj[seed]))
		for _, dst := range outAdj[seed] {
			touch(dst, seed, 1, w*0.55, true)
			hop1 = append(hop1, dst)
		}
		for _, src := range inAdj[seed] {
			touch(src, seed, 1, w*0.55, false)
			hop1 = append(hop1, src)
		}
		// Hop 2 (bounded to first 64 neighbors per hop1 node to prevent hub explosion)
		for _, mid := range hop1 {
			outs := outAdj[mid]
			if len(outs) > 64 {
				outs = outs[:64]
			}
			for _, n2 := range outs {
				touch(n2, seed, 2, w*0.25, false)
			}
			ins := inAdj[mid]
			if len(ins) > 64 {
				ins = ins[:64]
			}
			for _, n2 := range ins {
				touch(n2, seed, 2, w*0.25, false)
			}
		}
	}

	type scoredPair struct {
		hash string
		node GraphRiskNode
	}
	ranked := make([]scoredPair, 0, len(acc))
	for h, a := range acc {
		if a.score < 0.20 {
			continue
		}
		ranked = append(ranked, scoredPair{
			hash: h,
			node: GraphRiskNode{
				RiskScore:           math.Round(a.score*1000) / 1000,
				MinHop:              a.minHop,
				LinkedSeeds:         len(a.seeds),
				SharedFraudReceiver: len(a.inboundSeeds) >= 2,
			},
		})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].node.RiskScore != ranked[j].node.RiskScore {
			return ranked[i].node.RiskScore > ranked[j].node.RiskScore
		}
		return ranked[i].hash < ranked[j].hash
	})
	if len(ranked) > maxGraphRiskEntries {
		ranked = ranked[:maxGraphRiskEntries]
	}

	risky := make(map[string]GraphRiskNode, len(ranked))
	for _, p := range ranked {
		risky[p.hash] = p.node
	}
	m := &CoreGraphRiskModel{
		Contract:     CoreGraphRiskContract,
		BuiltAtUtc:   time.Now().UTC().Format(time.RFC3339),
		EdgesIndexed: edgesIndexed,
		NodesIndexed: len(nodes),
		SeedCount:    len(seedWeights),
		RiskyNodes:   risky,
	}
	m.buildPrefixIndex()
	return m
}

func SaveGraphRiskModel(path string, m *CoreGraphRiskModel) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	_, werr := gz.Write(raw)
	cerr := gz.Close()
	ferr := f.Close()
	if werr != nil || cerr != nil || ferr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
		return ferr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func LoadGraphRiskModel(path string) (*CoreGraphRiskModel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	var m CoreGraphRiskModel
	if err := json.NewDecoder(gz).Decode(&m); err != nil {
		return nil, err
	}
	if m.Contract != CoreGraphRiskContract {
		return nil, failure("CORE_GRAPH_CONTRACT_INVALID")
	}
	m.buildPrefixIndex()
	return &m, nil
}

// ApplyGraphRiskOverlay evaluates R008, R043, R045, and C004 in O(1) per transaction using the
// hot-reloaded multi-bank graph risk table. Strictly ALERT_ONLY with 15-minute cooldown.
func (e *Wave2Evaluator) ApplyGraphRiskOverlay(g *CoreGraphRiskModel, ev Wave1Event, dec Wave1Decision) Wave1Decision {
	if g == nil || len(g.RiskyNodes) == 0 || ev.AmountMinor < 1_000_000*100 {
		return dec
	}
	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}
	sRisk, sHit := g.Lookup(sHash)
	rRisk, rHit := g.Lookup(rHash)
	if !sHit && !rHit {
		return dec
	}

	matchedSet := map[string]bool{}
	for _, id := range dec.MatchedRules {
		matchedSet[id] = true
	}
	reasons := append([]string{}, dec.ReasonCodes...)
	score := dec.Score
	changed := false
	addRule := func(id, reason string, pts int) {
		if !matchedSet[id] {
			matchedSet[id] = true
			score += pts
			changed = true
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	// R008: Direct 1-hop connection to a confirmed/restricted fraud seed
	if (sHit && sRisk.MinHop == 1 && sRisk.RiskScore >= 0.50) || (rHit && rRisk.MinHop == 1 && rRisk.RiskScore >= 0.50) {
		addRule("R008", "R008_FRAUD_NETWORK_CONNECTION", 60)
	}
	// R043: Destination is a shared recipient of >= 2 flagged/restricted accounts
	if rHit && rRisk.SharedFraudReceiver {
		addRule("R043", "R043_SHARED_FRAUD_RECIPIENT", 50)
	}
	// R045: Connected to >= 2 independent fraud/risky seed networks
	if (sHit && sRisk.LinkedSeeds >= 2 && sRisk.RiskScore >= 0.65) || (rHit && rRisk.LinkedSeeds >= 2 && rRisk.RiskScore >= 0.65) {
		addRule("R045", "R045_MULTI_FRAUD_NETWORK_LINKS", 80)
	}
	// C004: Rapid consolidation (R004/R021/R023) flowing directly into a graph-risky network
	if rHit && rRisk.RiskScore >= 0.45 && (matchedSet["R004"] || matchedSet["R021"] || matchedSet["R023"]) {
		addRule("C004", "C004_CONSOLIDATION_TO_RISKY_NETWORK", 100)
	}

	if !changed {
		return dec
	}
	if score > 100 {
		score = 100
	}
	dec.Score = score
	dec.MatchedRules = make([]string, 0, len(matchedSet))
	for id := range matchedSet {
		dec.MatchedRules = append(dec.MatchedRules, id)
	}
	sort.Strings(dec.MatchedRules)
	dec.ReasonCodes = reasons

	if score == 100 && !dec.AlertEligible && !dec.CooldownSuppressed {
		alertEntity := sHash
		if rHit && (!sHit || rRisk.RiskScore > sRisk.RiskScore) {
			alertEntity = rHash
		}
		if alertEntity == "" {
			alertEntity = rHash
		}
		ts := ev.TxTime.In(wave1LaoZone).Unix()
		cdKey := "GR|" + alertEntity
		if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
			dec.CooldownSuppressed = true
		} else {
			e.lastAlertEpoch[cdKey] = ts
			dec.AlertEntityHash = alertEntity
			dec.AlertEligible = true
			dec.AlertAction = wave1AlertAction
		}
	}
	return dec
}

// RunTrainGraphRisk builds the Zero-PII multi-bank graph risk table offline (zero DB password required!).
func RunTrainGraphRisk(baselinePath, feedbackPath, featureDir, outModelPath, summaryPath string) (CoreGraphSummary, error) {
	var summary CoreGraphSummary

	// Read baseline snapshot directly
	f, err := os.Open(baselinePath)
	if err != nil {
		return summary, failure("CORE_GRAPH_BASELINE_UNAVAILABLE")
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return summary, failure("CORE_GRAPH_BASELINE_INVALID")
	}
	var snap Wave2BaselineSnapshot
	decErr := json.NewDecoder(gz).Decode(&snap)
	gz.Close()
	f.Close()
	if decErr != nil || snap.Contract != CoreBaselineContract {
		return summary, failure("CORE_GRAPH_BASELINE_INVALID")
	}

	var fb *CoreFeedbackState
	if feedbackPath != "" {
		fb, _ = LoadCoreFeedback(feedbackPath)
	}
	var alertRecs []FeatureSnapshotRecord
	if featureDir != "" {
		allRecs, err := LoadFeatureSnapshotsFromDir(featureDir, 150000)
		if err != nil {
			return summary, failure("CORE_GRAPH_FEATURE_READ_FAILED")
		}
		for _, r := range allRecs {
			if r.AlertEligible == 1 {
				alertRecs = append(alertRecs, r)
			}
		}
	}

	model := BuildGraphRiskModel(&snap, fb, alertRecs)
	if err := SaveGraphRiskModel(outModelPath, model); err != nil {
		return summary, failure("CORE_GRAPH_SAVE_FAILED")
	}

	sharedCnt, multiCnt := 0, 0
	for _, n := range model.RiskyNodes {
		if n.SharedFraudReceiver {
			sharedCnt++
		}
		if n.LinkedSeeds >= 2 {
			multiCnt++
		}
	}
	summary = CoreGraphSummary{
		Contract:            CoreGraphSummaryContract,
		BuiltAtUtc:          model.BuiltAtUtc,
		EdgesIndexed:        model.EdgesIndexed,
		NodesIndexed:        model.NodesIndexed,
		SeedCount:           model.SeedCount,
		PropagatedRiskNodes: len(model.RiskyNodes),
		SharedFraudRecvCnt:  sharedCnt,
		MultiNetworkNodes:   multiCnt,
		Ready:               true,
	}
	if summaryPath != "" {
		if raw, merr := json.MarshalIndent(summary, "", "  "); merr == nil {
			_ = writeFileAtomic(summaryPath, raw, 0o600)
		}
	}
	return summary, nil
}
