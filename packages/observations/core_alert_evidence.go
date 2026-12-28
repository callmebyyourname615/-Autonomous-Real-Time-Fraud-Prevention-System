package observations

import (
	"encoding/json"
	"regexp"
	"slices"
)

const (
	decisionEvidenceFactPrefix = "FACT:DECISION_EVIDENCE_V1_"
	maxAlertEvidenceBytes      = 8192
)

var (
	evidenceVersion  = regexp.MustCompile(`^[A-Za-z0-9_.:+-]{1,96}$`)
	evidenceDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	evidencePolicyID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	evidenceRuleID   = regexp.MustCompile(`^[A-Z][0-9]{3}$`)
)

type alertEvidenceModel struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type alertProvenance struct {
	Configuration string                `json:"configuration"`
	PolicyID      string                `json:"policyId"`
	PolicyVersion string                `json:"policyVersion"`
	Wave2SHA256   string                `json:"wave2Sha256"`
	Wave3SHA256   string                `json:"wave3Sha256"`
	EngineVersion string                `json:"engineVersion"`
	Models        [3]alertEvidenceModel `json:"models"`
}

func newAlertProvenance(configuration string, binding shadowBinding) alertProvenance {
	return alertProvenance{
		Configuration: configuration, PolicyID: binding.PolicyID, PolicyVersion: binding.Version,
		Wave2SHA256: binding.Wave2SHA256, Wave3SHA256: binding.Wave3SHA256,
		EngineVersion: ShadowRulesContract,
		Models: [3]alertEvidenceModel{
			{Name: "graph", State: "NOT_APPLICABLE"},
			{Name: "iforest", State: "NOT_APPLICABLE"},
			{Name: "supervised", State: "NOT_APPLICABLE"},
		},
	}
}

// Snapshot the in-memory versions and digests used by the Wave1_2 overlays.
func (p alertProvenance) withModels(batch CoreDecisionBatch) alertProvenance {
	for i := range p.Models {
		m := &p.Models[i]
		version, loaded := batch.ModelVersions[m.Name]
		if !loaded {
			m.State = "UNAVAILABLE"
			continue
		}
		m.Version, m.Digest = version, batch.ModelDigests[m.Name]
		m.State = "LOADED"
		if m.Name == "supervised" {
			m.State = "LOADED_UNVERIFIED"
		}
	}
	return p
}

func (p alertProvenance) valid() bool {
	if !evidenceDigest.MatchString(p.Configuration) || !evidencePolicyID.MatchString(p.PolicyID) ||
		!evidenceVersion.MatchString(p.PolicyVersion) || !evidenceDigest.MatchString(p.Wave2SHA256) ||
		!evidenceDigest.MatchString(p.Wave3SHA256) || p.EngineVersion != ShadowRulesContract {
		return false
	}
	for i, name := range [...]string{"graph", "iforest", "supervised"} {
		m := p.Models[i]
		if m.Name != name {
			return false
		}
		switch m.State {
		case "LOADED", "LOADED_UNVERIFIED":
			if !evidenceVersion.MatchString(m.Version) || !evidenceDigest.MatchString(m.Digest) {
				return false
			}
		case "NOT_APPLICABLE", "UNAVAILABLE":
			if m.Version != "" || m.Digest != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type alertEvidenceRule struct {
	ID        string   `json:"id"`
	Families  []string `json:"families"`
	Readiness string   `json:"readiness"`
	Gaps      []string `json:"gaps"`
}

type alertEvidence struct {
	Contract              string              `json:"contract"`
	Wave                  string              `json:"wave"`
	Kind                  string              `json:"kind"`
	DataReadiness         string              `json:"dataReadiness"`
	FraudStatus           string              `json:"fraudStatus"`
	HistoryCoverage       string              `json:"historyCoverage"`
	Freshness             string              `json:"freshness"`
	ObservedWindowSeconds *int64              `json:"observedWindowSeconds"`
	Families              []string            `json:"families"`
	Rules                 []alertEvidenceRule `json:"rules"`
	Limitations           []string            `json:"limitations"`
	Provenance            alertProvenance     `json:"provenance"`
}

type evidenceContext struct {
	provenance                                                 alertProvenance
	kind                                                       string
	window                                                     *int64
	signalsReadable, feedbackLoaded, graphReady, graphHasNodes bool

	senderMedian, senderPeers, senderRate, senderCurrency, senderP95, receiveOnly bool
	receiverMedian, receiverPeers, priorSenderInflow                              bool
}

// Capture only the account-specific inputs that existed before learning this transfer.
func (ctx evidenceContext) withBaselines(e *Wave2Evaluator, ev Wave1Event) evidenceContext {
	if ev.FromMember != "" && ev.FromAccount != "" {
		sender := EntityHash(ev.FromMember, ev.FromAccount)
		ctx.senderMedian = e.w1.frozenMedians[sender] > 0
		ctx.senderPeers = len(e.w1.frozenKnownPairs[sender]) > 0
		ctx.senderRate = e.frozenSenderHourlyRate[sender] > 0
		ctx.senderCurrency = len(e.frozenSenderCcys[sender]) > 0
		ctx.receiveOnly = e.frozenReceiveOnly[sender]
		ctx.senderP95 = e.fpV2 != nil && e.fpV2.SenderP95[sender] > 0
		ctx.priorSenderInflow = e.frozenRecvMedians[sender] > 0
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		receiver := EntityHash(ev.ToMember, ev.ToAccount)
		ctx.receiverMedian = e.frozenRecvMedians[receiver] > 0
		ctx.receiverPeers = len(e.frozenRecvSenders[receiver]) > 0
	}
	return ctx
}

func (alert shadowAlertPayload) withDecisionEvidence(ctx evidenceContext) shadowAlertPayload {
	wave := alert.EngineWave
	if !ctx.provenance.valid() || (ctx.window != nil && (*ctx.window < 0 || *ctx.window > 1<<53-1 || ctx.kind != "TRANSFER")) {
		return alert
	}
	switch wave {
	case "WAVE1_2":
		if ctx.kind != "TRANSFER" {
			return alert
		}
	case "WAVE3":
		if ctx.kind != "TRANSFER" && ctx.kind != "INQUIRY" {
			return alert
		}
	case "OFFPATH_GRAPH":
		if ctx.kind != "OFFPATH_GRAPH" {
			return alert
		}
	default:
		return alert
	}
	for _, m := range ctx.provenance.Models {
		if (wave == "WAVE1_2" && m.State == "NOT_APPLICABLE") || (wave != "WAVE1_2" && m.State != "NOT_APPLICABLE") {
			return alert
		}
	}
	ids := uniqueCoreStrings(alert.MatchedRules)
	if len(ids) == 0 || len(ids) > 66 {
		return alert
	}
	evidence := alertEvidence{
		Contract: "lmps-alert-evidence-v1", Wave: wave, Kind: ctx.kind, DataReadiness: "UNAVAILABLE",
		FraudStatus: "UNCONFIRMED", HistoryCoverage: "UNVERIFIED", Freshness: "UNVERIFIED",
		ObservedWindowSeconds: ctx.window, Provenance: ctx.provenance,
		Limitations: []string{"FRESHNESS_UNVERIFIED", "HISTORY_COVERAGE_UNVERIFIED"},
	}
	for _, id := range ids {
		if !evidenceRuleID.MatchString(id) {
			return alert
		}
		rule := ctx.rule(wave, id, alert.ReasonCodes)
		if rule.Readiness == "PARTIAL" {
			evidence.DataReadiness = "PARTIAL"
		}
		evidence.Rules = append(evidence.Rules, rule)
		evidence.Families = append(evidence.Families, rule.Families...)
		evidence.Limitations = append(evidence.Limitations, rule.Gaps...)
	}
	families := uniqueCoreStrings(evidence.Families)
	if len(families) < len(evidence.Families) && evidence.DataReadiness == "PARTIAL" {
		evidence.Limitations = append(evidence.Limitations, "CORRELATED_INPUTS")
	}
	evidence.Families = families
	evidence.Limitations = uniqueCoreStrings(evidence.Limitations)
	if len(evidence.Limitations) > 16 {
		return alert
	}
	raw, err := json.Marshal(evidence)
	if err == nil && len(raw) <= maxAlertEvidenceBytes {
		alert.ReasonCodes = append(alert.ReasonCodes, decisionEvidenceFactPrefix+wave+"="+string(raw))
	}
	return alert
}

// Only matched rules are assessed. A window or loaded feed cannot establish completeness.
func (ctx evidenceContext) rule(wave, id string, reasons []string) alertEvidenceRule {
	r := alertEvidenceRule{ID: id, Readiness: "PARTIAL", Gaps: []string{"WINDOW_COVERAGE_UNVERIFIED"}}
	switch {
	case wave == "WAVE1_2":
		ctx.transferRule(&r, reasons)
	case ctx.kind == "INQUIRY":
		switch id {
		case "R016":
			r.Families = []string{"INQUIRY_ACTIVITY", "VELOCITY"}
		case "R046":
			r.Families = []string{"INQUIRY_ACTIVITY", "RECIPIENT_PATTERN", "VELOCITY"}
		case "R048":
			r.Families = []string{"IDENTITY_INTEGRITY", "INQUIRY_ACTIVITY", "VELOCITY"}
			if slices.Contains(reasons, "R048_INQUIRY_ACCOUNT_BLOCKED_BY_LAW") {
				r.Families = []string{"EXTERNAL_INTELLIGENCE", "INQUIRY_ACTIVITY"}
				r.Gaps = []string{"RESTRICTION_STATUS_UNVERIFIED"}
			}
		}
	case wave == "WAVE3":
		switch id {
		case "R041", "R042", "C006":
			r.Families = []string{"AMOUNT", "FLOW", "TIMING", "TRANSFER_GRAPH"}
		case "R047":
			r.Families = []string{"IDENTITY_INTEGRITY", "INQUIRY_ACTIVITY", "RECIPIENT_PATTERN"}
			if slices.Contains(reasons, "R047_UNINQUIRED_P2P_AFTER_MASS_PROBES") || slices.Contains(reasons, "R047_UNINQUIRED_P2P_AFTER_PROBES") {
				r.Families = append(r.Families, "AMOUNT", "VELOCITY")
			}
		}
	case wave == "OFFPATH_GRAPH" && id == "R044":
		r.Families = []string{"AMOUNT", "FLOW", "TRANSFER_GRAPH"}
	}
	if len(r.Families) == 0 {
		return alertEvidenceRule{ID: id, Families: []string{"UNKNOWN"}, Readiness: "UNAVAILABLE", Gaps: []string{"RULE_UNMAPPED"}}
	}
	if slices.Contains(r.Families, "INQUIRY_ACTIVITY") {
		r.require(ctx.signalsReadable, "INQUIRY_FEED_UNAVAILABLE")
		r.Gaps = append(r.Gaps, "INQUIRY_FEED_UNVERIFIED")
	}
	r.Families = uniqueCoreStrings(r.Families)
	r.Gaps = uniqueCoreStrings(r.Gaps)
	return r
}

func (r *alertEvidenceRule) require(available bool, gap string) {
	if !available {
		r.Gaps = append(r.Gaps, gap)
	}
}

func (ctx evidenceContext) transferRule(r *alertEvidenceRule, reasons []string) {
	switch r.ID {
	case "R001", "R009", "R010", "C003":
		r.Families = []string{"EXTERNAL_INTELLIGENCE"}
		r.Gaps = []string{"FEEDBACK_AUTHORITY_UNVERIFIED"}
		r.require(ctx.feedbackLoaded, "FEEDBACK_UNAVAILABLE")
		if r.ID == "C003" {
			r.Families = append(r.Families, "AMOUNT", "RECIPIENT_PATTERN", "TIMING")
			r.Gaps = append(r.Gaps, "WINDOW_COVERAGE_UNVERIFIED")
		}
	case "R011", "R012", "R013", "R031", "R035", "R049", "R050", "C008":
		r.Families = []string{"EXTERNAL_INTELLIGENCE"}
		r.Gaps = []string{"MEMBER_SIGNALS_UNVERIFIED"}
		r.require(ctx.signalsReadable, "MEMBER_SIGNALS_UNAVAILABLE")
		switch r.ID {
		case "R031":
			r.Families = append(r.Families, "AMOUNT", "RECIPIENT_PATTERN")
		case "R035":
			r.Families = append(r.Families, "AMOUNT")
		case "R049", "R050", "C008":
			r.Families = append(r.Families, "DEVICE_AUTH")
			if r.ID == "C008" {
				r.Families = append(r.Families, "AMOUNT")
			}
		}
	case "R002", "R014":
		r.Families = []string{"VELOCITY"}
	case "R003", "R005", "C002":
		r.Families = []string{"AMOUNT", "HISTORY_BASELINE"}
		r.Gaps = []string{"BASELINE_COVERAGE_UNVERIFIED"}
		if r.ID != "R005" {
			r.Families = append(r.Families, "RECIPIENT_PATTERN")
			r.require(ctx.senderPeers, "SENDER_PEERS_UNAVAILABLE")
		}
		if r.ID == "R003" && slices.Contains(reasons, "R003_NEW_RECIPIENT_WITH_R038") {
			r.Gaps = append(r.Gaps, "WINDOW_COVERAGE_UNVERIFIED")
		}
		if r.ID != "R003" || slices.Contains(reasons, "R003_LARGE_NEW_RECIPIENT") {
			r.require(ctx.senderMedian, "SENDER_BASELINE_UNAVAILABLE")
		}
		if r.ID == "C002" {
			r.Families = append(r.Families, "TIMING")
		}
	case "R004", "R015", "R022":
		r.Families = []string{"RECIPIENT_PATTERN", "VELOCITY"}
	case "R006", "R021", "R026", "A006":
		r.Families = []string{"AMOUNT", "FLOW", "VELOCITY"}
	case "R007":
		r.Families = []string{"HISTORY_BASELINE", "VELOCITY"}
		r.require(ctx.senderRate, "SENDER_RATE_UNAVAILABLE")
	case "R017":
		r.Families = []string{"IDENTITY_INTEGRITY", "VELOCITY"}
		if slices.Contains(reasons, "R017_ACCOUNT_BLOCKED_BY_LAW") {
			r.Families = []string{"EXTERNAL_INTELLIGENCE", "IDENTITY_INTEGRITY"}
			r.Gaps = []string{"RESTRICTION_STATUS_UNVERIFIED"}
		}
	case "R018", "R020":
		r.Families = []string{"TIMING", "VELOCITY"}
	case "R019", "R036", "R039":
		r.Families = []string{"AMOUNT", "VELOCITY"}
		if r.ID == "R039" {
			r.Families = append(r.Families, "RECIPIENT_PATTERN")
		}
	case "R023", "R024", "C001", "A007":
		r.Families = []string{"AMOUNT", "FLOW", "RECIPIENT_PATTERN", "VELOCITY"}
		if r.ID == "A007" {
			r.Families = append(r.Families, "TIMING")
		}
	case "R025":
		r.Families = []string{"HISTORY_BASELINE", "RECIPIENT_PATTERN", "VELOCITY"}
		r.require(ctx.receiverPeers, "RECEIVER_PEERS_UNAVAILABLE")
	case "R027":
		r.Families = []string{"AMOUNT", "HISTORY_BASELINE", "TIMING"}
	case "R028":
		r.Families = []string{"AMOUNT", "FLOW", "HISTORY_BASELINE"}
		if slices.Contains(reasons, "R028_FOR_C007") {
			r.require(ctx.priorSenderInflow, "SENDER_INFLOW_BASELINE_UNAVAILABLE")
		}
		if !slices.Contains(reasons, "R028_FOR_C007") || slices.Contains(reasons, "R028_INCOMING_VALUE_SPIKE_60M") {
			r.require(ctx.receiverMedian, "RECEIVER_BASELINE_UNAVAILABLE")
		}
	case "R029":
		r.Families = []string{"AMOUNT", "TIMING"}
		r.Gaps = []string{"ACCOUNT_CONTEXT_UNVERIFIED"}
	case "R032":
		r.Families = []string{"AMOUNT", "HISTORY_BASELINE"}
		r.require(ctx.senderCurrency, "SENDER_CURRENCY_BASELINE_UNAVAILABLE")
	case "R033":
		r.Families = []string{"HISTORY_BASELINE", "RECIPIENT_PATTERN", "VELOCITY"}
		r.require(ctx.senderPeers, "SENDER_PEERS_UNAVAILABLE")
	case "R034":
		r.Families = []string{"AMOUNT", "FLOW", "HISTORY_BASELINE"}
		r.require(ctx.receiveOnly, "RECEIVE_ONLY_BASELINE_UNAVAILABLE")
	case "R037", "C005":
		r.Families = []string{"AMOUNT", "RECIPIENT_PATTERN", "VELOCITY"}
		if r.ID == "C005" && !slices.Contains(reasons, "R019_RAPID_5M_CUMULATIVE_LAK") && !slices.Contains(reasons, "C005_SPLIT_ACROSS_BANKS_AND_RECIPIENTS") {
			r.Families = []string{"RECIPIENT_PATTERN", "VELOCITY"}
		}
	case "R038":
		r.Families = []string{"AMOUNT", "RECIPIENT_PATTERN", "TIMING"}
	case "R040":
		r.Families = []string{"AMOUNT", "RECIPIENT_PATTERN", "TIMING", "VELOCITY"}
	case "C007":
		r.Families = []string{"AMOUNT", "FLOW", "HISTORY_BASELINE", "RECIPIENT_PATTERN", "TIMING", "VELOCITY"}
		r.require(ctx.priorSenderInflow, "SENDER_INFLOW_BASELINE_UNAVAILABLE")
	case "A004":
		r.Families = []string{"AMOUNT", "VELOCITY"}
		if slices.Contains(reasons, "A004_RAPID_CROSS_BANK_MULE_BRIDGE_10M") {
			r.Families = append(r.Families, "FLOW", "RECIPIENT_PATTERN")
		}
	case "A008":
		r.Families = []string{"AMOUNT", "FLOW", "HISTORY_BASELINE", "RECIPIENT_PATTERN", "VELOCITY"}
		r.require(ctx.senderP95, "SENDER_P95_UNAVAILABLE")
	case "R008", "R043", "R045", "C004":
		r.Families = []string{"AMOUNT", "EXTERNAL_INTELLIGENCE", "TRANSFER_GRAPH"}
		r.Gaps = []string{"GRAPH_CONTEXT_UNVERIFIED"}
		r.require(ctx.graphHasNodes, "GRAPH_UNAVAILABLE")
		if r.ID == "R043" || r.ID == "C004" {
			r.Families = append(r.Families, "RECIPIENT_PATTERN")
		}
		if r.ID == "C004" {
			r.Families = append(r.Families, "FLOW", "VELOCITY")
			r.Gaps = append(r.Gaps, "WINDOW_COVERAGE_UNVERIFIED")
		}
	case "A001", "A002", "A003", "A005":
		ctx.modelRule(r, reasons)
	}
}

func (ctx evidenceContext) modelRule(r *alertEvidenceRule, reasons []string) {
	r.Families = []string{"AMOUNT", "FLOW", "HISTORY_BASELINE", "RECIPIENT_PATTERN", "TIMING", "VELOCITY"}
	r.require(ctx.senderMedian, "SENDER_BASELINE_UNAVAILABLE")
	if r.ID == "A003" {
		r.Families = []string{"AMOUNT", "HISTORY_BASELINE", "RECIPIENT_PATTERN", "TIMING", "VELOCITY"}
	} else {
		r.require(ctx.senderP95, "SENDER_P95_UNAVAILABLE")
		r.require(ctx.senderPeers, "SENDER_PEERS_UNAVAILABLE")
	}
	if r.ID == "A001" {
		return
	}
	r.Gaps = append(r.Gaps, "MODEL_CONTEXT_UNVERIFIED", "MODEL_INPUTS_CORRELATED")
	if r.ID == "A005" {
		r.require(ctx.provenance.Models[2].State != "UNAVAILABLE", "SUPERVISED_UNAVAILABLE")
		if slices.Contains(reasons, "A005_ACTIVE_LEARNING_PATTERN_RISK") {
			return
		}
		r.require(ctx.graphReady, "GRAPH_UNAVAILABLE")
		if ctx.graphReady {
			r.Families = append(r.Families, "TRANSFER_GRAPH", "EXTERNAL_INTELLIGENCE")
		}
	}
	r.require(ctx.provenance.Models[1].State != "UNAVAILABLE", "IFOREST_UNAVAILABLE")
}
