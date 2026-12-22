package observations

import (
	"fmt"
	"sort"
	"strings"
)

const ReadinessContract = "lmps-r001-r050-c001-c008-readiness-v1"

type FeatureReadiness struct {
	ID             string   `json:"id"`
	Meaning        string   `json:"meaning"`
	Requires       []string `json:"requires"`
	SourceFields   []string `json:"sourceFields"`
	SourceKey      string   `json:"sourceKey"`
	EntityKey      string   `json:"entityKey"`
	EventTime      string   `json:"eventTime"`
	KnowledgeTime  string   `json:"knowledgeTime"`
	MissingPolicy  string   `json:"missingPolicy"`
	Missing        []string `json:"missing"`
	Implementation string   `json:"implementation"`
	Status         string   `json:"status"`
	ScoringEnabled bool     `json:"scoringEnabled"`
}

// Exact original IDs/meanings; dependencies express semantics, not substitute synthetic features.
var sourceRuleRequirements = []struct{ meaning, requires string }{
	{"destination blocklist", "receiver lists"},
	{"transfer count in one minute", "sender attempt clock history"},
	{"large transfer to new recipient", "sender receiver money clock history baseline"},
	{"distinct senders", "sender receiver success clock history"},
	{"unusual amount", "sender money clock history baseline"},
	{"rapid outflow", "sender receiver money success reversal clock history"},
	{"unusual frequency", "sender attempt clock history baseline"},
	{"fraud connections", "sender receiver graph labels"},
	{"source blocklist", "sender lists"},
	{"watchlist", "sender receiver lists"},
	{"multiple reports", "sender receiver reports"},
	{"open case", "sender receiver cases"},
	{"prior suspension", "sender receiver suspensions"},
	{"transfer count in five minutes", "sender attempt clock history"},
	{"distinct recipients", "sender receiver attempt clock history"},
	{"frequent inquiries", "sender inquiry clock history"},
	{"repeated failures", "sender attempt failure clock history"},
	{"regular timing", "sender attempt clock history baseline"},
	{"cumulative amount", "sender money attempt clock history"},
	{"concurrent payments", "sender attempt lifecycle clock history"},
	{"outflow ratio", "sender receiver money success reversal clock history"},
	{"member count", "sender receiver success clock history"},
	{"consolidation", "sender receiver money success reversal clock history"},
	{"distribution", "sender receiver money success reversal clock history"},
	{"new sender ratio", "sender receiver success clock history baseline"},
	{"repeated turnover", "sender receiver money success reversal clock history"},
	{"reactivation", "sender clock history baseline"},
	{"increase in incoming value", "receiver money success clock history baseline"},
	{"unusual time", "sender clock history baseline"},
	{"channel change", "sender channel clock history"},
	{"first cross-border transfer", "sender receiver country clock history"},
	{"currency change", "sender money clock history"},
	{"many new recipients", "sender receiver attempt clock history baseline"},
	{"shift from receiving to sending", "sender receiver success clock history"},
	{"amounts near limits", "sender money limits clock"},
	{"repeated amounts", "sender money attempt clock history baseline"},
	{"similar amounts from several senders", "sender receiver money success clock history baseline"},
	{"small test followed by large transfer", "sender receiver money success clock history baseline"},
	{"splitting across members", "sender receiver money success clock history baseline"},
	{"repeated splitting across days", "sender receiver money success clock history baseline"},
	{"circular flow", "sender receiver money success reversal graph clock history"},
	{"multi-hop movement", "sender receiver money success reversal graph clock history"},
	{"shared recipients", "sender receiver graph labels"},
	{"unusual group transfers", "sender receiver money success graph clock history baseline segment"},
	{"links to multiple fraud networks", "sender receiver graph labels"},
	{"inquiries across accounts", "sender receiver inquiry clock history"},
	{"recipient mismatch", "receiver inquiry clock"},
	{"inquiry errors", "sender inquiry failure clock history"},
	{"new device", "sender device clock history"},
	{"authentication changes", "sender auth clock history"},
}

// Every capability pins candidate source columns AND the unresolved semantic witness.
var sourceCapabilities = map[string]string{
	"sender":      "transfer.frommember/fromaccount; member+typed canonical account namespace/ownership UNVERIFIED",
	"receiver":    "transfer.tomember/totype/toaccount/qrtype; EMV MPM GUID+documented scheme receiver type; canonical account/ownership UNVERIFIED",
	"attempt":     "transfer.(id,txtime)/reference/originalreference; source PK verified, economic attempt/retry identity UNAVAILABLE",
	"clock":       "transfer.txtime/requesttime/responsetime + transfer_outbox.observed_at; JDBC/event semantics/timezone/effective mapping UNVERIFIED",
	"money":       "transfer.amount/ccy/fee; exact decimal retained; explicit per-currency units/context UNVERIFIED; QR.53/54 advertised only",
	"success":     "transfer.result/shouldrevert_code/isreconciled/issettled/receipt; payload.shouldrevert is the code literal; outcome authority/known-at/finality UNVERIFIED",
	"reversal":    "transfer.shouldrevert_code/originalreference -> payload.shouldrevert/originalreference; reversal completion/link authority UNAVAILABLE",
	"failure":     "transfer.result/receipt; confirmed failure classification/member outages UNAVAILABLE; inquiry outcome table UNVERIFIED",
	"lifecycle":   "transfer.requesttime/responsetime + revisions; authenticated pending/completion lifecycle UNVERIFIED",
	"history":     "transfer + transfer_hist/archives candidates; partition inventory/gaps/late-arrival completeness since 2022 UNVERIFIED",
	"baseline":    "versioned per-account/currency 7/30/90-day coverage and cutoff/heldout minimum-sample policy UNAPPROVED",
	"channel":     "transfer.fromchannel/txtype; effective per-member channel dictionary UNAVAILABLE",
	"country":     "transfer.frommember/tomember; authoritative member/corridor geography UNAVAILABLE; QR.58 is merchant country only",
	"inquiry":     "inquiry candidate table/PK/time/account/response bindings UNVERIFIED; producer15 transfer-only",
	"lists":       "bank effective-dated block/watchlist source/authority/received-at UNAVAILABLE",
	"labels":      "confirmed bank outcomes with confirmed-at/received-at/effective-at UNAVAILABLE",
	"reports":     "member fraud reports/corrections/provenance/known-at source UNAVAILABLE",
	"cases":       "bank source case ownership/status history UNAVAILABLE; observation signal cases are not fraud confirmation",
	"suspensions": "bank effective suspension authority/history/received-at UNAVAILABLE",
	"graph":       "verified account nodes/economic successful edges/event+knowledge cutoffs/graph snapshot UNAVAILABLE",
	"limits":      "bank applicable per-account/currency/channel/segment effective limits UNAVAILABLE",
	"segment":     "verified merchant/business/payroll/customer segment source/effective history UNAVAILABLE; MCC is not inferred segment",
	"device":      "member authenticated device binding/history/received-at UNAVAILABLE",
	"auth":        "member password/authentication change events/history/received-at UNAVAILABLE",
}

var sourceComposites = []struct{ meaning, rules, extra string }{
	{"many senders/multiple banks/near-total outflow versus busy merchant", "R004 R022 R021", "segment"},
	{"high amount/new recipient/unusual time versus legitimate segment", "R003 R005 R029", "segment labels"},
	{"small test/large transfer/watchlisted recipient with effective dates", "R038 R010", ""},
	{"rapid consolidation/forwarding to risky network; possible victims", "R023 R006 R008", "labels"},
	{"split amounts/many recipients versus payroll", "R039 R015", "segment"},
	{"timed circular similar amounts excluding reversals", "R041 R036", "reversal"},
	{"inflows/redistribution after inactivity with coverage", "R027 R028 R024", ""},
	{"new device/password change/high amount", "R049 R050 R005", ""},
}

// Readiness does not claim a rule implementation, approved threshold, MATCH, label or score.
// Independent decoded facts remain useful while these semantic dependencies are unavailable.
func SourceReadiness() []FeatureReadiness {
	out := make([]FeatureReadiness, 0, 58)
	add := func(id, meaning string, requires []string) {
		set := map[string]bool{}
		for _, r := range requires {
			set[r] = true
		}
		v := FeatureReadiness{ID: id, Meaning: meaning, Requires: []string{}, SourceFields: []string{}, Missing: []string{}, Implementation: "SOURCE_FACTS_ADAPTER_AVAILABLE_RULE_NOT_IMPLEMENTED", Status: "UNAVAILABLE"}
		v.SourceKey = "public.transfer(id,txtime); SOURCE_REVISION_NOT_ECONOMIC_PAYMENT"
		v.EntityKey = "MEMBER_IDENTIFIER_TYPE_VERIFIED_NAMESPACE_REQUIRED; ACCOUNT_AND_OWNERSHIP_UNVERIFIED"
		v.EventTime = "transfer.txtime/requesttime/responsetime; APPROVED_EVENT_CLOCK_UNAVAILABLE"
		v.KnowledgeTime = "fraud_core.transfer_outbox.observed_at; EXTERNAL_FACT_EFFECTIVE_AND_RECEIVED_TIMES_REQUIRED"
		v.MissingPolicy = "UNAVAILABLE_WITH_REASONS; NO_ZERO_SUBSTITUTION_OR_SCORE; HISTORY_SEGMENT_TTL_AND_MINIMUM_SAMPLE_UNAPPROVED"
		for r := range set {
			v.Requires = append(v.Requires, r)
		}
		sort.Strings(v.Requires)
		for _, r := range v.Requires {
			v.SourceFields = append(v.SourceFields, sourceCapabilities[r])
			v.Missing = append(v.Missing, strings.ToUpper(r)+"_UNVERIFIED_OR_UNAVAILABLE")
		}
		v.Missing = append(v.Missing, "REAL_RULE_CALIBRATION_AND_POLICY_UNAPPROVED")
		out = append(out, v)
	}
	for i, r := range sourceRuleRequirements {
		add(fmt.Sprintf("R%03d", i+1), r.meaning, strings.Fields(r.requires))
		if i == 1 || i == 13 {
			v := &out[len(out)-1]
			v.Implementation = SenderFrequencyContract
			v.Status = "INPUT_POLICY_COVERAGE_REQUIRED"
			v.Requires = []string{"clock", "history", "sender"}
			v.SourceFields = []string{"transfer.(id,txtime) distinct source key; revisions selected at decision knowledge cutoff", "transfer.frommember + EXACT transfer.fromaccount; owner-confirmed sender semantics", "transfer.txtime pinned UTC+7; requesttime also UTC+7, never preparation time"}
			v.EntityKey = TokenContract
			v.EventTime = senderEventClock
			v.KnowledgeTime = "observed_at<=decisionAt; latest unambiguous revision; retrospective input not live receipt proof"
			v.MissingPolicy = "NO_DEFAULT_THRESHOLDS; CANDIDATE_REVIEW_ONLY; NO_MATCH_WITHOUT_INPUT_POLICY_AND_COVERAGE"
			v.Missing = []string{"EVALUATION_INPUT_REQUIRED", "VERSIONED_CANDIDATE_THRESHOLDS_REQUIRED", "REAL_HISTORY_COMPLETENESS_UNVERIFIED", "PRODUCTION_POLICY_UNAPPROVED"}
		}
	}
	for i, c := range sourceComposites {
		reqs := strings.Fields(c.extra)
		for _, id := range strings.Fields(c.rules) {
			for _, r := range out {
				if r.ID == id {
					reqs = append(reqs, r.Requires...)
				}
			}
		}
		add(fmt.Sprintf("C%03d", i+1), c.meaning, reqs)
	}
	return out
}
