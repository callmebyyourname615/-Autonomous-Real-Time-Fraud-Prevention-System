package observations

import (
	"encoding/json"
	"time"
)

const CoreQueryContract = "lmps-core-operational-query-v1"

// CoreQuery is an internal service request; capabilities and member authority never come from this object.
type CoreQuery struct {
	Resource      string `json:"resource"`
	View          string `json:"view"`
	From          string `json:"from"`
	To            string `json:"to"`
	Member        string `json:"member"`
	Reference     string `json:"reference"`
	EntityID      string `json:"entityId"`
	Limit         int    `json:"limit"`
	Cursor        string `json:"cursor"`
	MaxAgeSeconds int    `json:"maxAgeSeconds"`
}

type CoreQueryError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

type QueryCoverage struct {
	Basis                 string   `json:"basis"`
	From                  string   `json:"from"`
	To                    string   `json:"to"`
	ScanLimit             int      `json:"scanLimit"`
	PageLimit             int      `json:"pageLimit"`
	Returned              string   `json:"returned"`
	Truncated             bool     `json:"truncated"`
	RemainingScanComplete bool     `json:"remainingScanComplete"`
	Retention             string   `json:"retention"`
	KnownAtTimeHistory    string   `json:"knownAtTimeHistory"`
	Consistency           string   `json:"consistency"`
	CountMeaning          string   `json:"countMeaning"`
	ScopedTotals          string   `json:"scopedTotals"`
	UnavailableReasons    []string `json:"unavailableReasons"`
}

type QueryFreshness struct {
	State           string     `json:"state"`
	Reason          string     `json:"reason"`
	SourceObserved  *time.Time `json:"sourceObservedAt"`
	ReceiptAccepted *time.Time `json:"receiptAcceptedAt"`
	SourceAge       *string    `json:"sourceAgeSeconds"`
	ReceiptAge      *string    `json:"receiptAgeSeconds"`
	MaxAgeSeconds   *int       `json:"requestedMaxAgeSeconds"`
}

type CoreQueryMetadata struct {
	Mode          string         `json:"mode"`
	SnapshotAt    time.Time      `json:"snapshotAt"`
	Configuration string         `json:"configuration"`
	Members       []string       `json:"members"`
	ScopeExpires  time.Time      `json:"scopeExpiresAt"`
	Coverage      QueryCoverage  `json:"coverage"`
	Freshness     QueryFreshness `json:"freshness"`
	NextCursor    *string        `json:"nextCursor"`
}

type CoreQueryResponse struct {
	Contract        string             `json:"contract"`
	RequestID       string             `json:"requestId"`
	State           string             `json:"state"`
	Metadata        *CoreQueryMetadata `json:"metadata"`
	Data            any                `json:"data"`
	Error           *CoreQueryError    `json:"error"`
	ScoringEnabled  bool               `json:"scoringEnabled"`
	DispatchEnabled bool               `json:"dispatchEnabled"`
	ProductionReady bool               `json:"productionReady"`
}

type SourceMoney struct {
	Decimal  *string `json:"decimal"`
	Currency *string `json:"currency"`
	State    string  `json:"state"`
	Basis    string  `json:"basis"`
}

type SourceTransaction struct {
	ID              string          `json:"id"`
	Namespace       string          `json:"namespace"`
	SourceSystem    string          `json:"sourceSystem"`
	SourceID        string          `json:"sourceId"`
	SourceWallTime  string          `json:"sourceWallTime"`
	SourceTimezone  string          `json:"sourceTimezone"`
	RevisionID      string          `json:"revisionId"`
	EventID         string          `json:"eventId"`
	SourceDigest    string          `json:"sourceDigest"`
	ObservedAt      time.Time       `json:"observedAt"`
	View            string          `json:"view"`
	Reference       *string         `json:"reference"`
	FromMember      *string         `json:"fromMember"`
	ToMember        *string         `json:"toMember"`
	Amount          SourceMoney     `json:"amount"`
	Fee             SourceMoney     `json:"fee"`
	SourceFlags     map[string]any  `json:"sourceFlags"`
	Receipt         map[string]any  `json:"receipt"`
	Preparation     json.RawMessage `json:"preparation"`
	FinancialState  string          `json:"financialState"`
	AccountMapping  string          `json:"accountMapping"`
	AccountData     string          `json:"accountData"`
	RiskFacts       string          `json:"riskFacts"`
	Score           *int            `json:"score"`
	GatewayAction   *string         `json:"gatewayAction"`
	DispatchOutcome string          `json:"dispatchOutcome"`
	FactState       string          `json:"factState"`
}

type queryContext struct {
	QueryScopeSchema string `json:"queryScopeSchema"`
	cursorBinding    string
	SnapshotAt       time.Time `json:"snapshotAt"`
	Instance         string    `json:"instance"`
	Configuration    string    `json:"configuration"`
	Mode             string    `json:"mode"`
	Members          []string  `json:"members"`
	ExpiresAt        time.Time `json:"expiresAt"`
	Capabilities     []string  `json:"capabilities"`
	QuerySchema      string    `json:"querySchema"`
}

type queryEvent struct {
	EventID              string          `json:"eventId"`
	SourceID             string          `json:"sourceId"`
	SourceWallTime       string          `json:"sourceWallTime"`
	SourceDigest         string          `json:"sourceDigest"`
	ObservedAt           time.Time       `json:"observedAt"`
	SourceAck            bool            `json:"sourceAck"`
	Payload              json.RawMessage `json:"payload"`
	ReceiptAt            *time.Time      `json:"receiptAt"`
	ReceiptConfiguration *string         `json:"receiptConfiguration"`
	ReceiptVerified      bool            `json:"receiptVerified"`
	Preparation          json.RawMessage `json:"preparation"`
}

type queryRows struct {
	ProjectionUnavailable bool           `json:"projectionUnavailable"`
	Anchor                string         `json:"anchor"`
	ScanLast              string         `json:"scanLast"`
	ScanComplete          bool           `json:"scanComplete"`
	Items                 []queryEvent   `json:"items"`
	Data                  map[string]any `json:"data"`
}
