package observations

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type pendingCoreInquiries struct {
	Contract      string               `json:"contract"`
	Configuration string               `json:"configuration"`
	Alerts        []shadowAlertPayload `json:"alerts"`
}

func inquiryAlert(event Wave3InquiryEvent, decision Wave3Decision) shadowAlertPayload {
	identity := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s",
		event.TxTime.UTC().Format(time.RFC3339Nano), event.FromMember, event.ToMember,
		event.FromAccount, event.ToAccount, event.Reference, event.Result)
	digest := sha256.Sum256([]byte(identity))
	id := int64(binary.BigEndian.Uint64(digest[:8]) & uint64(1<<63-1))
	if id == 0 {
		id = 1
	}
	alert := shadowAlertPayload{ObservedAt: event.TxTime.UTC(), EventID: id, SourceID: 0,
		SourceTxtime: event.TxTime.In(wave1LaoZone).Format("2006-01-02 15:04:05.000000"),
		FromMember:   event.FromMember, ToMember: event.ToMember, Currency: event.AccountCcy,
		AlertEntityHash: decision.AlertEntityHash, MatchedRules: decision.MatchedRules,
		ReasonCodes: decision.ReasonCodes, EngineWave: "WAVE3"}.withDecisionScore(decision.Score)
	alert.ReasonCodes = append(alert.ReasonCodes, "FACT:EVENT_KIND=INQUIRY", "FACT:INQUIRY_HASH="+hex.EncodeToString(digest[:]))
	return alert
}

func loadPendingInquiries(path, configuration string) ([]shadowAlertPayload, error) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || info.Size() > 8*1024*1024 {
		return nil, failure("INQUIRY_PENDING_READ_FAILED")
	}
	raw, err := os.ReadFile(path)
	var pending pendingCoreInquiries
	if err != nil || json.Unmarshal(raw, &pending) != nil ||
		pending.Contract != "lmps-inquiry-pending-v1" || pending.Configuration != configuration {
		return nil, failure("INQUIRY_PENDING_INVALID")
	}
	return pending.Alerts, nil
}

func savePendingInquiries(path, configuration string, alerts []shadowAlertPayload) error {
	raw, err := json.Marshal(pendingCoreInquiries{
		Contract: "lmps-inquiry-pending-v1", Configuration: configuration, Alerts: alerts})
	if err != nil || len(raw) > 8*1024*1024 || writeFileAtomic(path, raw, 0o600) != nil {
		return failure("INQUIRY_PENDING_WRITE_FAILED")
	}
	return nil
}

func flushPendingInquiries(ctx context.Context, pool *pgxpool.Pool, c *Configuration,
	policyID, path string, alerts *[]shadowAlertPayload) error {
	for len(*alerts) > 0 {
		var raw []byte
		if pool.QueryRow(ctx, "SELECT fraud_processing.shadow_get_binding($1)", c.id).Scan(&raw) != nil {
			return failure("INQUIRY_BINDING_UNAVAILABLE")
		}
		var binding shadowBinding
		if json.Unmarshal(raw, &binding) != nil || binding.PolicyID != policyID {
			return failure("INQUIRY_BINDING_CHANGED")
		}
		count := len(*alerts)
		if count > 200 {
			count = 200
		}
		payload, err := json.Marshal((*alerts)[:count])
		if err != nil {
			return failure("INQUIRY_ALERT_ENCODE_FAILED")
		}
		var committed []byte
		// Preserve the transfer cursor. Inquiry identity/time are retained in each alert.
		if pool.QueryRow(ctx,
			"SELECT fraud_processing.shadow_commit_batch($1,$2::uuid,$3,$4,$5::jsonb,0,0)",
			c.id, policyID, binding.LastObservedAt, binding.LastEventID, string(payload)).Scan(&committed) != nil {
			return failure("INQUIRY_ALERT_COMMIT_FAILED")
		}
		remaining := (*alerts)[count:]
		if err := savePendingInquiries(path, c.id, remaining); err != nil {
			return err
		}
		*alerts = remaining
	}
	return nil
}
