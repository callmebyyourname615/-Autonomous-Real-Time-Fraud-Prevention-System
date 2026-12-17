package sandbox

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMockHandlerFailsClosedWithoutReadDeadlineSupport(t *testing.T) {
	handler := &MockHandler{store: NewStore(nil)}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("POST", "/sandbox/transfers", strings.NewReader("{}")))
	if response.Code != 503 {
		t.Fatal("unsupported body deadlines did not fail closed before database access")
	}
}

func TestStrictPaymentFieldsClockAndFingerprint(t *testing.T) {
	now := time.Date(2026, 12, 17, 23, 59, 30, 0, time.FixedZone("ICT", 7*3600))
	payment := Payment{Member: "SIM-BANK-A", Service: "SIM-TRANSFER", IdempotencyKey: "SIM-0001",
		Reference: "SIM-0001", Sender: "SIM-A", Receiver: "SIM-B", Amount: 100, Currency: "LAK", RequestedAt: now}
	body, err := json.Marshal(payment)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := decodePayment(body); err != nil || !p.validate(now) {
		t.Fatal("valid synthetic request rejected")
	}
	for _, bad := range [][]byte{append(append([]byte(nil), body...), body...), []byte(`[]`),
		append([]byte(`{"amountLak":999,`), body[1:]...),
		append([]byte(`{"AmountLak":999,`), body[1:]...), []byte(`{"member":"SIM-BANK-A"}`)} {
		if _, err := decodePayment(bad); err == nil {
			t.Fatal("ambiguous or incomplete payment accepted")
		}
	}
	for _, offset := range []time.Duration{-2 * time.Minute, 2 * time.Minute} {
		payment.RequestedAt = now.Add(offset)
		if !payment.validate(now) {
			t.Fatal("exact clock boundary rejected")
		}
		payment.RequestedAt = now.Add(offset + offset/2)
		if payment.validate(now) {
			t.Fatal("stale/future timestamp accepted")
		}
	}
	payment.RequestedAt = now
	fingerprint := payment.fingerprint()
	payment.RequestedAt = now.Add(2 * time.Minute) // crosses the business-day boundary
	if payment.fingerprint() != fingerprint {
		t.Fatal("transport time changed retry identity")
	}
	payment.Amount++
	if payment.fingerprint() == fingerprint {
		t.Fatal("changed amount did not conflict")
	}
}
