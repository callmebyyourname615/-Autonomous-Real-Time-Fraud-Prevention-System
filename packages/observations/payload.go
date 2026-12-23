// Package observations receives source observations independently of the synthetic payment path.
package observations

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const TokenContract = "lmps-exact-member-account-v1"

var (
	ErrPayload     = errors.New("INVALID_SOURCE_OBSERVATION")
	decimalPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	wallPattern    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?$`)
)

type Payload struct {
	SchemaVersion     string  `json:"schemaVersion"`
	Operation         string  `json:"operation"`
	SourceID          int64   `json:"sourceId"`
	TxTime            string  `json:"txtime"`
	RequestTime       *string `json:"requesttime"`
	Reference         *string `json:"reference"`
	FromMember        *string `json:"frommember"`
	FromAccount       *string `json:"fromaccount"`
	ToMember          *string `json:"tomember"`
	ToType            *string `json:"totype"`
	ToAccount         *string `json:"toaccount"`
	Amount            *string `json:"amount"`
	Currency          *string `json:"ccy"`
	Fee               *string `json:"fee"`
	Result            *string `json:"result"`
	ResponseTime      *string `json:"responsetime"`
	ReversalCode      *int32  `json:"shouldrevert"`
	OriginalReference *string `json:"originalreference"`
	TxType            *string `json:"txtype"`
	QRType            *string `json:"qrtype"`
	FromChannel       *string `json:"fromchannel"`
	Receipt           *string `json:"receipt"`
	IsReconciled      *bool   `json:"isreconciled"`
	IsSettled         *bool   `json:"issettled"`
	SettleTime        *string `json:"settletime"`
}

// Closed objects reject duplicate fields as well as unknown/trailing input.
func decodeClosed(data []byte, target any, required bool) error {
	if len(data) == 0 || len(data) > 65536 || !utf8.Valid(data) {
		return ErrPayload
	}
	var shape map[string]json.RawMessage
	fields, err := json.Marshal(target)
	if err != nil || json.Unmarshal(fields, &shape) != nil {
		return ErrPayload
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return ErrPayload
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return ErrPayload
		}
		if _, ok := shape[key]; !ok {
			return ErrPayload
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return ErrPayload
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || (required && len(seen) != len(shape)) {
		return ErrPayload
	}
	if d.Decode(&struct{}{}) != io.EOF || json.Unmarshal(data, target) != nil {
		return ErrPayload
	}
	return nil
}

func validText(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func validDecimal(value *string) bool {
	if value == nil {
		return true
	}
	v := *value
	if len(v) > 40 || !decimalPattern.MatchString(v) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(v, "-"), ".")
	digits := len(parts[0])
	if len(parts) == 2 {
		if len(parts[1]) > 18 {
			return false
		}
		digits += len(parts[1])
	}
	return digits <= 38
}

func parseWall(value string) (time.Time, error) {
	if !wallPattern.MatchString(value) {
		return time.Time{}, ErrPayload
	}
	t, err := time.Parse("2006-01-02T15:04:05.999999", value)
	if err != nil || t.Year() < 1 {
		return time.Time{}, ErrPayload
	}
	return t, nil
}

func Decode(data []byte, sourceID int64, txTime time.Time, synthetic bool) (Payload, error) {
	return decodePayload(data, sourceID, txTime, synthetic, false)
}

// DecodeTyped retains absent identities as missing facts, without manufacturing an account.
func DecodeTyped(data []byte, sourceID int64, txTime time.Time, synthetic bool) (Payload, error) {
	return decodePayload(data, sourceID, txTime, synthetic, true)
}

func decodePayload(data []byte, sourceID int64, txTime time.Time, synthetic, missingAllowed bool) (Payload, error) {
	p, reason := decodePayloadReason(data, sourceID, txTime, synthetic, missingAllowed)
	if reason != "" {
		return p, ErrPayload
	}
	return p, nil
}

// Reasons are fixed first-rejection stages for private aggregate inspection, never source values.
func decodePayloadReason(data []byte, sourceID int64, txTime time.Time, synthetic, missingAllowed bool) (Payload, string) {
	var p Payload
	if decodeClosed(data, &p, true) != nil {
		return p, "CLOSED_ENVELOPE_INVALID"
	}
	if p.SchemaVersion != "lmps-transfer-observation-v1" {
		return p, "SCHEMA_VERSION_INVALID"
	}
	if p.SourceID <= 0 || p.SourceID != sourceID {
		return p, "SOURCE_ID_INVALID"
	}
	if p.Operation != "INSERT" && p.Operation != "UPDATE" && p.Operation != "OBSERVE" {
		return p, "OPERATION_INVALID"
	}
	t, err := parseWall(p.TxTime)
	wall := time.Date(txTime.Year(), txTime.Month(), txTime.Day(), txTime.Hour(), txTime.Minute(), txTime.Second(), txTime.Nanosecond(), time.UTC)
	if err != nil || !t.Equal(wall) {
		return p, "SOURCE_TIME_INVALID"
	}
	for _, v := range []*string{p.RequestTime, p.ResponseTime, p.SettleTime} {
		if v != nil {
			if _, err := parseWall(*v); err != nil {
				return p, "OPTIONAL_TIME_INVALID"
			}
		}
	}
	for _, v := range []*string{p.FromMember, p.ToMember} {
		if v == nil || !validText(*v, 1024) {
			return p, "MEMBER_TEXT_INVALID"
		}
	}
	for _, v := range []*string{p.FromAccount, p.ToAccount} {
		if missingAllowed && (v == nil || *v == "") {
			continue
		}
		if v == nil || !validText(*v, 20000) {
			return p, "ACCOUNT_TEXT_INVALID"
		}
		if synthetic && !strings.HasPrefix(*v, "SIM-") {
			return p, "SYNTHETIC_ACCOUNT_REQUIRED"
		}
	}
	if !validDecimal(p.Amount) || !validDecimal(p.Fee) {
		return p, "DECIMAL_INVALID"
	}
	for _, v := range []*string{p.Reference, p.OriginalReference, p.Currency, p.Result, p.ToType, p.TxType, p.QRType, p.FromChannel, p.Receipt} {
		if v != nil && (*v != "" && !validText(*v, 1024)) {
			return p, "OPTIONAL_TEXT_INVALID"
		}
	}
	if synthetic {
		for _, v := range []*string{p.FromMember, p.ToMember, p.Reference, p.OriginalReference} {
			if v != nil && !strings.HasPrefix(*v, "SIM-") {
				return p, "SYNTHETIC_TEXT_REQUIRED"
			}
		}
	}
	return p, ""
}

type Token struct {
	Version string `json:"version"`
	Value   string `json:"token"`
}

// Exact UTF-8 source values are framed; direction is excluded so incoming/outgoing observations link.
func accountToken(key []byte, member, account string) string {
	h := hmac.New(sha256.New, key)
	for _, part := range []string{TokenContract, member, account} {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(part)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}
