package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const QRFactsContract = "lmps-qr-private-facts-v1"

// QR values remain private, including apparently harmless names, references and GUIDs.
// This is a new facts contract; identity-v2 receipts and token framing are unchanged.
type QRFacts struct {
	Contract       string            `json:"contract"`
	Structure      string            `json:"structure"`
	CRC            string            `json:"crc"`
	Format         string            `json:"format"`
	Scheme         string            `json:"scheme"`
	Mapping        string            `json:"mapping"`
	DisplayControl bool              `json:"displayControl"`
	TagPaths       []string          `json:"tagPaths"`
	Available      []string          `json:"available"`
	Reasons        []string          `json:"reasons"`
	Decoded        MPMDecoded        `json:"decoded"`
	Raw            string            `json:"-"`
	Fields         map[string]string `json:"-"`
	Mapped         map[string]string `json:"-"`
}

type qrFieldMapping struct {
	Path      string `json:"path"`
	Meaning   string `json:"meaning"`
	Namespace string `json:"namespace"`
}

func (v *qrFieldMapping) UnmarshalJSON(data []byte) error {
	type plain qrFieldMapping
	return decodeClosed(data, (*plain)(v), true)
}

// A scoped evidence declaration allows exact scheme field extraction, never ownership verification.
// Its evidence digest must be checked by the operator against the private authoritative document.
type qrScheme struct {
	Name           string           `json:"name"`
	FromMember     string           `json:"fromMember"`
	ToMember       string           `json:"toMember"`
	Template       string           `json:"template"`
	GUI            string           `json:"gui"`
	EvidenceSHA256 string           `json:"evidenceSha256"`
	Fields         []qrFieldMapping `json:"fields"`
}

func (v *qrScheme) UnmarshalJSON(data []byte) error {
	type plain qrScheme
	return decodeClosed(data, (*plain)(v), true)
}

type qrSchemesDocument struct {
	SchemaVersion string     `json:"schemaVersion"`
	Version       string     `json:"version"`
	Mode          string     `json:"mode"`
	IssuedAt      time.Time  `json:"issuedAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	Schemes       []qrScheme `json:"schemes"`
}

type QRSchemes struct {
	document qrSchemesDocument
	digest   string
}

func ParseQRSchemes(data []byte, c *Configuration, now time.Time) (*QRSchemes, error) {
	var d qrSchemesDocument
	bad := failure("INVALID_QR_SCHEME_DECLARATION")
	if c == nil || (c.Mode != "SYNTHETIC" && c.Mode != "OBSERVATION_SHADOW") ||
		decodeClosed(data, &d, true) != nil || d.SchemaVersion != "lmps-qr-schemes-v1" ||
		d.Mode != c.Mode || !namePattern.MatchString(d.Version) || d.IssuedAt.IsZero() || now.Before(d.IssuedAt) ||
		!now.Before(d.ExpiresAt) || d.ExpiresAt.After(c.ExpiresAt) || d.ExpiresAt.Sub(d.IssuedAt) > 24*time.Hour ||
		len(d.Schemes) == 0 || len(d.Schemes) > 64 {
		return nil, bad
	}
	scope := map[string]bool{}
	for _, m := range c.Members {
		scope[m] = true
	}
	seen := map[string]bool{}
	for _, s := range d.Schemes {
		key := s.FromMember + "\x00" + s.ToMember + "\x00" + s.Template + "\x00" + s.GUI
		h, err := hex.DecodeString(s.EvidenceSHA256)
		if !namePattern.MatchString(s.Name) || !scope[s.FromMember] || !scope[s.ToMember] || seen[key] ||
			!qrTag(s.Template) || s.Template < "26" || s.Template > "51" || !qrGUI(s.GUI) ||
			err != nil || len(h) != 32 || s.EvidenceSHA256 != strings.ToLower(s.EvidenceSHA256) || strings.Trim(s.EvidenceSHA256, "0") == "" ||
			len(s.Fields) == 0 || len(s.Fields) > 16 {
			return nil, bad
		}
		seen[key] = true
		paths, meanings := map[string]bool{}, map[string]bool{}
		for _, f := range s.Fields {
			parts := strings.Split(f.Path, ".")
			allowed := f.Meaning == "RECEIVER_ALIAS" || f.Meaning == "MERCHANT_ID" || f.Meaning == "RECEIVER_INSTITUTION" || f.Meaning == "REFERENCE" || f.Meaning == "TERMINAL_ID"
			if len(parts) != 2 || (parts[0] != s.Template && parts[0] != "62") || !qrTag(parts[1]) ||
				(parts[0] == "62" && !((parts[1] == "01" || parts[1] == "05") && f.Meaning == "REFERENCE" || parts[1] == "07" && f.Meaning == "TERMINAL_ID")) ||
				parts[1] == "00" || paths[f.Path] || meanings[f.Meaning] || !allowed || !namePattern.MatchString(f.Namespace) {
				return nil, bad
			}
			paths[f.Path], meanings[f.Meaning] = true, true
		}
	}
	h := sha256.Sum256(data)
	return &QRSchemes{document: d, digest: hex.EncodeToString(h[:])}, nil
}

func qrTag(s string) bool {
	return len(s) == 2 && s[0] >= '0' && s[0] <= '9' && s[1] >= '0' && s[1] <= '9'
}

// CRC16 is a non-cryptographic error-detection checksum, over original UTF-8 bytes.
func qrCRC(raw string) uint16 {
	crc := uint16(0xffff)
	for _, b := range []byte(raw) {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func DecodeSourceQR(raw string, schemes *QRSchemes, from, to string, now time.Time) QRFacts {
	q := QRFacts{Contract: QRFactsContract, Structure: "MALFORMED_TLV", CRC: "UNAVAILABLE", Format: "UNAVAILABLE", Scheme: "UNAVAILABLE", Mapping: "UNMAPPED",
		Raw: raw, Fields: map[string]string{}, Mapped: map[string]string{}, TagPaths: []string{}, Available: []string{}, Reasons: []string{}}
	if raw == "" || len(raw) > 20000 || !utf8.ValidString(raw) {
		q.Reasons = append(q.Reasons, "QR_MISSING_OR_INVALID_SIZE_ENCODING")
		return q
	}
	q.Decoded = DecodeMPM(raw)
	q.CRC = q.Decoded.CRC
	q.Fields = q.Decoded.Fields
	q.Structure = "COMPLETE_TLV"
	if !q.Decoded.Complete {
		q.Structure = "INCOMPLETE_TLV"
		q.Reasons = append(q.Reasons, "QR_STRUCTURE_INVALID")
	}
	for path, v := range q.Fields {
		q.TagPaths = append(q.TagPaths, path)
		if (path == "59" || path == "60" || path == "61") && strings.ContainsFunc(v, unicode.IsControl) {
			q.DisplayControl = true
		}
	}
	sort.Strings(q.TagPaths)
	if q.CRC != "VALID" {
		q.Reasons = append(q.Reasons, "QR_CHECKSUM_UNAVAILABLE_OR_INVALID")
	}
	if q.Fields["00"] != "01" || !strings.HasPrefix(raw, "000201") || (q.Fields["01"] != "" && q.Fields["01"] != "11" && q.Fields["01"] != "12") {
		q.Reasons = append(q.Reasons, "QR_FORMAT_UNSUPPORTED")
		return q
	}
	q.Format = "EMV_MPM_1.1"
	for _, node := range q.Decoded.Tree {
		if node.Tag >= "02" && node.Tag <= "25" && !q.Decoded.invalid[node.Path] {
			family := "RESERVED_NETWORK_ALLOCATION"
			switch {
			case node.Tag <= "03":
				family = "VISA"
			case node.Tag <= "05":
				family = "MASTERCARD"
			case node.Tag == "09" || node.Tag == "10":
				family = "DISCOVER"
			case node.Tag == "11" || node.Tag == "12":
				family = "AMEX"
			case node.Tag == "13" || node.Tag == "14":
				family = "JCB"
			case node.Tag == "15" || node.Tag == "16":
				family = "UNIONPAY"
			}
			q.Mapped["NETWORK_ALLOCATION_"+node.Tag] = family
			q.Available = append(q.Available, "PRIMITIVE_NETWORK_ALLOCATION")
		}
		if node.Tag >= "26" && node.Tag <= "51" && !q.Decoded.invalid[node.Path] && !q.Decoded.invalid[node.Path+".00"] && qrGUI(q.Fields[node.Path+".00"]) {
			q.Mapped["NETWORK_GUID_"+node.Tag] = q.Fields[node.Path+".00"]
			q.Available = append(q.Available, "NETWORK_GUID")
		}
	}
	// These are advertised QR facts, never transfer amounts, account ownership or business segments.
	for tag, meaning := range map[string]string{"01": "POINT_OF_INITIATION_METHOD", "52": "MERCHANT_CATEGORY", "53": "NUMERIC_CURRENCY", "54": "ADVERTISED_AMOUNT",
		"55": "TIP_OR_CONVENIENCE_INDICATOR", "56": "CONVENIENCE_FEE_FIXED", "57": "CONVENIENCE_FEE_PERCENTAGE",
		"58": "COUNTRY", "59": "DISPLAY_NAME", "60": "DISPLAY_CITY", "61": "POSTAL_CODE"} {
		v := q.Fields[tag]
		valid := v != "" && !q.Decoded.invalid[tag]
		switch tag {
		case "52":
			valid = valid && asciiDigits(v, 4)
		case "53":
			valid = valid && asciiDigits(v, 3)
		case "54":
			valid = valid && qrPositiveDecimal(v, 13)
		case "58":
			valid = valid && len(v) == 2 && v[0] >= 'A' && v[0] <= 'Z' && v[1] >= 'A' && v[1] <= 'Z'
		}
		if valid {
			q.Mapped[meaning] = v
			q.Available = append(q.Available, meaning)
		} else if v != "" {
			q.Reasons = append(q.Reasons, "QR_FIELD_INVALID_"+tag)
		}
	}
	if q.Fields["54"] == "" {
		q.Reasons = append(q.Reasons, "QR_OPTIONAL_ADVERTISED_AMOUNT_ABSENT")
	}
	for path, meaning := range map[string]string{"64.00": "DISPLAY_LANGUAGE", "64.01": "ALTERNATE_DISPLAY_NAME", "64.02": "ALTERNATE_DISPLAY_CITY",
		"62.01": "BILL_NUMBER", "62.02": "MOBILE_NUMBER_LABEL", "62.03": "STORE_LABEL", "62.04": "LOYALTY_NUMBER",
		"62.05": "REFERENCE_LABEL", "62.06": "CUSTOMER_LABEL", "62.07": "TERMINAL_LABEL", "62.08": "TRANSACTION_PURPOSE",
		"62.09": "ADDITIONAL_CONSUMER_DATA_REQUEST", "62.10": "MERCHANT_TAX_ID", "62.11": "ADVERTISED_MERCHANT_CHANNEL"} {
		parent := strings.Split(path, ".")[0]
		if v := q.Fields[path]; v != "" && v != "***" && !q.Decoded.invalid[path] && !q.Decoded.invalid[parent] {
			q.Mapped[meaning] = v
			q.Available = append(q.Available, meaning)
		}
	}
	if c, ok := emvCurrencies[q.Mapped["NUMERIC_CURRENCY"]]; ok {
		q.Mapped["CURRENCY_ALPHA"] = c.Alpha
		q.Available = append(q.Available, "CURRENT_REGISTRY_CURRENCY_ALPHA")
		if c.MinorUnits != nil {
			if value := q.Mapped["ADVERTISED_AMOUNT"]; value != "" {
				if minor := exactMinor(strings.TrimSuffix(value, "."), *c.MinorUnits); minor != nil {
					q.Mapped["ADVERTISED_AMOUNT_MINOR"] = *minor
					q.Available = append(q.Available, "ADVERTISED_AMOUNT_MINOR")
				} else {
					q.Reasons = append(q.Reasons, "QR_AMOUNT_NOT_EXACT_CURRENT_REGISTRY_MINOR_UNITS")
				}
			}
		}
	} else if q.Mapped["NUMERIC_CURRENCY"] != "" {
		q.Reasons = append(q.Reasons, "QR_CURRENCY_NOT_IN_CURRENT_REGISTRY_HISTORICAL_REVIEW_REQUIRED")
	}
	if q.Mapped["COUNTRY"] != "" {
		q.Reasons = append(q.Reasons, "QR_COUNTRY_LITERAL_NOT_MEMBER_CORRIDOR_OR_SEGMENT")
	}
	if q.Mapped["DISPLAY_LANGUAGE"] != "" {
		q.Reasons = append(q.Reasons, "QR_LANGUAGE_LITERAL_EXTERNAL_ASSIGNMENT_UNVERIFIED")
	}
	if q.CRC != "VALID" || !q.Decoded.Complete {
		q.Reasons = append(q.Reasons, "QR_INTEGRITY_BLOCKS_SCHEME_MAPPING")
	} else if schemes == nil {
		q.Reasons = append(q.Reasons, "QR_SCHEME_EVIDENCE_UNAVAILABLE")
	} else if now.Before(schemes.document.IssuedAt) || !now.Before(schemes.document.ExpiresAt) {
		q.Reasons = append(q.Reasons, "QR_SCHEME_DECLARATION_EXPIRED")
	} else {
		var matches []qrScheme
		for _, s := range schemes.document.Schemes {
			if s.FromMember == from && s.ToMember == to && q.Fields[s.Template+".00"] == s.GUI && !q.Decoded.invalid[s.Template] && !q.Decoded.invalid[s.Template+".00"] {
				matches = append(matches, s)
			}
		}
		if len(matches) == 1 {
			q.Scheme = "DECLARED_SCHEME"
			q.Mapping = "DECLARED_FIELDS_REVIEW_REQUIRED"
			for _, f := range matches[0].Fields {
				v := q.Fields[f.Path]
				if v == "" || v == "***" || q.Decoded.invalid[f.Path] || strings.ContainsFunc(v, unicode.IsControl) {
					q.Reasons = append(q.Reasons, "QR_MAPPED_FIELD_UNAVAILABLE_"+f.Meaning)
					continue
				}
				q.Mapped[f.Meaning] = v
				q.Mapped[f.Meaning+"_NAMESPACE"] = f.Namespace
				q.Available = append(q.Available, f.Meaning)
			}
			q.Reasons = append(q.Reasons, "QR_DECLARATION_NOT_ACCOUNT_OWNERSHIP")
		} else if len(matches) > 1 {
			q.Reasons = append(q.Reasons, "QR_SCHEME_AMBIGUOUS")
		} else {
			q.Reasons = append(q.Reasons, "QR_SCHEME_UNSUPPORTED")
		}
	}
	sort.Strings(q.Available)
	q.Available = uniqueStrings(q.Available)
	sort.Strings(q.Reasons)
	return q
}

func uniqueStrings(values []string) []string {
	out := values[:0]
	for _, v := range values {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}

func asciiDigits(v string, n int) bool {
	if len(v) != n {
		return false
	}
	for _, c := range []byte(v) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
