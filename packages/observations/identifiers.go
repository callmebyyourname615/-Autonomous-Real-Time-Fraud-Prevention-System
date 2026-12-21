package observations

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const IdentityContract = "lmps-source-identity-v2"

// IdentifierAssessment contains structure metadata only, never source identifier values.
type IdentifierAssessment struct {
	SenderKind      string   `json:"senderKind"`
	ReceiverKind    string   `json:"receiverKind"`
	QRStructure     string   `json:"qrStructure"`
	ControlPaths    []string `json:"controlPaths"`
	MappingStatus   string   `json:"mappingStatus"`
	AccountVerified bool     `json:"accountVerified"`
}

// AssessIdentifiers does not normalize, extract accounts, authorize intake or change tokens.
func AssessIdentifiers(p Payload) IdentifierAssessment {
	a := IdentifierAssessment{SenderKind: "SOURCE_REPRESENTATION", ReceiverKind: "SOURCE_REPRESENTATION",
		QRStructure: "NOT_QR", MappingStatus: "UNMAPPED", ControlPaths: []string{}}
	for name, value := range map[string]*string{"fromaccount": p.FromAccount, "toaccount": p.ToAccount} {
		if value != nil && strings.ContainsFunc(*value, unicode.IsControl) {
			a.ControlPaths = append(a.ControlPaths, name)
		}
	}
	if p.FromAccount == nil || *p.FromAccount == "" {
		a.SenderKind = "MISSING"
	}
	if p.ToAccount == nil || *p.ToAccount == "" {
		a.ReceiverKind = "MISSING"
	}
	if p.ToType != nil && *p.ToType == "QR" {
		a.QRStructure = "MISSING"
		if p.ToAccount != nil && *p.ToAccount != "" {
			a.ReceiverKind = "QR_REPRESENTATION"
			a.QRStructure = "MALFORMED_TLV"
			if len(*p.ToAccount) <= 20000 && utf8.ValidString(*p.ToAccount) {
				paths, code := qrStructure(utf16.Encode([]rune(*p.ToAccount)), "toaccount.", true)
				a.QRStructure = code
				if code == "STRUCTURAL_ONLY" {
					a.ControlPaths = append(a.ControlPaths, paths...)
				}
			}
		}
	}
	sort.Strings(a.ControlPaths)
	return a
}

// The offline LMPS parser measures UTF-16 units and opens templates 30/38/62 once.
// This structural review does not verify a checksum, a payment scheme or account ownership.
func qrStructure(data []uint16, prefix string, nested bool) ([]string, string) {
	var paths []string
	seen := map[string]bool{}
	for pos := 0; pos < len(data); {
		if len(data)-pos < 4 {
			return nil, "MALFORMED_TLV"
		}
		for _, unit := range data[pos : pos+4] {
			if unit < '0' || unit > '9' {
				return nil, "MALFORMED_TLV"
			}
		}
		tag := string([]byte{byte(data[pos]), byte(data[pos+1])})
		if seen[tag] {
			return nil, "DUPLICATE_TAG"
		}
		seen[tag] = true
		length := int(data[pos+2]-'0')*10 + int(data[pos+3]-'0')
		pos += 4
		if length > len(data)-pos {
			return nil, "MALFORMED_TLV"
		}
		value := data[pos : pos+length]
		pos += length
		for i := 0; i < len(value); i++ {
			u := value[i]
			if u >= 0xd800 && u <= 0xdbff {
				if i+1 == len(value) || value[i+1] < 0xdc00 || value[i+1] > 0xdfff {
					return nil, "MALFORMED_TLV"
				}
				i++
			} else if u >= 0xdc00 && u <= 0xdfff {
				return nil, "MALFORMED_TLV"
			}
		}
		path := prefix + tag
		if nested && (tag == "30" || tag == "38" || tag == "62") {
			children, code := qrStructure(value, path+".", false)
			if code != "STRUCTURAL_ONLY" {
				return nil, code
			}
			paths = append(paths, children...)
		} else {
			for _, unit := range value {
				if unicode.IsControl(rune(unit)) {
					paths = append(paths, path)
					break
				}
			}
		}
	}
	return paths, "STRUCTURAL_ONLY"
}
