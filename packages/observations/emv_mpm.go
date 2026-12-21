package observations

import (
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const MPMContract = "emv-qrcps-mpm-1.1-local-v1"

type QRDiagnostic struct {
	Path     string `json:"path"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
}

type QRNode struct {
	Tag      string   `json:"tag"`
	Path     string   `json:"path"`
	Name     string   `json:"name"`
	Format   string   `json:"format"`
	Length   int      `json:"length"`
	Children []QRNode `json:"children,omitempty"`
	Value    string   `json:"-"`
}

// MPMDecoded is an ordered private value tree and value-free diagnostics. It never fetches content.
type MPMDecoded struct {
	Contract    string            `json:"contract"`
	Valid       bool              `json:"valid"`
	Complete    bool              `json:"complete"`
	CRC         string            `json:"crc"`
	Tree        []QRNode          `json:"tree"`
	Diagnostics []QRDiagnostic    `json:"diagnostics"`
	Fields      map[string]string `json:"-"`
	invalid     map[string]bool
}

func (d *MPMDecoded) diagnostic(path, code, severity string) {
	d.Diagnostics = append(d.Diagnostics, QRDiagnostic{path, code, severity})
	if severity == "ERROR" {
		d.Valid = false
		d.invalid[path] = true
	}
}

func mpmTemplate(parent, tag string) bool {
	return parent == "" && ((tag >= "26" && tag <= "51") || tag == "62" || tag == "64" || tag >= "80") || parent == "62" && tag >= "50"
}

func mpmField(parent, tag string) (string, string) {
	if parent == "" {
		if tag >= "02" && tag <= "51" {
			if tag <= "25" {
				return "MERCHANT_ACCOUNT_INFORMATION_OPAQUE", "ANS"
			}
			return "MERCHANT_ACCOUNT_INFORMATION", "TEMPLATE"
		}
		if tag >= "80" {
			return "UNRESERVED_CONTEXT", "TEMPLATE"
		}
		fields := map[string][2]string{
			"00": {"PAYLOAD_FORMAT_INDICATOR", "N"}, "01": {"POINT_OF_INITIATION_METHOD", "N"},
			"52": {"MERCHANT_CATEGORY_CODE", "N"}, "53": {"TRANSACTION_CURRENCY", "N"},
			"54": {"TRANSACTION_AMOUNT_ADVERTISED", "ANS"}, "55": {"TIP_OR_CONVENIENCE_INDICATOR", "N"},
			"56": {"CONVENIENCE_FEE_FIXED", "ANS"}, "57": {"CONVENIENCE_FEE_PERCENTAGE", "ANS"},
			"58": {"COUNTRY_CODE_LITERAL", "ANS"}, "59": {"MERCHANT_NAME", "ANS"}, "60": {"MERCHANT_CITY", "ANS"},
			"61": {"POSTAL_CODE", "ANS"}, "62": {"ADDITIONAL_DATA", "TEMPLATE"}, "63": {"CRC", "ANS"},
			"64": {"MERCHANT_LANGUAGE", "TEMPLATE"},
		}
		if v, ok := fields[tag]; ok {
			return v[0], v[1]
		}
	} else if parent == "62" {
		if tag >= "50" {
			return "PAYMENT_SYSTEM_SPECIFIC", "TEMPLATE"
		}
		fields := map[string]string{"01": "BILL_NUMBER", "02": "MOBILE_NUMBER_LABEL", "03": "STORE_LABEL", "04": "LOYALTY_NUMBER",
			"05": "REFERENCE_LABEL", "06": "CUSTOMER_LABEL", "07": "TERMINAL_LABEL", "08": "TRANSACTION_PURPOSE",
			"09": "ADDITIONAL_CONSUMER_DATA_REQUEST", "10": "MERCHANT_TAX_ID", "11": "MERCHANT_CHANNEL_ADVERTISED"}
		if name, ok := fields[tag]; ok {
			return name, "ANS"
		}
	} else if parent == "64" {
		if tag == "00" {
			return "LANGUAGE_PREFERENCE_LITERAL", "ANS"
		}
		if tag == "01" || tag == "02" {
			if tag == "01" {
				return "MERCHANT_NAME_ALTERNATE_LANGUAGE", "S"
			}
			return "MERCHANT_CITY_ALTERNATE_LANGUAGE", "S"
		}
	} else {
		if tag == "00" {
			return "GLOBALLY_UNIQUE_IDENTIFIER_LITERAL", "ANS"
		}
		return "SCHEME_SPECIFIC_UNINTERPRETED", "S"
	}
	return "RFU_UNINTERPRETED", "OPAQUE"
}

func (d *MPMDecoded) parse(data []rune, parent string) ([]QRNode, bool) {
	var nodes []QRNode
	complete := true
	seen := map[string]bool{}
	for pos := 0; pos < len(data); {
		if len(data)-pos < 4 {
			d.diagnostic(parent, "TRUNCATED_HEADER", "ERROR")
			return nodes, false
		}
		head := string(data[pos : pos+4])
		if !asciiDigits(head, 4) {
			d.diagnostic(parent, "NON_NUMERIC_HEADER", "ERROR")
			return nodes, false
		}
		tag := head[:2]
		n, _ := strconv.Atoi(head[2:])
		path := tag
		if parent != "" {
			path = parent + "." + tag
		}
		if seen[tag] {
			d.diagnostic(path, "DUPLICATE_TAG", "ERROR")
			return nodes, false
		}
		seen[tag] = true
		pos += 4
		if n == 0 || n > len(data)-pos {
			d.diagnostic(path, "INVALID_OR_TRUNCATED_LENGTH", "ERROR")
			return nodes, false
		}
		value := string(data[pos : pos+n])
		pos += n
		node := QRNode{Tag: tag, Path: path, Length: n, Value: value}
		node.Name, node.Format = mpmField(parent, tag)
		d.Fields[path] = value
		if mpmTemplate(parent, tag) {
			var complete bool
			node.Children, complete = d.parse([]rune(value), path)
			if !complete {
				d.invalid[path] = true
			}
		}
		nodes = append(nodes, node)
	}
	for _, n := range nodes {
		if d.invalid[n.Path] {
			complete = false
		}
	}
	return nodes, complete
}

var qrDecimalPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]*)?$`)
var qrAIDPattern = regexp.MustCompile(`^[0-9A-Fa-f]{10,32}$`)
var qrUUIDPattern = regexp.MustCompile(`^[0-9A-Fa-f]{32}$`)
var qrDomainPattern = regexp.MustCompile(`^[A-Za-z0-9]+(?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9]+(?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$`)

func qrGUI(v string) bool {
	return len(v) <= 32 && (qrUUIDPattern.MatchString(v) || len(v)%2 == 0 && qrAIDPattern.MatchString(v) || qrDomainPattern.MatchString(v))
}

func qrPositiveDecimal(v string, limit int) bool {
	if len(v) == 0 || len(v) > limit || !qrDecimalPattern.MatchString(v) {
		return false
	}
	n, ok := new(big.Rat).SetString(strings.TrimSuffix(v, "."))
	return ok && n.Sign() > 0
}

func qrANS(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

func (d *MPMDecoded) validateNode(n QRNode, parent string) {
	v, tag := n.Value, n.Tag
	bad := false
	if mpmTemplate(parent, tag) {
		if len(n.Children) == 0 {
			bad = true
		}
		if tag != "62" && tag != "64" || parent == "62" {
			if !qrGUI(d.Fields[n.Path+".00"]) {
				d.diagnostic(n.Path+".00", "MISSING_OR_INVALID_GUI", "ERROR")
			}
		}
		if parent == "" && tag == "64" {
			if d.Fields["64.00"] == "" || d.Fields["64.01"] == "" {
				d.diagnostic("64", "MISSING_LANGUAGE_FIELD", "ERROR")
			}
		}
		for _, c := range n.Children {
			d.validateNode(c, n.Path)
		}
	} else if parent == "" {
		switch tag {
		case "00":
			bad = v != "01"
		case "01":
			bad = v != "11" && v != "12"
		case "52":
			bad = !asciiDigits(v, 4)
		case "53":
			bad = !asciiDigits(v, 3)
			if _, ok := emvCurrencies[v]; !ok {
				d.diagnostic(n.Path, "CURRENCY_NOT_IN_PINNED_CURRENT_REGISTRY", "WARNING")
			}
		case "54", "56":
			bad = !qrPositiveDecimal(v, 13)
		case "55":
			bad = v != "01" && v != "02" && v != "03"
		case "57":
			bad = !qrPositiveDecimal(v, 5)
			if !bad {
				n, _ := new(big.Rat).SetString(strings.TrimSuffix(v, "."))
				bad = n.Cmp(big.NewRat(1, 100)) < 0 || n.Cmp(big.NewRat(9999, 100)) > 0
			}
		case "58":
			bad = len(v) != 2 || v[0] < 'A' || v[0] > 'Z' || v[1] < 'A' || v[1] > 'Z'
		case "59":
			bad = n.Length > 25 || !qrANS(v)
		case "60":
			bad = n.Length > 15 || !qrANS(v)
		case "61":
			bad = n.Length > 10 || !qrANS(v)
		case "63":
			bad = len(v) != 4 || strings.Trim(v, "0123456789ABCDEF") != ""
		default:
			if tag >= "65" && tag <= "79" {
				d.diagnostic(n.Path, "RFU_FIELD_PRESENT", "WARNING")
			}
			if tag >= "02" && tag <= "25" {
				bad = !qrANS(v)
			}
		}
	} else if parent == "62" {
		switch {
		case tag >= "01" && tag <= "08":
			bad = n.Length > 25 || !qrANS(v)
		case tag == "09":
			bad = len(v) > 3 || strings.Trim(v, "AME") != "" || strings.Count(v, "A") > 1 || strings.Count(v, "M") > 1 || strings.Count(v, "E") > 1
		case tag == "10":
			bad = n.Length > 20 || !qrANS(v)
		case tag == "11":
			bad = len(v) != 3 || v[0] < '0' || v[0] > '7' || v[1] < '0' || v[1] > '3' || v[2] < '0' || v[2] > '3'
		default:
			d.diagnostic(n.Path, "RFU_FIELD_PRESENT", "WARNING")
		}
	} else if parent == "64" {
		switch tag {
		case "00":
			bad = len(v) != 2 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") != ""
		case "01":
			bad = n.Length > 25 || !norm.NFC.IsNormalString(v)
		case "02":
			bad = n.Length > 15 || !norm.NFC.IsNormalString(v)
		default:
			d.diagnostic(n.Path, "RFU_FIELD_PRESENT", "WARNING")
		}
	} else if tag == "00" {
		bad = !qrGUI(v)
	} else {
		bad = !norm.NFC.IsNormalString(v)
	}
	if strings.ContainsFunc(v, unicode.IsControl) && !mpmTemplate(parent, tag) {
		bad = true
	}
	if bad {
		d.diagnostic(n.Path, "INVALID_FIELD_VALUE_OR_FORMAT", "ERROR")
	}
}

// DecodeMPM counts Unicode characters, not bytes or Java UTF-16 units. No normalization occurs.
// Unknown network values stay opaque; only specification-allocated templates are opened.
func DecodeMPM(raw string) MPMDecoded {
	d := MPMDecoded{Contract: MPMContract, Valid: true, CRC: "UNAVAILABLE", Tree: []QRNode{}, Diagnostics: []QRDiagnostic{}, Fields: map[string]string{}, invalid: map[string]bool{}}
	if raw == "" || len(raw) > 20000 || !utf8.ValidString(raw) {
		d.diagnostic("", "INVALID_SIZE_OR_UTF8", "ERROR")
		return d
	}
	d.Tree, d.Complete = d.parse([]rune(raw), "")
	if len([]rune(raw)) > 512 {
		d.diagnostic("", "RECOMMENDED_PAYLOAD_SIZE_EXCEEDED", "WARNING")
	}
	if len(d.Tree) == 0 || d.Tree[0].Tag != "00" {
		d.diagnostic("00", "FORMAT_INDICATOR_NOT_FIRST", "ERROR")
	}
	if len(d.Tree) == 0 || d.Tree[len(d.Tree)-1].Tag != "63" {
		d.diagnostic("63", "CRC_NOT_LAST_OR_ABSENT", "ERROR")
	}
	for _, tag := range []string{"00", "52", "53", "58", "59", "60", "63"} {
		if d.Fields[tag] == "" {
			d.diagnostic(tag, "REQUIRED_FIELD_MISSING", "ERROR")
		}
	}
	merchant := false
	for _, n := range d.Tree {
		if n.Tag >= "02" && n.Tag <= "51" {
			merchant = true
		}
		d.validateNode(n, "")
	}
	if !merchant {
		d.diagnostic("", "MERCHANT_ACCOUNT_INFORMATION_MISSING", "ERROR")
	}
	for _, pair := range [][2]string{{"56", "02"}, {"57", "03"}} {
		if (d.Fields[pair[0]] != "") != (d.Fields["55"] == pair[1]) {
			d.diagnostic(pair[0], "CONVENIENCE_FEE_CONDITION_INVALID", "ERROR")
		}
	}
	if _, present := d.Fields["63"]; present {
		d.CRC = "INVALID"
	}
	if v := d.Fields["63"]; len(v) == 4 && !d.invalid["63"] && strings.HasSuffix(raw, "6304"+v) {
		n, err := strconv.ParseUint(v, 16, 16)
		if err != nil || uint16(n) != qrCRC(raw[:len(raw)-4]) {
			d.diagnostic("63", "CRC_MISMATCH", "ERROR")
		} else {
			d.CRC = "VALID"
		}
	}
	return d
}
